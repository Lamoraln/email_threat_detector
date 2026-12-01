import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import app
from src import database
from src.attachment_analyzer import AttachmentAnalyzer
from src.email_analysis import analyze_email
from src.parser import EmailFormatError, EmailParser
from src.url_analyzer import UrlAnalyzer, url_features


class AnalyzerTests(unittest.TestCase):
    def test_header_results_and_html_links_are_evidence(self):
        message = EmailMessage()
        message["From"] = "Soporte <soporte@empresa.example>"
        message["Reply-To"] = "mesa@proveedor.example"
        message["Subject"] = "Aviso"
        message["Authentication-Results"] = "gateway.example; spf=pass; dkim=fail"
        message["Authentication-Results"] = "otro.example; spf=fail; dmarc=fail"
        message.set_content("Información adjunta")
        message.add_alternative(
            '<a href="https://destino.example/recurso?token=privado">empresa.example</a>',
            subtype="html",
        )
        parsed = EmailParser().parse_from_bytes(message.as_bytes())
        verdict = analyze_email(parsed, use_model=False)
        self.assertEqual(verdict["authentication"]["authentication_source"], "reported")
        self.assertEqual(verdict["authentication"]["spf_status"], "fail/pass")
        self.assertEqual(verdict["authentication"]["dkim_status"], "fail")
        self.assertEqual(verdict["authentication"]["dmarc_status"], "fail")
        self.assertTrue(verdict["authentication"]["domain_mismatch"])
        self.assertTrue(verdict["urls"][0]["display_domain_mismatch"])
        self.assertNotIn("privado", verdict["urls"][0]["url"])

    def test_ip_detection_checks_host_and_invalid_urls_do_not_abort(self):
        results = UrlAnalyzer().analyze_urls([
            "https://empresa.example/ruta.win", "http://[2001:db8::1]/archivo", "http://[malformado",
        ])
        self.assertEqual([item["lexical_risk_score"] for item in results], [0.0, 0.73, 0.0])
        self.assertTrue(results[-1]["parse_error"])
        self.assertIsNotNone(url_features("https://empresa.example/"))

    def test_empty_attachment_and_local_hash(self):
        payload = b"Este contenido de prueba es inerte."
        digest = hashlib.sha256(payload).hexdigest()
        attachments = AttachmentAnalyzer({digest: "Prueba"}).analyze_attachments([
            {"filename": "aviso.eml", "payload_bytes": None},
            {"filename": "aviso.pdf.exe", "content_type": "application/octet-stream", "payload_bytes": payload},
        ])
        self.assertIsNone(attachments[0]["sha256"])
        self.assertEqual(attachments[1]["sha256"], digest)
        self.assertEqual(attachments[1]["attachment_risk_score"], 1.0)
        self.assertEqual(len(attachments[1]["details"]), 3)

    def test_preventive_message_does_not_trigger_textual_rules(self):
        raw = b"From: soporte@empresa.example\r\nSubject: Aviso urgente\r\n\r\nNever share your password."
        verdict = analyze_email(EmailParser().parse_from_bytes(raw), use_model=False)
        self.assertEqual(verdict["risk_level"], "low")
        self.assertNotIn("password", verdict["text_analysis"]["keywords"])

    def test_non_email_is_rejected(self):
        with self.assertRaises(EmailFormatError):
            EmailParser().parse_from_bytes(b"Esto no viene en formato EML.")


class AppTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.db_path = Path(directory) / "history.db"
        self.enterContext(patch.object(database, "DB_PATH", self.db_path))

    def test_upload_filters_review_export_and_delete(self):
        message = EmailMessage()
        message["From"] = "soporte@empresa.example"
        message["Subject"] = "=Oferta ÚNICA"
        message.set_content("Cuerpo de correo que debe quedar fuera del informe.")
        with TestClient(app, base_url="http://localhost") as client:
            response = client.post(
                "/api/scans?mode=rules", content=message.as_bytes(),
                headers={"Content-Type": "message/rfc822"},
            )
            self.assertEqual(response.status_code, 201)
            scan = response.json()
            self.assertNotIn("debe quedar fuera", response.text)
            scan_url = f"/api/scans/{scan['id']}"
            self.assertEqual(client.get(scan_url).json()["source"], "upload")
            self.assertEqual(client.get("/api/history", params={"q": "única", "source": "upload"}).json()["total"], 1)
            self.assertEqual(client.patch(scan_url, json={"review": "legitimate"}).status_code, 204)
            self.assertEqual(client.get("/api/stats").json()["reviewed"], 1)
            exported = client.get("/api/export.csv", params={"review": "legitimate"})
            self.assertIn("'=Oferta ÚNICA", exported.content.decode("utf-8-sig"))
            self.assertEqual(client.delete(scan_url).status_code, 204)
            self.assertEqual(client.get(scan_url).status_code, 404)

    def test_migrates_legacy_records_and_preserves_details(self):
        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute("""
                CREATE TABLE scan_logs (
                    id INTEGER PRIMARY KEY, timestamp TEXT, sender_ip TEXT, mail_from TEXT, subject TEXT,
                    global_risk_score REAL, risk_category TEXT, details_json TEXT
                )
            """)
            connection.execute(
                "INSERT INTO scan_logs VALUES (1, '2026-01-01 13:00:00', '', 'lab@example.test', 'Archivo', .80, 'Alto', ?)",
                ('{"contributing_factors": ["Prueba"]}',),
            )
        with TestClient(app, base_url="http://localhost") as client:
            old = client.get("/api/scans").json()[0]
            self.assertEqual(old["source"], "legacy")
            self.assertEqual(old["risk_level"], "high")
            self.assertEqual(old["details"]["contributing_factors"], ["Prueba"])

    def test_limit_and_panel_origin_checks(self):
        with TestClient(app, base_url="http://localhost") as client:
            self.assertEqual(client.get("/", headers={"Host": "arbitrary.example"}).status_code, 400)
            self.assertEqual(client.post(
                "/api/demo/high", headers={"Origin": "https://arbitrary.example"}
            ).status_code, 403)
            self.assertEqual(client.post("/api/scans", content=b"wrong").status_code, 415)
            with patch("app.MAX_MESSAGE_BYTES", 4):
                self.assertEqual(client.post(
                    "/api/scans", content=b"large",
                    headers={"Content-Type": "message/rfc822"}
                ).status_code, 413)
            self.assertEqual(client.get("/api/stats").json()["total"], 0)


if __name__ == "__main__":
    unittest.main()
