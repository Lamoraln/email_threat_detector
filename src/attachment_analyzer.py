import hashlib
import math
from collections import Counter
from pathlib import PurePosixPath


class AttachmentAnalyzer:
    """Analiza nombres, firmas y contenido de adjuntos para asignar riesgo."""

    # Extensiones asociadas con ejecución, macros o contenedores comprimidos.
    EXECUTABLE_EXTENSIONS = {
        ".exe", ".bat", ".cmd", ".scr", ".pif", ".vbs", ".js", ".jse", ".wsf",
        ".hta", ".jar", ".iso", ".img", ".cpl", ".msi", ".ps1", ".lnk", ".dll",
    }
    ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz"}
    MACRO_EXTENSIONS = {".docm", ".dotm", ".xlsm", ".xlam", ".pptm"}
    VISIBLE_DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".txt", ".xlsx", ".jpg", ".png"}
    MIME_BY_MAGIC = (
        (b"MZ", "application/x-dosexec"),
        (b"\x7fELF", "application/x-elf"),
        (b"%PDF-", "application/pdf"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
    )

    def __init__(self, known_hashes=None):
        self.known_hashes = known_hashes or {}

    def analyze_attachments(self, attachments):
        """Calcula el riesgo de cada adjunto y conserva sus evidencias."""
        results = []
        for attachment in attachments:
            payload = attachment.get("payload_bytes")
            filename = (attachment.get("filename") or "Adjunto sin nombre")[:255]
            suffixes = PurePosixPath(filename.casefold()).suffixes
            extension = suffixes[-1] if suffixes else ""
            content_type = attachment.get("content_type") or "application/octet-stream"
            # Detecta la firma real con bytes iniciales y calcula identidad/entropía.
            detected = next((kind for magic, kind in self.MIME_BY_MAGIC if payload and payload.startswith(magic)), None)
            digest = hashlib.sha256(payload).hexdigest() if payload is not None else None
            entropy = self._entropy(payload)

            score, details = 0.0, []
            # Penaliza archivos ejecutables, documentos con macros y archivos comprimidos.
            if extension in self.EXECUTABLE_EXTENSIONS:
                score += 0.78
                details.append("La extensión corresponde a un ejecutable, script o imagen de disco.")
            elif extension in self.MACRO_EXTENSIONS:
                score += 0.42
                details.append("El formato del documento admite macros.")
            elif extension in self.ARCHIVE_EXTENSIONS:
                score += 0.16
                details.append("El archivo es un contenedor comprimido.")

            if detected in {"application/x-dosexec", "application/x-elf"}:
                score = max(score, 0.82)
                details.append("La firma binaria corresponde a un formato ejecutable.")
            if len(suffixes) > 1 and suffixes[-2] in self.VISIBLE_DOCUMENT_EXTENSIONS and extension in self.EXECUTABLE_EXTENSIONS:
                score += 0.10
                details.append("El nombre combina una extensión de documento con una extensión ejecutable.")
            if detected and content_type != detected and content_type.startswith(("image/", "text/")):
                score += 0.16
                details.append("El tipo MIME declarado difiere de la firma binaria.")
            if payload and len(payload) >= 1024 and entropy >= 7.6:
                score += 0.06
                details.append("La entropía es alta, algo habitual en contenido comprimido o cifrado.")
            if digest in self.known_hashes:
                score = 1.0
                details.append(f"Coincidencia con un SHA-256 de la lista local: {self.known_hashes[digest]}.")
            if payload is None:
                details.append("La estructura MIME no proporcionó bytes decodificados para este adjunto.")

            # Devuelve metadatos técnicos y una puntuación limitada a 1.0.
            results.append({
                "filename": filename,
                "extension": extension,
                "content_type": content_type,
                "detected_type": detected,
                "size_bytes": len(payload) if payload is not None else None,
                "sha256": digest,
                "entropy": round(entropy, 2) if payload is not None else None,
                "attachment_risk_score": round(min(score, 1.0), 4),
                "details": details,
            })
        return results

    @staticmethod
    def _entropy(payload):
        """Calcula la entropía Shannon para medir qué tan aleatorio parece el contenido."""
        if not payload:
            return 0.0
        probabilities = (count / len(payload) for count in Counter(payload).values())
        return -sum(probability * math.log2(probability) for probability in probabilities)
