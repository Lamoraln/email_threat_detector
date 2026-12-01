import logging
import time

from aiosmtpd.controller import Controller

from src.database import init_db, save_scan_result
from src.email_analysis import analyze_email
from src.parser import EmailParser


SMTP_HOST = "0.0.0.0"
SMTP_PORT = 1025

logger = logging.getLogger(__name__)


class PhishingDetectorHandler:
    async def handle_DATA(self, server, session, envelope):
        sender_ip = session.peer[0]
        mail_from = envelope.mail_from

        try:
            email_data = EmailParser().parse_from_bytes(envelope.content)
            verdict = analyze_email(email_data)

            save_scan_result(
                sender_ip=sender_ip,
                mail_from=mail_from,
                subject=email_data["subject"],
                verdict=verdict,
            )
        except Exception:
            logger.exception("Error al analizar o guardar el correo recibido.")
            return "451 Requested action aborted: local error in processing"

        print("\nCorreo analizado y guardado")
        print(f"IP de origen: {sender_ip}")
        print(f"Remitente SMTP: {mail_from}")
        print(f"Asunto: {email_data['subject']}")
        print(f"Puntaje global: {verdict['global_risk_score']:.2f} / 1.00")
        print(f"Veredicto: {verdict['risk_category']}")

        print("Evidencias")
        for factor in verdict["contributing_factors"]:
            print(f"  - {factor}")

        return "250 Message analyzed and recorded"


def run_server() -> None:
    init_db()
    controller = Controller(
        PhishingDetectorHandler(),
        hostname=SMTP_HOST,
        port=SMTP_PORT,
    )
    controller.start()

    print(f"Servidor SMTP escuchando en {SMTP_HOST}:{SMTP_PORT}")
    print("Presiona Ctrl + C para detenerlo.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nDeteniendo el servidor SMTP.")
    finally:
        controller.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    run_server()