import asyncio
import logging
import os
import time

from aiosmtpd.controller import Controller

from src.database import init_db
from src.parser import EmailFormatError, MAX_MESSAGE_BYTES
from src.scan_service import scan_and_record


SMTP_HOST = os.getenv("ETD_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.getenv("ETD_SMTP_PORT", "1025"))
LOGGER = logging.getLogger(__name__)


class PhishingDetectorHandler:
    async def handle_DATA(self, server, session, envelope):
        try:
            scan = await asyncio.to_thread(
                scan_and_record, envelope.content, source="smtp",
                sender_ip=session.peer[0], envelope_from=envelope.mail_from,
            )
        except EmailFormatError:
            return "554 Invalid email message"
        except Exception:
            LOGGER.exception("Error al analizar o guardar el correo recibido.")
            return "451 Local error in processing"

        LOGGER.info("Análisis SMTP #%s guardado con riesgo %s.", scan["id"], scan["risk_level"])
        return "250 Message analyzed and recorded"


def run_server():
    init_db()
    controller = Controller(
        PhishingDetectorHandler(), hostname=SMTP_HOST, port=SMTP_PORT,
        data_size_limit=MAX_MESSAGE_BYTES, decode_data=False, timeout=30,
    )
    controller.start()
    LOGGER.info("Receptor SMTP de pruebas en %s:%s", SMTP_HOST, SMTP_PORT)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    run_server()
