"""Servidor SMTP de pruebas para recibir y registrar correos."""

import asyncio
import logging
import os
import time

from aiosmtpd.controller import Controller

from src.database import init_db
from src.parser import EmailFormatError, MAX_MESSAGE_BYTES
from src.scan_service import scan_and_record


# Permite configurar la dirección y el puerto mediante variables de entorno.
SMTP_HOST = os.getenv("ETD_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.getenv("ETD_SMTP_PORT", "1025"))
# Registra eventos y errores asociados a este módulo.
LOGGER = logging.getLogger(__name__)


class PhishingDetectorHandler:
    """Procesa cada mensaje recibido por el servidor SMTP."""

    async def handle_DATA(self, server, session, envelope):
        """Analiza el contenido recibido y devuelve la respuesta SMTP correspondiente."""
        try:
            # Ejecuta el análisis en otro hilo para no bloquear el bucle asyncio.
            scan = await asyncio.to_thread(
                scan_and_record, envelope.content, source="smtp",
                sender_ip=session.peer[0], envelope_from=envelope.mail_from,
            )
        except EmailFormatError:
            # 554 indica que el mensaje no cumple con el formato esperado.
            return "554 Invalid email message"
        except Exception:
            LOGGER.exception("Error al analizar o guardar el correo recibido.")
            # 451 solicita al cliente que reintente; el fallo es temporal/local.
            return "451 Local error in processing"

        LOGGER.info("Análisis SMTP #%s guardado con riesgo %s.", scan["id"], scan["risk_level"])
        # 250 confirma que el mensaje fue recibido, analizado y registrado.
        return "250 Message analyzed and recorded"


def run_server():
    """Inicia el receptor SMTP y lo mantiene activo hasta recibir Ctrl+C."""
    # Crea las tablas o prepara la base de datos antes de aceptar mensajes.
    init_db()
    controller = Controller(
        PhishingDetectorHandler(), hostname=SMTP_HOST, port=SMTP_PORT,
        data_size_limit=MAX_MESSAGE_BYTES, decode_data=False, timeout=30,
    )
    # Arranca el servidor en segundo plano y comienza a escuchar conexiones.
    controller.start()
    LOGGER.info("Receptor SMTP de pruebas en %s:%s", SMTP_HOST, SMTP_PORT)
    try:
        # Mantiene el proceso principal activo mientras el controlador recibe mensajes.
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        # Permite cerrar el servidor de forma controlada con Ctrl+C.
        pass
    finally:
        # Siempre detiene el controlador al salir del bucle.
        controller.stop()


if __name__ == "__main__":
    # Configura el formato de logs solo cuando este archivo se ejecuta directamente.
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    run_server()
