import email
from email import policy
from email.parser import BytesParser
import re
from typing import Dict, List, Any
from bs4 import BeautifulSoup
from urllib.parse import urlsplit


class EmailParser:
    """
    Clase encargada del preprocesamiento y extracción de componentes
    de correos electrónicos con manejo robusto de codificación UTF-8 y latinas.
    """

    URL_REGEX = re.compile(
        r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    )

    def parse_from_file(self, file_path: str) -> Dict[str, Any]:
        with open(file_path, 'rb') as fp:
            msg = BytesParser(policy=policy.default).parse(fp)
        return self._extract_components(msg)

    def parse_from_bytes(self, raw_bytes: bytes) -> Dict[str, Any]:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
        return self._extract_components(msg)

    def _extract_components(self, msg: email.message.EmailMessage) -> Dict[str, Any]:
        headers = self._extract_headers(msg)
        body_text, body_html = self._extract_bodies(msg)
        
        clean_text = body_text if body_text else self._clean_html(body_html)
        text_urls = self._extract_urls(clean_text)
        html_urls, mismatched_urls = self._extract_html_links(body_html)
        urls = list(dict.fromkeys(text_urls + html_urls))
        attachments = self._extract_attachments(msg)

        return {
            "headers": headers,
            "subject": headers.get("subject", ""),
            "from": headers.get("from", ""),
            "reply_to": headers.get("reply-to", ""),
            "return_path": headers.get("return-path", ""),
            "auth_results": headers.get("authentication-results", ""),
            "body_plain": clean_text,
            "body_html": body_html,
            "urls": urls,
            "mismatched_urls": mismatched_urls,
            "attachments": attachments
        }

    def _extract_headers(self, msg: email.message.EmailMessage) -> Dict[str, str]:
        headers = {}
        for key, value in msg.items():
            headers[key.lower()] = str(value)
        return headers

    def _extract_bodies(self, msg: email.message.EmailMessage) -> tuple:
        body_text = ""
        body_html = ""

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition"))

                if "attachment" in content_disposition:
                    continue

                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset()
                    decoded_text = self._safe_decode(payload, charset)
                    
                    if content_type == "text/plain":
                        body_text += decoded_text
                    elif content_type == "text/html":
                        body_html += decoded_text
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset()
                decoded_text = self._safe_decode(payload, charset)
                
                content_type = msg.get_content_type()
                if content_type == "text/plain":
                    body_text = decoded_text
                elif content_type == "text/html":
                    body_html = decoded_text

        return body_text, body_html

    def _safe_decode(self, payload: bytes, charset: str = None) -> str:
        """
        Intenta decodificar los bytes del correo probando múltiples codificaciones
        para evitar errores por caracteres especiales o tildes.
        """
        charsets_to_try = []
        if charset:
            charsets_to_try.append(charset.lower())
        
        # Respaldos estándar para contenido en español e inglés
        charsets_to_try.extend(['utf-8', 'latin-1', 'cp1252', 'iso-8859-1'])
        
        # Eliminar duplicados manteniendo el orden
        charsets_to_try = list(dict.fromkeys(charsets_to_try))

        for cs in charsets_to_try:
            try:
                return payload.decode(cs, errors='strict')
            except (UnicodeDecodeError, LookupError):
                continue
                
        # Último recurso: decodificar reemplazando caracteres inválidos
        return payload.decode('utf-8', errors='replace')

    def _clean_html(self, html_content: str) -> str:
        if not html_content:
            return ""
        soup = BeautifulSoup(html_content, 'html.parser')
        return soup.get_text(separator=' ', strip=True)

    def _extract_urls(self, text: str) -> List[str]:
        if not text:
            return []
        found_urls = re.findall(self.URL_REGEX, text)
        return list(set(found_urls))
    
    def _extract_html_links(self, html_content: str) -> tuple[list[str], list[str]]:
        if not html_content:
            return [], []

        soup = BeautifulSoup(html_content, "html.parser")
        urls = []
        mismatches = []

        for link in soup.find_all(["a", "area"], href=True):
            destination = link["href"].strip()
            if not destination.lower().startswith(("http://", "https://")):
                continue

            urls.append(destination)
            visible_text = link.get_text(strip=True)
            if not visible_text.lower().startswith(("http://", "https://")):
                continue

            visible_host = self._link_hostname(visible_text)
            destination_host = self._link_hostname(destination)
            if visible_host and destination_host and visible_host != destination_host:
                mismatches.append(destination)

        return urls, mismatches

    @staticmethod
    def _link_hostname(url: str) -> str:
        try:
            hostname = urlsplit(url).hostname or ""
        except ValueError:
            return ""

        return hostname.rstrip(".").lower().removeprefix("www.")
    
    def _extract_attachments(self, msg: email.message.EmailMessage) -> List[Dict[str, Any]]:
        attachments = []
        for part in msg.walk():
            filename = part.get_filename()
            if filename:
                content_type = part.get_content_type()
                payload = part.get_payload(decode=True)
                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "size_bytes": len(payload) if payload else 0,
                    "payload_bytes": payload
                })
        return attachments