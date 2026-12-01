import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit

from bs4 import BeautifulSoup


MAX_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_URLS = 200
MAX_ATTACHMENTS = 75
MAX_PARTS = 500


class EmailFormatError(ValueError):
    pass


class EmailParser:
    URL_REGEX = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)

    BARE_DOMAIN = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}(?::[0-9]{1,5})?(?:[/?#][^\s]*)?", re.I)

    def parse_from_file(self, file_path):
        with open(file_path, "rb") as source:
            return self.parse_from_bytes(source.read(MAX_MESSAGE_BYTES + 1))

    def parse_from_bytes(self, raw_bytes):
        if len(raw_bytes) > MAX_MESSAGE_BYTES:
            raise EmailFormatError("El mensaje supera el límite de 10 MiB.")
        if not raw_bytes or b"\x00" in raw_bytes.partition(b"\n")[0]:
            raise EmailFormatError("El archivo está vacío o no tiene formato EML.")
        try:
            message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
            if not any(header in message for header in ("From", "To", "Subject", "Date", "Message-ID", "MIME-Version")):
                raise EmailFormatError("El archivo carece de cabeceras de correo reconocibles.")
            return self._extract_components(message)
        except RecursionError as exc:
            raise EmailFormatError("La estructura MIME tiene demasiados niveles.") from exc

    def _extract_components(self, message):
        headers = {}
        for key, value in message.items():
            headers.setdefault(key.lower(), str(value))
        text_parts, html_parts, attachments, notes = [], [], [], []

        for index, part in enumerate(self._parts(message)):
            if index >= MAX_PARTS:
                notes.append(f"Se analizaron las primeras {MAX_PARTS} partes MIME.")
                break
            filename = part.get_filename()
            content_type = part.get_content_type()
            if self._is_attachment(part):
                if len(attachments) == MAX_ATTACHMENTS:
                    warning = f"Se analizaron los primeros {MAX_ATTACHMENTS} adjuntos."
                    if warning not in notes:
                        notes.append(warning)
                    continue
                payload = part.get_payload(decode=True)
                attachments.append({
                    "filename": filename or "Adjunto sin nombre",
                    "content_type": content_type,
                    "size_bytes": len(payload) if payload is not None else None,
                    "payload_bytes": payload,
                })
                continue
            if content_type in {"text/plain", "text/html"}:
                decoded = self._safe_decode(part.get_payload(decode=True) or b"", part.get_content_charset())
                (text_parts if content_type == "text/plain" else html_parts).append(decoded)

        body_text = "\n".join(text_parts)
        body_html = "\n".join(html_parts)
        soup = BeautifulSoup(body_html, "html.parser")
        for hidden in soup.find_all(("script", "style", "template")):
            hidden.decompose()
        visible_text = soup.get_text(" ", strip=True)
        html_urls, mismatched_urls = self._extract_html_links(soup)
        urls = list(dict.fromkeys(html_urls + self._extract_urls(body_text) + self._extract_urls(visible_text)))
        if len(urls) > MAX_URLS:
            notes.append(f"Se analizaron los primeros {MAX_URLS} enlaces únicos.")
        if message.defects:
            notes.append(f"El mensaje contiene {len(message.defects)} anomalías de formato MIME.")

        return {
            "headers": headers,
            "subject": headers.get("subject", ""),
            "from": headers.get("from", ""),
            "reply_to": headers.get("reply-to", ""),
            "return_path": headers.get("return-path", ""),
            "auth_results": headers.get("authentication-results", ""),
            "auth_results_all": [str(value) for value in message.get_all("Authentication-Results", [])],
            "body_plain": body_text or visible_text,
            "body_html": body_html,
            "urls": urls[:MAX_URLS],
            "mismatched_urls": mismatched_urls,
            "attachments": attachments,
            "notes": notes,
        }

    def _parts(self, message):
        yield message
        if message.is_multipart() and not self._is_attachment(message):
            for part in message.iter_parts():
                yield from self._parts(part)

    @staticmethod
    def _is_attachment(part):
        return bool(part.get_filename() or part.get_content_disposition() == "attachment"
                    or part.get_content_maintype() == "message")

    @staticmethod
    def _safe_decode(payload, charset):
        for encoding in dict.fromkeys((charset or "utf-8", "utf-8", "cp1252", "latin-1")):
            try:
                return payload.decode(encoding)
            except (UnicodeDecodeError, LookupError):
                continue

    def _extract_urls(self, text):
        return [match.group().rstrip(".,;!)]}") for match in self.URL_REGEX.finditer(text)]

    def _extract_html_links(self, soup):
        urls, mismatches = [], []
        for link in soup.find_all(("a", "area", "form")):
            destination = link.get("action" if link.name == "form" else "href", "").strip()
            if destination.startswith("//"):
                destination = f"https:{destination}"
            if not destination.lower().startswith(("http://", "https://")):
                continue
            urls.append(destination)
            text = link.get_text(" ", strip=True)
            if link.name == "form":
                continue
            if self.BARE_DOMAIN.fullmatch(text):
                text = f"https://{text}"
            if self.URL_REGEX.fullmatch(text) and (visible_host := self._link_hostname(text)):
                destination_host = self._link_hostname(destination)
                if destination_host and visible_host != destination_host:
                    mismatches.append(destination)
        return urls, mismatches

    @staticmethod
    def _link_hostname(url):
        try:
            hostname = urlsplit(url).hostname or ""
            return hostname.rstrip(".").encode("idna").decode("ascii").lower().removeprefix("www.")
        except (ValueError, UnicodeError):
            return ""
