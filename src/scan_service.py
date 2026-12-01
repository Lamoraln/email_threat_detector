import re

from .database import save_scan_result
from .email_analysis import analyze_email
from .parser import EmailParser


def _single_line(value, limit):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value).strip()[:limit]


def scan_and_record(raw, *, source, use_model=True, sender_ip="", envelope_from=None):
    data = EmailParser().parse_from_bytes(raw)
    verdict = analyze_email(data, use_model=use_model, envelope_from=envelope_from)
    mail_from = _single_line(envelope_from if envelope_from is not None else data["from"], 320)
    subject = _single_line(data["subject"], 300)
    return save_scan_result(sender_ip, mail_from, subject, verdict, source=source)
