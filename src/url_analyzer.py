import re
from ipaddress import ip_address
from urllib.parse import urlparse
from typing import List, Dict, Any


class UrlAnalyzer:
    """
    Fase 4: Análisis de URLs avanzado (Optimizado).
    """

    SHORTENERS = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", 
        "buff.ly", "is.gd", "cutt.ly", "rebrand.ly"
    ]

    SUSPICIOUS_TLDS = [
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", 
        ".buzz", ".su", ".click", ".loan", ".win", ".bid"
    ]

    def analyze_urls(
        self,
        urls: List[str],
        mismatched_urls: List[str] | None = None,
    ) -> List[Dict[str, Any]]:
        mismatches = set(mismatched_urls or [])
        results = []

        for url in urls:
            features = self._extract_features(url)
            features["display_domain_mismatch"] = url in mismatches

            if features["display_domain_mismatch"]:
                features["lexical_risk_score"] = max(
                    features["lexical_risk_score"], 0.35
                )

            results.append(features)

        return results

    def _extract_features(self, url: str) -> Dict[str, Any]:
        try:
            parsed = urlparse(url)
            hostname = (parsed.hostname or "").rstrip(".").lower()
            has_userinfo = parsed.username is not None

            # Al consultar el puerto, urlparse valida su formato y rango.
            parsed.port
        except ValueError:
            hostname = ""

        if not hostname or parsed.scheme not in ("http", "https"):
            return {
                "url": url,
                "parse_error": True,
                "lexical_risk_score": 0.0,
            }

        try:
            ip_address(hostname)
            has_ip = True
        except ValueError:
            has_ip = False

        is_https = parsed.scheme == "https"
        is_shortener = any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in self.SHORTENERS
        )
        has_suspicious_tld = hostname.endswith(tuple(self.SUSPICIOUS_TLDS))

        risk_score = 0.0
        if has_ip:
            risk_score += 0.75
        if has_suspicious_tld:
            risk_score += 0.60
        if has_userinfo:
            risk_score += 0.40
        if is_shortener:
            risk_score += 0.50
        if not is_https:
            risk_score += 0.20
        if len(url) > 80:
            risk_score += 0.15

        return {
            "url": url,
            "length": len(url),
            "has_ip": has_ip,
            "has_at_symbol": has_userinfo,
            "is_https": is_https,
            "is_shortener": is_shortener,
            "has_suspicious_tld": has_suspicious_tld,
            "parse_error": False,
            "lexical_risk_score": min(round(risk_score, 2), 1.0),
        }