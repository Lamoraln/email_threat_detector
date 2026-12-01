from email.utils import parseaddr
from typing import Dict, Any


class AuthAnalyzer:
    """
    Fase 3: Análisis de autenticación y suplantación de marca (Optimizado).
    """

    OFFICIAL_BRAND_DOMAINS = {
        "paypal": ["paypal.com", "paypal.com.co"],
        "microsoft": ["microsoft.com", "outlook.com", "live.com"],
        "google": ["google.com", "googlemail.com"],
        "apple": ["apple.com", "icloud.com"],
        "netflix": ["netflix.com"],
        "amazon": ["amazon.com", "amazon.es", "amazon.com.co"],
        "bancolombia": ["bancolombia.com.co", "bancolombia.com"],
    }

    def analyze(self, headers: Dict[str, str]) -> Dict[str, Any]:
        indicators = {
            "spf_status": "unknown",
            "dkim_status": "unknown",
            "dmarc_status": "unknown",
            "domain_mismatch": False,
            "brand_spoofing_detected": False,
            "risk_score_contribution": 0.0,
            "details": []
        }

        from_header = headers.get("from", "")
        reply_to = headers.get("reply-to", "")

        from_domain = self._extract_domain(from_header)
        reply_domain = self._extract_domain(reply_to)

        if from_domain and reply_domain and from_domain != reply_domain:
            indicators["domain_mismatch"] = True
            indicators["risk_score_contribution"] += 0.20
            indicators["details"].append(
                f"From y Reply-To usan dominios distintos "
                f"({from_domain} y {reply_domain})."
            )

        from_header = from_header.casefold()

        # 2. Análisis exhaustivo de Suplantación de Marca (Brand Spoofing)
        from_domain = self._extract_domain(from_header)
        for brand, valid_domains in self.OFFICIAL_BRAND_DOMAINS.items():
            # Si el nombre de la marca está en el header From pero el dominio no pertenece a la whitelist
            if brand in from_header and not any(from_domain == vd or from_domain.endswith("." + vd) for vd in valid_domains):
                indicators["brand_spoofing_detected"] = True
                indicators["risk_score_contribution"] += 0.85  # Castigo severo por suplantación directa
                indicators["details"].append(
                    f"SUPLANTACIÓN CRÍTICA: El correo simula pertenecer a '{brand.capitalize()}' utilizando un dominio no autorizado ({from_domain})."
                )
                break

        # 3. Dominios sospechosos temporales o anómalos en el remitente
        suspicious_sender_tokens = [".top", ".xyz", ".tk", "temp", "secure", "update", "login"]
        if any(token in from_domain for token in suspicious_sender_tokens) and not indicators["brand_spoofing_detected"]:
            indicators["risk_score_contribution"] += 0.5
            indicators["details"].append(f"El dominio del remitente ({from_domain}) muestra patrones sospechosos o TLD de alto riesgo.")

        indicators["risk_score_contribution"] = min(round(indicators["risk_score_contribution"], 2), 1.0)
        return indicators

    def _extract_domain(self, header_value: str) -> str:
        _, address = parseaddr(header_value)
        local_part, separator, domain = address.rpartition("@")
        if not separator or not local_part:
            return ""

        return domain.rstrip(".").casefold()