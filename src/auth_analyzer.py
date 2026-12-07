import re
from email.utils import parseaddr


class AuthAnalyzer:
    """Evalúa autenticación, dominios del remitente y posibles suplantaciones."""

    # Dominios oficiales usados para detectar marcas mencionadas desde otros hosts.
    OFFICIAL_BRAND_DOMAINS = {
        "paypal": ("paypal.com", "paypal.com.co"),
        "microsoft": ("microsoft.com", "outlook.com", "live.com"),
        "google": ("google.com", "googlemail.com", "gmail.com"),
        "apple": ("apple.com", "icloud.com"),
        "netflix": ("netflix.com",),
        "amazon": ("amazon.com", "amazon.es", "amazon.com.co"),
        "bancolombia": ("bancolombia.com.co", "bancolombia.com"),
    }
    PROTOCOL_RESULT = re.compile(r"^\s*(spf|dkim|dmarc)(?:/\d+)?\s*=\s*([a-z]+)\b")
    RESULT_COMMENT = re.compile(r"\([^()]*\)")
    FAILURE_WEIGHTS = {"spf": 0.09, "dkim": 0.09, "dmarc": 0.16}

    @staticmethod
    def _address_parts(header_value):
        """Extrae el dominio normalizado de una dirección de correo."""
        display, address = parseaddr(header_value)
        local, separator, domain = address.rpartition("@")
        return display, domain.rstrip(".").casefold() if separator and local else ""

    def analyze(self, headers, auth_results=None, envelope_from=None):
        """Combina SPF/DKIM/DMARC y discrepancias de remitente en un riesgo."""
        results = auth_results if auth_results is not None else (
            [headers["authentication-results"]] if headers.get("authentication-results") else []
        )
        # Solo conserva las respuestas fallidas presentes en las cabeceras.
        reported = {name: set() for name in self.FAILURE_WEIGHTS}
        for header in results[:30]:
            cleaned = header[:4096].casefold()
            while self.RESULT_COMMENT.search(cleaned):
                cleaned = self.RESULT_COMMENT.sub("", cleaned)
            for clause in cleaned.split(";")[1:]:
                if match := self.PROTOCOL_RESULT.match(clause):
                    reported[match[1]].add(match[2])

        details = []
        score = 0.0
        for name, values in reported.items():
            if values & {"fail", "softfail"}:
                score += self.FAILURE_WEIGHTS[name]
                details.append(f"{name.upper()} reporta un fallo en la cabecera del correo.")

        display, from_domain = self._address_parts(headers.get("from", ""))
        _, reply_domain = self._address_parts(headers.get("reply-to", ""))
        _, return_domain = self._address_parts(
            envelope_from if envelope_from is not None else headers.get("return-path", "")
        )
        # Compara From con Reply-To y con la ruta de retorno.
        reply_mismatch = bool(from_domain and reply_domain and from_domain != reply_domain)
        return_mismatch = bool(from_domain and return_domain and from_domain != return_domain)
        if reply_mismatch:
            score += 0.20
            details.append(f"From y Reply-To usan dominios distintos ({from_domain} y {reply_domain}).")
        if return_mismatch:
            field = "MAIL FROM de SMTP" if envelope_from is not None else "Return-Path"
            score += 0.08
            details.append(f"{field} y From usan dominios distintos ({return_domain} y {from_domain}).")

        brand_mismatch = False
        for brand, domains in self.OFFICIAL_BRAND_DOMAINS.items():
            mentions_brand = re.search(rf"(?<!\w){re.escape(brand)}(?!\w)", display.casefold())
            if mentions_brand and from_domain and not any(
                from_domain == domain or from_domain.endswith(f".{domain}") for domain in domains
            ):
                brand_mismatch = True
                score += 0.48
                details.append(f"El nombre del remitente menciona {brand} desde otro dominio ({from_domain}).")
                break

        if from_domain.endswith((".top", ".xyz", ".tk")):
            score += 0.12
            details.append(f"El dominio del remitente usa una extensión de mayor riesgo ({from_domain}).")
        if not from_domain:
            score += 0.10
            details.append("La cabecera From carece de un dominio de remitente válido.")

        return {
            **{f"{name}_status": "/".join(sorted(values)) or "unknown" for name, values in reported.items()},
            "authentication_source": "reported" if any(reported.values()) else "unavailable",
            "from_domain": from_domain,
            "reply_to_domain": reply_domain,
            "return_domain": return_domain,
            "domain_mismatch": reply_mismatch,
            "brand_spoofing_detected": brand_mismatch,
            "risk_score_contribution": min(round(score, 4), 1.0),
            "details": details,
        }
