import re
from ipaddress import ip_address
from urllib.parse import urlsplit


SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "is.gd", "cutt.ly", "rebrand.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "su", "click", "loan", "win", "bid"}


def url_features(url):
    """Extrae características léxicas normalizadas de una URL válida."""
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if not host or parsed.scheme not in {"http", "https"} or any(char.isspace() for char in host):
        return None
    try:
        ip_address(host)
        has_ip = True
    except ValueError:
        has_ip = False
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None

    host = host.casefold()
    parts = host.split(".")
    digits = sum(char.isdigit() for char in host)
    return parsed, host, {
        "host_length": min(len(host), 253),
        "host_depth": min(len(parts), 12),
        "host_digit_ratio": digits / len(host),
        "host_hyphens": min(host.count("-"), 16),
        "has_ip": int(has_ip),
        "has_userinfo": int(parsed.username is not None),
        "https": int(parsed.scheme == "https"),
        "shortener": int(any(host == item or host.endswith("." + item) for item in SHORTENERS)),
        "uncommon_suffix": int(parts[-1] in SUSPICIOUS_TLDS),
        "punycode": int(any(part.startswith("xn--") for part in parts)),
        "nonstandard_port": int(port is not None and port not in {80, 443}),
        "path_length": min(len(parsed.path), 500),
        "path_depth": min(parsed.path.count("/"), 25),
        "query_length": min(len(parsed.query), 500),
        "encoded_characters": min(len(re.findall(r"%[a-fA-F0-9]{2}", parsed.path)), 25),
        "url_length": min(len(url), 1250),
    }


class UrlAnalyzer:
    """Aplica reglas léxicas y, opcionalmente, el modelo entrenado de URLs."""

    def __init__(self, model=None):
        self.model = model

    def analyze_urls(self, urls, mismatched_urls=None):
        """Analiza cada enlace y combina reglas con la probabilidad del modelo."""
        mismatches = set(mismatched_urls or [])
        results, model_rows, model_results = [], [], []
        for url in urls:
            extracted = url_features(url)
            if extracted is None:
                results.append({
                    "url": "(dirección no válida)", "parse_error": True, "lexical_risk_score": 0.0,
                    "url_risk_score": 0.0, "details": ["El enlace tiene un destino con formato no válido."],
                })
                continue

            parsed, hostname, features = extracted
            rules = [
                (features["has_ip"], 0.65, "El destino del enlace es una dirección IP."),
                (features["has_userinfo"], 0.44, "El enlace contiene información de usuario antes del dominio."),
                (features["shortener"], 0.24, "El dominio pertenece a un acortador."),
                (features["uncommon_suffix"], 0.18, "El dominio usa una extensión de mayor riesgo."),
                (not features["https"], 0.08, "El enlace utiliza HTTP."),
                (features["punycode"], 0.18, "El dominio contiene caracteres internacionalizados en Punycode."),
                (features["nonstandard_port"], 0.12, "El enlace usa un puerto no habitual para HTTP/HTTPS."),
                (features["url_length"] > 140, 0.08, "La dirección del enlace es inusualmente larga."),
            ]
            score = sum(weight for condition, weight, _ in rules if condition)
            details = [reason for condition, _, reason in rules if condition]
            if url in mismatches:
                score = max(score, 0.43)
                details.insert(0, "El dominio visible del enlace difiere de su destino.")
            score = min(round(score, 4), 1.0)
            result = {
                "url": f"{parsed.scheme}://{parsed.netloc.rsplit('@', 1)[-1][:255]}{parsed.path[:160]}",
                "hostname": hostname,
                "parse_error": False,
                "has_ip": bool(features["has_ip"]),
                "is_https": bool(features["https"]),
                "display_domain_mismatch": url in mismatches,
                "lexical_risk_score": score,
                "url_risk_score": score,
                "details": details,
            }
            results.append(result)
            if self.model:
                model_rows.append(features)
                model_results.append(result)

        if model_rows:
            pipeline = self.model["pipeline"]
            column = list(pipeline.classes_).index(1)
            probabilities = pipeline.predict_proba(model_rows)[:, column]
            for result, probability in zip(model_results, probabilities):
                result["model_score"] = round(float(probability), 4)
                result["model_version"] = self.model["version"]
                rules_score = result["lexical_risk_score"]
                if probability >= self.model["threshold"]:
                    model_evidence = 0.26 * float(probability)
                    result["url_risk_score"] = round(max(rules_score, model_evidence), 4)
                    if rules_score >= 0.12:
                        result["url_risk_score"] = min(round(rules_score + 0.08, 4), 1.0)
                    result["details"].append("El modelo de URLs detectó un patrón léxico asociado con phishing.")
        return results
