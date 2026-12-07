import re
import unicodedata


class NLPAnalyzer:
    """Detecta expresiones sospechosas y complementa las reglas con el modelo textual."""

    # Palabras clave por categoría y peso inicial de cada señal.
    SIGNALS = {
        "urgencia": (0.12, (
            "urgente", "inmediato", "action required", "urgent", "immediately", "cuenta suspendida",
            "suspended", "bloqueada", "último aviso", "final notice", "24 horas", "24 hours",
        )),
        "datos sensibles": (0.16, (
            "contraseña", "password", "credenciales", "credentials", "actualizar datos",
            "verify identity", "verificar identidad", "confirmar cuenta", "token",
        )),
        "solicitud de acción": (0.14, (
            "iniciar sesión", "sign in", "log in", "clic aquí", "click here", "ejecutar",
            "execute", "realiza el pago", "pay now", "descarga el archivo", "download the file",
        )),
    }
    PREVENTIVE_TEXT = re.compile(
        r"\b(?:nunca|jamás|no debes|no compartas|no te pediremos|never|do not|don't|will not ask)"
        r"\b[^.!?\n]{0,160}", re.IGNORECASE
    )

    def __init__(self, model_artifact=None):
        self.model_artifact = model_artifact

    def analyze_content(self, subject, body):
        """Normaliza el texto, aplica reglas de contenido y consulta el modelo."""
        text = unicodedata.normalize("NFKC", f"{subject[:2048]}\n{body[:100_000]}").casefold()
        rules_text = " ".join(self.PREVENTIVE_TEXT.sub(" ", text).split())
        categories, found = [], []
        rules_score = 0.0
        for category, (weight, keywords) in self.SIGNALS.items():
            matches = [word for word in keywords if re.search(rf"(?<!\w){re.escape(word)}(?!\w)", rules_text)]
            if matches:
                categories.append(category)
                found.extend(matches)
                rules_score += weight + min(0.04, (len(matches) - 1) * 0.015)

        probability = None
        contribution = 0.0
        model_input = " ".join(text.split())
        if self.model_artifact and model_input:
            pipeline = self.model_artifact["pipeline"]
            column = list(pipeline.classes_).index(1)
            probability = float(pipeline.predict_proba([model_input])[0][column])
            # El modelo aporta riesgo solo por encima del rango operativo definido.
            if probability >= 0.72:
                contribution = 0.22 * probability

        return {
            "keywords_found": found,
            "categories_matched": categories,
            "keyword_count": len(found),
            "nlp_risk_score": round(min(1.0, rules_score + contribution), 4),
            "rules_score": round(rules_score, 4),
            "model_score": probability,
            "model_contribution": round(contribution, 4),
            "model_version": self.model_artifact["version"] if self.model_artifact else None,
        }
