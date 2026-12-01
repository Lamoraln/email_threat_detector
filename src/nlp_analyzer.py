import re
from typing import Dict, Any


class NLPAnalyzer:
    """
    Fase 5: Análisis de contenido e ingeniería social (Optimizado).
    """

    PHISHING_KEYWORDS = {
        "urgencia_critica": [
            "urgente", "inmediato", "action required", "urgent", "immediately", 
            "cuenta suspendida", "suspended", "bloqueada", "blocked", "expired", 
            "expira", "último aviso", "final notice", "24 horas", "24 hours"
        ],
        "credenciales_y_datos": [
            "contraseña", "password", "credenciales", "credentials", "actualizar datos",
            "update info", "verificar identidad", "verify identity", "confirmar cuenta",
            "iniciar sesión", "login", "token"
        ],
        "accion_forzada": [
            "descargar", "download", "ejecutar", "execute", "clic aquí", "paga", "factura", "click here"
        ]
    }

    def __init__(self, model_artifact=None):
        self.model_artifact = model_artifact

    def analyze_content(self, subject: str, body: str) -> Dict[str, Any]:
        full_text = " ".join(f"{subject} {body}".casefold().split())
        
        found_categories = {}
        total_keywords_found = 0

        for category, keywords in self.PHISHING_KEYWORDS.items():
            matches = []
            for kw in keywords:
                if re.search(rf"(?<!\w){re.escape(kw.casefold())}(?!\w)", full_text):  # Coincidencia de subcadena tolerante a espacios y frases
                    matches.append(kw)
            if matches:
                found_categories[category] = matches
                total_keywords_found += len(matches)

        # Cálculo de riesgo NLP más agresivo
        category_penalty = len(found_categories) * 0.30
        keyword_penalty = min(total_keywords_found * 0.10, 0.40)
        nlp_risk_score = min(round(category_penalty + keyword_penalty, 2), 1.0)

        rules_score = nlp_risk_score
        model_score = None

        if self.model_artifact is not None and full_text:
            pipeline = self.model_artifact["pipeline"]
            phishing_column = pipeline.classes_.tolist().index(1)
            model_score = float(
                pipeline.predict_proba([full_text])[0][phishing_column]
            )
            nlp_risk_score = 0.40 * rules_score + 0.60 * model_score
        
        all_found = [kw for sublist in found_categories.values() for kw in sublist]

        return {
            "keywords_found": all_found,
            "categories_matched": list(found_categories.keys()),
            "keyword_count": total_keywords_found,
            "nlp_risk_score": nlp_risk_score,
            "rules_score": rules_score,
            "model_score": model_score,
            "details": f"Se detectaron {total_keywords_found} términos de ingeniería social de alto riesgo." if all_found else "Texto limpio."
        }