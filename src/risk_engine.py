ALERT_THRESHOLD = 0.35
HIGH_THRESHOLD = 0.70

COMPONENT_NAMES = {
    "authentication_score": "Remitente",
    "url_max_score": "Enlaces",
    "nlp_content_score": "Contenido",
    "attachment_max_score": "Adjuntos",
}


class RiskEngine:
    """Combina las puntuaciones de todos los componentes en un nivel de riesgo."""

    def evaluate_threat(self, auth_results, url_results, nlp_results, attachment_results):
        """Elige la señal dominante, suma corroboración y ordena los factores."""
        scores = {
            "authentication_score": auth_results["risk_score_contribution"],
            "url_max_score": max((url["url_risk_score"] for url in url_results), default=0.0),
            "nlp_content_score": nlp_results["nlp_risk_score"],
            "attachment_max_score": max((item["attachment_risk_score"] for item in attachment_results), default=0.0),
        }
        corroborating = [COMPONENT_NAMES[key] for key, score in scores.items() if score >= 0.18]
        bonus = min(0.18, 0.10 * max(0, len(corroborating) - 1))
        dominant = max(scores, key=scores.get)
        score = round(min(scores[dominant] + bonus, 1.0), 4)
        level = "high" if score >= HIGH_THRESHOLD else "medium" if score >= ALERT_THRESHOLD else "low"

        groups = {
            "authentication_score": auth_results["details"],
            "url_max_score": [
                f"{url['hostname']}: {detail}"
                for url in sorted(url_results, key=lambda item: item["url_risk_score"], reverse=True)
                if url["url_risk_score"] > 0
                for detail in url["details"]
            ][:6],
            "nlp_content_score": self._text_factors(nlp_results),
            "attachment_max_score": [
                f"{att['filename']}: {detail}"
                for att in sorted(attachment_results, key=lambda item: item["attachment_risk_score"], reverse=True)
                if att["attachment_risk_score"] > 0
                for detail in att["details"]
            ][:6],
        }
        factors = [
            reason for component in sorted(scores, key=scores.get, reverse=True)
            for reason in groups[component]
        ][:10]
        if bonus:
            factors.insert(0, f"Coinciden señales de {', '.join(corroborating)} (+{bonus:.2f}).")

        return {
            "global_risk_score": score,
            "risk_level": level,
            "risk_category": {"low": "Bajo riesgo", "medium": "Riesgo medio", "high": "Alto riesgo"}[level],
            "component_scores": scores,
            "contributing_factors": factors or ["El análisis no encontró señales relevantes."],
            "correlation": {
                "dominant_component": dominant if scores[dominant] else None,
                "base_score": scores[dominant],
                "corroboration_bonus": bonus,
                "corroborating_components": corroborating,
            },
        }

    @staticmethod
    def _text_factors(analysis):
        """Construye las explicaciones visibles asociadas al contenido textual."""
        factors = []
        if analysis["keywords_found"]:
            factors.append(f"El texto contiene expresiones de riesgo: {', '.join(analysis['keywords_found'])}.")
        if analysis["model_contribution"]:
            factors.append("El clasificador textual detectó patrones asociados con phishing.")
        return factors
