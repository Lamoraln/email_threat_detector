from typing import Dict, Any, List


class RiskEngine:
    """
    Fase 7: Correlación y clasificación del riesgo (Modelo Dominante e Inteligente).
    """

    def evaluate_threat(
        self,
        auth_results: Dict[str, Any],
        url_results: List[Dict[str, Any]],
        nlp_results: Dict[str, Any],
        attachment_results: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        
        # 1. Obtener puntajes individuales de cada fase
        auth_score = auth_results.get("risk_score_contribution", 0.0)
        max_url_score = max([u.get("lexical_risk_score", 0.0) for u in url_results], default=0.0)
        nlp_score = nlp_results.get("nlp_risk_score", 0.0)
        max_att_score = max([a.get("attachment_risk_score", 0.0) for a in attachment_results], default=0.0)

        # 2. Modelo de Máxima Dominancia y Sinergia de Amenazas
        # En seguridad, el vector más peligroso dictamina el nivel base de amenaza
        base_threat = max(auth_score, max_url_score, nlp_score, max_att_score)

        # Bonificación por sinergia: Si múltiples vectores independientes reportan riesgo alto, 
        # el puntaje global aumenta de forma exponencial (ej: Marca suplantada + URL con IP + Texto urgente)
        active_vectors_count = sum(1 for score in [auth_score, max_url_score, nlp_score, max_att_score] if score > 0.3)
        synergy_bonus = 0.15 if active_vectors_count >= 2 else 0.0
        
        global_risk_score = min(base_threat + synergy_bonus, 1.0)

        # 3. Categorización estricta basada en el nuevo modelo
        if global_risk_score >= 0.70:
            risk_category = "Alto Riesgo (Amenaza de Phishing Detectada)"
        elif global_risk_score >= 0.35:
            risk_category = "Medio Riesgo (Correo Sospechoso / Precaución)"
        else:
            risk_category = "Bajo Riesgo (Correo Legítimo / Seguro)"

        # 4. Consolidación de factores explicativos para el Dashboard
        contributing_factors = []

        if auth_results.get("details"):
            contributing_factors.extend(auth_results["details"])

        for u in url_results:
            if u.get("display_domain_mismatch"):
                contributing_factors.append(
                    f"El dominio visible del enlace difiere del destino: {u['url']}"
                )
            elif u.get("lexical_risk_score", 0.0) > 0.2:
                contributing_factors.append(
                    f"URL con señales de riesgo: {u['url']} "
                    f"(Puntaje: {u['lexical_risk_score']})"
                )

        if nlp_results.get("keywords_found"):
            keywords_str = ", ".join(nlp_results["keywords_found"])
            contributing_factors.append(
                f"Ingeniería Social (NLP): Términos de presión/fraude detectados -> [{keywords_str}]"
            )

        for a in attachment_results:
            if a.get("details"):
                contributing_factors.extend(a["details"])

        if not contributing_factors:
            contributing_factors.append(
                "No se detectaron anomalías significativas en el mensaje."
            )
        return {
            "global_risk_score": global_risk_score,
            "risk_category": risk_category,
            "component_scores": {
                "authentication_score": auth_score,
                "url_max_score": max_url_score,
                "nlp_content_score": nlp_score,
                "attachment_max_score": max_att_score
            },
            "contributing_factors": contributing_factors
        }