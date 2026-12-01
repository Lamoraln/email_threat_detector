from functools import lru_cache
from pathlib import Path

from joblib import load

from .attachment_analyzer import AttachmentAnalyzer
from .auth_analyzer import AuthAnalyzer
from .nlp_analyzer import NLPAnalyzer
from .risk_engine import RiskEngine
from .url_analyzer import UrlAnalyzer


MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "phishing_textual_v1.joblib"
)


@lru_cache(maxsize=1)
def load_text_model():
    if not MODEL_PATH.is_file():
        return None

    return load(MODEL_PATH)


def analyze_email(email_data: dict, *, use_model: bool = True) -> dict:
    model = load_text_model() if use_model else None
    nlp_results = NLPAnalyzer(model).analyze_content(
        email_data["subject"],
        email_data["body_plain"],
    )

    verdict = RiskEngine().evaluate_threat(
        auth_results=AuthAnalyzer().analyze(email_data["headers"]),
        url_results=UrlAnalyzer().analyze_urls(
            email_data["urls"],
            email_data.get("mismatched_urls", []),
        ),
        nlp_results=nlp_results,
        attachment_results=AttachmentAnalyzer().analyze_attachments(
            email_data["attachments"]
        ),
    )

    if nlp_results["model_score"] is not None:
        verdict["text_analysis"] = {
            "model_version": model["version"],
            "rules_score": nlp_results["rules_score"],
            "model_score": round(nlp_results["model_score"], 4),
            "combined_score": nlp_results["nlp_risk_score"],
        }
        verdict["contributing_factors"].append(
            f"Análisis de contenido ({model['version']}). "
            f"Reglas: {nlp_results['rules_score']:.2f} · "
            f"Modelo: {nlp_results['model_score']:.2f} · "
            f"Resultado combinado: {nlp_results['nlp_risk_score']:.2f}."
        )

    return verdict