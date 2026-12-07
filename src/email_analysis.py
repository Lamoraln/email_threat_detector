import json
import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from time import perf_counter

from joblib import load

from .attachment_analyzer import AttachmentAnalyzer
from .auth_analyzer import AuthAnalyzer
from .nlp_analyzer import NLPAnalyzer
from .risk_engine import RiskEngine
from .url_analyzer import UrlAnalyzer


LOGGER = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parent.parent
# Ubicación de los modelos opcionales de texto y enlaces.
MODEL_PATH = ROOT / "models" / "phishing_textual_v1.joblib"
URL_MODEL_PATH = ROOT / "models" / "phishing_url_v1.joblib"


def _load_model(path):
    """Carga un modelo si existe y valida que tenga una estructura compatible."""
    if path.is_file():
        try:
            artifact = load(path)
            if not isinstance(artifact["version"], str) or 1 not in artifact["pipeline"].classes_:
                raise ValueError("Artefacto incompatible")
            if not 0 < artifact["threshold"] <= 1:
                raise ValueError("Artefacto incompatible")
            return artifact
        except Exception:
            LOGGER.exception("El modelo %s no se pudo cargar. Se utilizarán las reglas.", path.name)
    return None


@lru_cache(maxsize=1)
def load_text_model():
    """Carga una sola vez el modelo textual para reutilizarlo."""
    return _load_model(MODEL_PATH)


@lru_cache(maxsize=1)
def load_url_model():
    """Carga una sola vez el modelo de enlaces para reutilizarlo."""
    return _load_model(URL_MODEL_PATH)


@lru_cache(maxsize=1)
def _known_hashes():
    """Lee hashes SHA-256 conocidos desde una variable de entorno."""
    if path := os.getenv("ETD_KNOWN_HASHES"):
        try:
            entries = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(entries, dict) or any(not re.fullmatch(r"[0-9a-fA-F]{64}", key) for key in entries):
                raise ValueError("Se esperaba un objeto con hashes SHA-256 como claves.")
            return {digest.lower(): str(label)[:100] for digest, label in entries.items()}
        except (OSError, ValueError):
            LOGGER.exception("No se pudo leer la lista local de SHA-256.")
    return {}


def analyze_email(email_data, *, use_model=True, envelope_from=None):
    """Orquesta todos los analizadores y devuelve el veredicto final."""
    mode = "hybrid" if use_model else "rules"
    started = perf_counter()
    text_model = load_text_model() if use_model else None
    url_model = load_url_model() if use_model else None

    sender = AuthAnalyzer().analyze(
        email_data["headers"], email_data.get("auth_results_all"), envelope_from
    )
    attachments = AttachmentAnalyzer(_known_hashes()).analyze_attachments(email_data["attachments"])
    text = NLPAnalyzer(text_model).analyze_content(email_data["subject"], email_data["body_plain"])
    links = UrlAnalyzer(url_model).analyze_urls(email_data["urls"], email_data.get("mismatched_urls"))
    engine = RiskEngine()
    # Calcula el resultado principal usando modelos y reglas disponibles.
    verdict = engine.evaluate_threat(sender, links, text, attachments)
    if text_model or url_model:
        # Conserva una evaluación paralela basada solo en reglas para comparación.
        rules_text = {**text, "nlp_risk_score": text["rules_score"], "model_contribution": 0}
        rules_links = [{**url, "url_risk_score": url["lexical_risk_score"]} for url in links]
        rules = engine.evaluate_threat(sender, rules_links, rules_text, attachments)
        verdict["rules_only_score"] = rules["global_risk_score"]

    verdict.update({
        "analysis_version": 2,
        "mode": mode if text_model or url_model else "rules",
        "authentication": sender,
        "urls": links,
        "attachments": attachments,
        "text_analysis": {
            "model_version": text["model_version"],
            "rules_score": text["rules_score"],
            "model_score": round(text["model_score"], 4) if text["model_score"] is not None else None,
            "model_contribution": text["model_contribution"],
            "combined_score": text["nlp_risk_score"],
            "keywords": text["keywords_found"],
        },
        "model_versions": {kind: artifact["version"] for kind, artifact in (
            ("text", text_model), ("url", url_model)
        ) if artifact},
        "notes": email_data.get("notes", []),
        "analysis_ms": round((perf_counter() - started) * 1000, 1),
    })
    return verdict
