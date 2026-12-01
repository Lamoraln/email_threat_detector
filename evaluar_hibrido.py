import csv
from collections import Counter
from pathlib import Path

from src.email_analysis import analyze_email, load_text_model, load_url_model
from src.parser import EmailParser
from src.risk_engine import ALERT_THRESHOLD


ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "data" / "evaluacion"
REPORT = DATASET / "comparacion_hibrido.csv"


def classify_result(label, score):
    alert = score >= ALERT_THRESHOLD
    if label == "phishing":
        return "VP" if alert else "FN"
    return "FP" if alert else "VN"


def show_summary(name, results):
    vp, fp, vn, fn = (results[key] for key in ("VP", "FP", "VN", "FN"))
    precision = f"{vp / (vp + fp):.1%}" if vp + fp else "indefinida"
    sensitivity = vp / (vp + fn)
    f1 = 2 * vp / (2 * vp + fp + fn)

    print(f"\n{name}")
    print(f"VP: {vp} | FP: {fp} | VN: {vn} | FN: {fn}")
    print(f"Precisión: {precision} | Sensibilidad: {sensitivity:.1%} | F1: {f1:.3f}")


def main():
    model = load_text_model()
    url_model = load_url_model()
    if model is None and url_model is None:
        raise SystemExit("Ejecuta primero python entrenar_modelo.py")

    folders = {
        label: sorted((DATASET / label).rglob("*.eml"))
        for label in ("legitimo", "phishing")
    }
    for label, paths in folders.items():
        if not paths:
            raise SystemExit(f"Agrega archivos .eml en {DATASET / label}")

    parser = EmailParser()
    rules_results = Counter()
    hybrid_results = Counter()
    rows = []

    for label, paths in folders.items():
        for path in paths:
            email_data = parser.parse_from_file(path)
            rules_score = analyze_email(email_data, use_model=False)["global_risk_score"]
            hybrid_score = analyze_email(email_data, use_model=True)["global_risk_score"]

            rules_result = classify_result(label, rules_score)
            hybrid_result = classify_result(label, hybrid_score)
            rules_results[rules_result] += 1
            hybrid_results[hybrid_result] += 1

            rows.append({
                "archivo": path.relative_to(DATASET).as_posix(),
                "etiqueta_real": label,
                "umbral": ALERT_THRESHOLD,
                "puntaje_reglas": rules_score,
                "resultado_reglas": rules_result,
                "puntaje_hibrido": hybrid_score,
                "resultado_hibrido": hybrid_result,
                "cambio_alerta": rules_result != hybrid_result,
            })

    with REPORT.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"Correos evaluados: {len(rows)} | Umbral: {ALERT_THRESHOLD:.2f}")
    print("Modelos:", ", ".join(item["version"] for item in (model, url_model) if item))
    show_summary("Reglas solas", rules_results)
    show_summary("Detector híbrido", hybrid_results)

    changed = sum(row["cambio_alerta"] for row in rows)
    print(f"\nCorreos cuya alerta cambió: {changed}")
    print(f"Reporte: {REPORT}")


if __name__ == "__main__":
    main()