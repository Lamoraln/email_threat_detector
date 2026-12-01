import csv
from pathlib import Path

from src.email_analysis import analyze_email
from src.parser import EmailParser
from src.risk_engine import ALERT_THRESHOLD


ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "data" / "evaluacion"
REPORT = DATASET / "resultados_reglas.csv"


def main() -> None:
    folders = {
        label: sorted((DATASET / label).rglob("*.eml"))
        for label in ("legitimo", "phishing")
    }

    for label, paths in folders.items():
        if not paths:
            raise SystemExit(f"Agrega archivos .eml en {DATASET / label}")

    parser = EmailParser()
    counts = {"VP": 0, "FP": 0, "VN": 0, "FN": 0}
    rows = []

    for label, paths in folders.items():
        for path in paths:
            verdict = analyze_email(parser.parse_from_file(path))
            score = verdict["global_risk_score"]
            alert = score >= ALERT_THRESHOLD

            if label == "phishing":
                result = "VP" if alert else "FN"
            else:
                result = "FP" if alert else "VN"

            counts[result] += 1
            rows.append({
                "archivo": path.relative_to(DATASET).as_posix(),
                "etiqueta_real": label,
                "puntaje": score,
                "umbral": ALERT_THRESHOLD,
                "alerta": int(alert),
                "resultado": result,
            })

    with REPORT.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    vp, fp, vn, fn = (counts[key] for key in ("VP", "FP", "VN", "FN"))
    precision = vp / (vp + fp) if vp + fp else None
    recall = vp / (vp + fn)
    f1 = 2 * vp / (2 * vp + fp + fn)

    print(f"Correos evaluados: {len(rows)} | Umbral: {ALERT_THRESHOLD:.2f}")
    print(f"VP: {vp} | FP: {fp} | VN: {vn} | FN: {fn}")

    if precision is None:
        print("Precisión de las alertas: indefinida (sin alertas)")
    else:
        print(f"Precisión de las alertas: {precision:.1%}")

    print(f"Sensibilidad: {recall:.1%} | F1: {f1:.3f}")
    print(f"Resultados por correo: {REPORT}")


if __name__ == "__main__":
    main()

