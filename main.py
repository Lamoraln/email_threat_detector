import argparse
import json
from pathlib import Path

from src.email_analysis import analyze_email
from src.parser import EmailFormatError, EmailParser
from src.risk_engine import COMPONENT_NAMES


DEFAULT_EMAIL_PATH = Path(__file__).resolve().parent / "data" / "evaluacion" / "phishing" / "02_enlace_discrepante_texto_neutro.eml"


def main():
    cli = argparse.ArgumentParser(description="Analiza un archivo EML con Email Threat Detector.")
    cli.add_argument("archivo", nargs="?", type=Path, default=DEFAULT_EMAIL_PATH, help="Ruta del archivo EML.")
    cli.add_argument("--solo-reglas", action="store_true", help="Desactiva los clasificadores de aprendizaje automático.")
    cli.add_argument("--json", action="store_true", help="Imprime el informe en JSON.")
    args = cli.parse_args()

    try:
        email_data = EmailParser().parse_from_file(args.archivo)
    except (OSError, EmailFormatError) as exc:
        cli.exit(1, f"No se pudo analizar el archivo: {exc}\n")

    verdict = analyze_email(email_data, use_model=not args.solo_reglas)
    if args.json:
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
        return

    print(f"Archivo: {args.archivo}")
    print(f"Asunto: {email_data['subject']}")
    print(f"Remitente: {email_data['from']}")
    print(f"Veredicto: {verdict['risk_category']} ({verdict['global_risk_score']:.1%})")
    print(f"Modo: {'Híbrido' if verdict['mode'] == 'hybrid' else 'Solo reglas'}")
    if "rules_only_score" in verdict:
        print(f"Puntaje con solo reglas: {verdict['rules_only_score']:.1%}")
    print("\nPuntajes por componente")
    for component, score in verdict["component_scores"].items():
        print(f"  {COMPONENT_NAMES[component]}: {score:.1%}")
    print("\nEvidencias")
    for factor in verdict["contributing_factors"]:
        print(f"  - {factor}")


if __name__ == "__main__":
    main()
