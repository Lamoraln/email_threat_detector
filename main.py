import argparse
from pathlib import Path

from src.email_analysis import analyze_email
from src.parser import EmailParser


DEFAULT_EMAIL_PATH = (
    Path(__file__).resolve().parent / "data" / "raw" / "correo_prueba.eml"
)


def main() -> None:
    cli = argparse.ArgumentParser(
        description="Analiza un archivo EML con Email Threat Detector."
    )
    cli.add_argument(
        "archivo",
        nargs="?",
        type=Path,
        default=DEFAULT_EMAIL_PATH,
        help="Ruta al archivo EML que deseas analizar.",
    )
    args = cli.parse_args()

    try:
        email_data = EmailParser().parse_from_file(args.archivo)
    except OSError as exc:
        cli.exit(1, f"No se pudo leer el archivo {args.archivo}: {exc}\n")

    verdict = analyze_email(email_data)

    print(f"Archivo: {args.archivo}")
    print(f"Asunto: {email_data['subject']}")
    print(f"Remitente: {email_data['from']}")
    print(f"Puntaje global: {verdict['global_risk_score']:.2f} / 1.00")
    print(f"Veredicto: {verdict['risk_category']}")

    print("\nPuntajes por componente")
    for component, score in verdict["component_scores"].items():
        print(f"  {component}: {score:.2f}")

    print("\nEvidencias")
    for factor in verdict["contributing_factors"]:
        print(f"  - {factor}")


if __name__ == "__main__":
    main()