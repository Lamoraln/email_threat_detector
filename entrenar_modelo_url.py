import argparse
import csv
from collections import Counter
from pathlib import Path

from joblib import dump
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from tldextract import TLDExtract

from src.email_analysis import URL_MODEL_PATH
from src.url_analyzer import url_features


# Identifica la versión del modelo y el nivel de confianza para clasificar phishing.
VERSION = "phishing_url_v1"
THRESHOLD = 0.80


def load_dataset(path):
    """Carga el CSV, convierte etiquetas y agrupa URLs por dominio."""
    extract = TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
    groups_by_host, urls = {}, {}
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if not {"URL", "label"}.issubset(reader.fieldnames or []):
            raise SystemExit("El CSV de PhiUSIIL debe incluir las columnas URL y label.")
        for row in reader:
            url = row["URL"].strip()
            if row["label"] not in {"0", "1"} or not url:
                continue
            # PhiUSIIL usa 0 para phishing y 1 para legítima; aquí se invierte.
            label = 1 - int(row["label"])  # En PhiUSIIL, 0 representa phishing.
            if url in urls:
                if urls[url] is not None and urls[url][0] != label:
                    urls[url] = None
                continue
            extracted = url_features(url)
            if extracted is None:
                continue
            _, host, features = extracted
            # Usa el dominio registrable para evitar mezclar ejemplos del mismo sitio entre particiones.
            if host not in groups_by_host:
                suffix = extract(host)
                groups_by_host[host] = suffix.top_domain_under_public_suffix or host
            urls[url] = label, features, groups_by_host[host]

    # Elimina duplicados contradictorios y comprueba que haya datos suficientes.
    rows = [row for row in urls.values() if row is not None]
    if not rows or min(Counter(row[0] for row in rows).values(), default=0) < 5:
        raise SystemExit("Se necesitan ejemplos válidos de ambas clases.")
    labels, features, groups = zip(*rows)
    if any(len({group for label, group in zip(labels, groups) if label == kind}) < 5 for kind in (0, 1)):
        raise SystemExit("Se necesitan al menos cinco grupos de dominio por clase.")
    return labels, features, groups


def main():
    """Entrena, evalúa y guarda el modelo de clasificación de URLs."""
    cli = argparse.ArgumentParser(description="Entrena el clasificador léxico con PhiUSIIL.")
    cli.add_argument("dataset", type=Path)
    cli.add_argument("--output", type=Path, default=URL_MODEL_PATH)
    args = cli.parse_args()
    labels, features, groups = load_dataset(args.dataset)
    # Separa datos conservando clases y dominios dentro de cada partición.
    split = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    train, test = next(split.split(features, labels, groups))
    assert set(groups[index] for index in train).isdisjoint(groups[index] for index in test)

    # Convierte características léxicas a vectores y normaliza antes de la regresión.
    model = make_pipeline(
        DictVectorizer(sparse=False),
        StandardScaler(),
        LogisticRegression(class_weight="balanced", max_iter=500, random_state=42),
    )
    train_labels = [labels[index] for index in train]
    test_labels = [labels[index] for index in test]
    if len(set(train_labels)) != 2 or len(set(test_labels)) != 2:
        raise SystemExit("La partición agrupada debe contener ambas clases.")
    model.fit([features[index] for index in train], train_labels)

    # Obtiene probabilidades de phishing y aplica el umbral configurado.
    column = list(model.classes_).index(1)
    scores = model.predict_proba([features[index] for index in test])[:, column]
    predictions = scores >= THRESHOLD
    tn, fp, fn, tp = confusion_matrix(test_labels, predictions, labels=[0, 1]).ravel()
    # Muestra resultados de entrenamiento y métricas de clasificación.
    print(f"Entrenamiento: {len(train)} | Evaluación: {len(test)} | Umbral: {THRESHOLD:.2f}")
    print(f"VP: {tp} | FP: {fp} | VN: {tn} | FN: {fn}")
    print(classification_report(test_labels, predictions, labels=[0, 1], target_names=["Legítima", "Phishing"], digits=3))

    # Guarda el pipeline completo, su versión y el umbral de decisión.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    dump({"pipeline": model, "version": VERSION, "threshold": THRESHOLD}, args.output)
    print(f"Modelo guardado en {args.output}")


if __name__ == "__main__":
    main()
