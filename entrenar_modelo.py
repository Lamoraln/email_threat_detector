from pathlib import Path

import pandas as pd
from joblib import dump
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline


ROOT = Path(__file__).resolve().parent
CSV_PATH = ROOT / "data" / "Phishing_Email.csv"
MODEL_PATH = ROOT / "models" / "phishing_textual_v1.joblib"

LABELS = {"Safe Email": 0, "Phishing Email": 1}
MODEL_THRESHOLD = 0.50
RANDOM_SEED = 42


def load_dataset():
    if not CSV_PATH.is_file():
        raise SystemExit(f"No se encontró el CSV. Guárdalo en {CSV_PATH}")

    data = pd.read_csv(CSV_PATH)
    required = {"Email Text", "Email Type"}
    if not required.issubset(data.columns):
        raise SystemExit("El CSV debe tener las columnas Email Text y Email Type.")

    data = data.dropna(subset=["Email Text", "Email Type"]).copy()
    data["text"] = (
        data["Email Text"]
        .astype(str)
        .str.casefold()
        .str.split()
        .str.join(" ")
    )
    data["label"] = data["Email Type"].astype(str).str.strip().map(LABELS)
    data = data.loc[data["text"].ne("") & data["label"].notna()].copy()

    # Descarta textos que aparecen con etiquetas contradictorias.
    label_counts = data.groupby("text")["label"].transform("nunique")
    data = data.loc[label_counts.eq(1)].drop_duplicates(subset="text").copy()
    data["label"] = data["label"].astype(int)

    return data


def main():
    data = load_dataset()
    train_text, test_text, train_labels, test_labels = train_test_split(
        data["text"],
        data["label"],
        test_size=0.20,
        stratify=data["label"],
        random_state=RANDOM_SEED,
    )

    model = make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=50_000),
        LogisticRegression(max_iter=1000),
    )
    model.fit(train_text, train_labels)

    phishing_column = model.classes_.tolist().index(1)
    scores = model.predict_proba(test_text)[:, phishing_column]
    predictions = (scores >= MODEL_THRESHOLD).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        test_labels, predictions, labels=[0, 1]
    ).ravel()

    print(f"Entrenamiento: {len(train_text)} correos")
    print(f"Evaluación: {len(test_text)} correos")
    print(f"VP: {tp} | FP: {fp} | VN: {tn} | FN: {fn}")
    print(classification_report(
        test_labels,
        predictions,
        labels=[0, 1],
        target_names=["Legítimo", "Phishing"],
        digits=3,
        zero_division=0,
    ))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    dump(
        {
            "pipeline": model,
            "threshold": MODEL_THRESHOLD,
            "version": "phishing_textual_v1",
        },
        MODEL_PATH,
    )
    print(f"Modelo guardado en {MODEL_PATH}")


if __name__ == "__main__":
    main()