import argparse
import csv
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
from sklearn.model_selection import train_test_split

from phishing_detector import FEATURE_NAMES, extract_features


ROOT = Path(__file__).resolve().parent
DEFAULT_DATASET = ROOT / "data" / "sample_urls.csv"
DEFAULT_MODEL = ROOT / "models" / "phishing_model.joblib"
VALID_LABELS = {"legitimate", "phishing"}


def load_dataset(path):
    rows = []
    with path.open(newline="", encoding="utf-8") as dataset_file:
        reader = csv.DictReader(dataset_file)
        if reader.fieldnames is None or not {"url", "label"}.issubset(reader.fieldnames):
            raise ValueError("Dataset must have 'url' and 'label' columns.")
        for line_number, row in enumerate(reader, start=2):
            label = (row["label"] or "").strip().lower()
            if label not in VALID_LABELS:
                raise ValueError(
                    f"Invalid label on line {line_number}: expected legitimate or phishing."
                )
            try:
                features = extract_features(row["url"] or "")
            except ValueError as exc:
                raise ValueError(f"Invalid URL on dataset line {line_number}: {exc}") from exc
            rows.append(([features[name] for name in FEATURE_NAMES], label))

    counts = {label: sum(row[1] == label for row in rows) for label in VALID_LABELS}
    if any(count < 2 for count in counts.values()):
        raise ValueError("Dataset needs at least two examples for each label.")
    return rows


def train(dataset_path=DEFAULT_DATASET, model_path=DEFAULT_MODEL):
    rows = load_dataset(dataset_path)
    features = [row[0] for row in rows]
    labels = [row[1] for row in rows]
    train_x, test_x, train_y, test_y = train_test_split(
        features, labels, test_size=0.25, random_state=42, stratify=labels
    )
    evaluation_model = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", random_state=42
    )
    evaluation_model.fit(train_x, train_y)
    predicted = evaluation_model.predict(test_x)

    print(f"Holdout accuracy: {accuracy_score(test_y, predicted):.3f}")
    print("Confusion matrix (labels: legitimate, phishing):")
    print(confusion_matrix(test_y, predicted, labels=["legitimate", "phishing"]))
    print(classification_report(test_y, predicted, labels=["legitimate", "phishing"], zero_division=0))
    print("Warning: metrics on the bundled demonstration data are not evidence of real-world accuracy.")

    final_model = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", random_state=42
    )
    final_model.fit(features, labels)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, model_path)
    print(f"Saved model to {model_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the URL phishing classifier.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATASET, help="CSV with url,label columns")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL, help="Output model file")
    args = parser.parse_args()
    train(args.data, args.model)
