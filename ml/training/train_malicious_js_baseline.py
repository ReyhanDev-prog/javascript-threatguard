"""Train a lightweight Malicious-JS baseline model from database/malicious_js_dom_xss_dataset.csv.

Model: TF-IDF (char n-grams) + Logistic Regression
Why: small dataset friendly, fast/local, probabilistic output, easy to serve in FastAPI.

Outputs:
- ml/artifacts/malicious_js_tfidf_logreg.joblib
- ml/artifacts/malicious_js_tfidf_logreg.metrics.json
"""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline


@dataclass
class TrainSummary:
    dataset_path: str
    total_rows: int
    labels: dict[str, int]
    categories: dict[str, int]
    train_rows: int
    test_rows: int
    cv_folds: int
    cv_accuracy_mean: float
    cv_accuracy_std: float
    cv_f1_mean: float
    cv_f1_std: float
    holdout_accuracy: float
    holdout_precision: float
    holdout_recall: float
    holdout_f1: float
    confusion_matrix: list[list[int]]
    classification_report: dict
    artifact_path: str
    trained_at: str
    notes: list[str]


def load_dataset(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    needed = {"code", "label"}
    missing = needed - set(rows[0].keys() if rows else [])
    if missing:
        raise ValueError(f"Dataset missing columns: {sorted(missing)}")
    cleaned = []
    for r in rows:
        code = (r.get("code") or "").strip()
        label = (r.get("label") or "").strip().lower()
        if not code or label not in {"benign", "malicious"}:
            continue
        cleaned.append({
            "id": (r.get("id") or "").strip(),
            "code": code,
            "label": label,
            "category": (r.get("category") or "").strip().lower(),
            "description": (r.get("description") or "").strip(),
        })
    if len(cleaned) < 10:
        raise ValueError(f"Dataset too small after cleaning: {len(cleaned)} rows")
    return cleaned


def build_pipeline() -> Pipeline:
    # Char n-grams are robust for obfuscated/minified JS and small datasets.
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=1,
            max_features=20000,
            sublinear_tf=True,
        )),
        ("clf", LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            solver="liblinear",
            random_state=42,
        )),
    ])


def count_by(rows: list[dict[str, str]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        k = r.get(key, "") or "(empty)"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items()))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="database/malicious_js_dom_xss_dataset.csv")
    parser.add_argument("--out", default="ml/artifacts/malicious_js_tfidf_logreg.joblib")
    parser.add_argument("--metrics-out", default="ml/artifacts/malicious_js_tfidf_logreg.metrics.json")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--cv-folds", type=int, default=5)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    data_path = (repo_root / args.data).resolve()
    out_path = (repo_root / args.out).resolve()
    metrics_path = (repo_root / args.metrics_out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)

    rows = load_dataset(data_path)
    X = [r["code"] for r in rows]
    y = [r["label"] for r in rows]

    # Holdout split (for a human-readable sanity check). CV is the main signal on small data.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )

    pipe = build_pipeline()

    # Cross-validation on full dataset (small dataset => more reliable than single split).
    cv_folds = min(args.cv_folds, min(count_by(rows, "label").values()))
    cv_folds = max(2, cv_folds)
    skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=42)
    cv = cross_validate(
        pipe, X, y, cv=skf,
        scoring={"accuracy": "accuracy", "f1": "f1_macro"},
        return_train_score=False,
    )

    # Fit final model on all data for serving (after evaluation).
    pipe.fit(X, y)

    # Holdout evaluation (model fit on train split only, for report).
    holdout_pipe = build_pipeline()
    holdout_pipe.fit(X_train, y_train)
    y_pred = holdout_pipe.predict(X_test)

    labels_sorted = ["benign", "malicious"]
    cm = confusion_matrix(y_test, y_pred, labels=labels_sorted).tolist()
    report = classification_report(y_test, y_pred, labels=labels_sorted, output_dict=True, zero_division=0)

    summary = TrainSummary(
        dataset_path=str(data_path),
        total_rows=len(rows),
        labels=count_by(rows, "label"),
        categories=count_by(rows, "category"),
        train_rows=len(X_train),
        test_rows=len(X_test),
        cv_folds=cv_folds,
        cv_accuracy_mean=round(float(cv["test_accuracy"].mean()), 4),
        cv_accuracy_std=round(float(cv["test_accuracy"].std()), 4),
        cv_f1_mean=round(float(cv["test_f1"].mean()), 4),
        cv_f1_std=round(float(cv["test_f1"].std()), 4),
        holdout_accuracy=round(float(accuracy_score(y_test, y_pred)), 4),
        holdout_precision=round(float(precision_score(y_test, y_pred, pos_label="malicious", zero_division=0)), 4),
        holdout_recall=round(float(recall_score(y_test, y_pred, pos_label="malicious", zero_division=0)), 4),
        holdout_f1=round(float(f1_score(y_test, y_pred, pos_label="malicious", zero_division=0)), 4),
        confusion_matrix=cm,
        classification_report=report,
        artifact_path=str(out_path),
        trained_at=datetime.now(timezone.utc).isoformat(),
        notes=[
            "Dataset is small (100 rows) and mixed (malicious_js + dom_xss categories) so metrics are only a baseline/demo, not production-quality proof.",
            "Final serving model is trained on all rows after CV/holdout evaluation.",
            "Char TF-IDF + LogisticRegression chosen for small-data robustness and local/fast inference.",
        ],
    )

    artifact = {
        "model_name": "malicious_js_tfidf_logreg",
        "version": "0.1.0",
        "trained_at": summary.trained_at,
        "labels": labels_sorted,
        "pipeline": pipe,
        "dataset": {
            "path": str(data_path),
            "total_rows": len(rows),
            "labels": summary.labels,
            "categories": summary.categories,
        },
        "metrics_summary": {
            "cv_folds": summary.cv_folds,
            "cv_accuracy_mean": summary.cv_accuracy_mean,
            "cv_accuracy_std": summary.cv_accuracy_std,
            "cv_f1_mean": summary.cv_f1_mean,
            "cv_f1_std": summary.cv_f1_std,
            "holdout_accuracy": summary.holdout_accuracy,
            "holdout_f1": summary.holdout_f1,
        },
    }
    joblib.dump(artifact, out_path)
    metrics_path.write_text(json.dumps(asdict(summary), indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== Training complete ===")
    print(f"Dataset: {data_path}")
    print(f"Rows: {len(rows)} | labels={summary.labels} | categories={summary.categories}")
    print(f"CV ({summary.cv_folds}-fold) accuracy: {summary.cv_accuracy_mean} +/- {summary.cv_accuracy_std}")
    print(f"CV ({summary.cv_folds}-fold) f1_macro: {summary.cv_f1_mean} +/- {summary.cv_f1_std}")
    print(f"Holdout accuracy: {summary.holdout_accuracy} | precision: {summary.holdout_precision} | recall: {summary.holdout_recall} | f1: {summary.holdout_f1}")
    print(f"Confusion matrix (rows=true [benign,malicious], cols=pred): {cm}")
    print(f"Artifact: {out_path}")
    print(f"Metrics:  {metrics_path}")


if __name__ == "__main__":
    main()
