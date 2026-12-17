"""ML model loading and inference for malicious JS detection.

Supports the provided sklearn TF-IDF models:
- model_lr_tfidf.pkl  (LogisticRegression, has predict_proba)
- model_svm_tfidf.pkl (LinearSVC, decision_function only)

Models are loaded lazily and cached in-process.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from app.core.config import get_settings


@dataclass
class MlPrediction:
    model_name: str
    label: str  # benign | malicious
    malicious_probability: float  # 0..1
    benign_probability: float  # 0..1
    risk_score: float  # 0..100
    confidence: float  # 0..1
    verdict: str  # Benign | Malicious | Unknown
    details: dict[str, Any]


_MODEL_CACHE: dict[str, Any] = {}

# Map friendly names to filenames (relative to model dir).
MODEL_FILES: dict[str, str] = {
    "lr_tfidf": "model_lr_tfidf.pkl",
    "svm_tfidf": "model_svm_tfidf.pkl",
}

DEFAULT_MODEL_NAME = "lr_tfidf"


def _repo_root() -> Path:
    # backend/app/ai/ml/model_service.py -> repo root
    return Path(__file__).resolve().parents[4]


def _model_dir() -> Path:
    settings = get_settings()
    raw = getattr(settings, "ml_model_dir", None) or "model"
    p = Path(raw)
    if not p.is_absolute():
        p = _repo_root() / p
    return p


def available_models() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    mdir = _model_dir()
    for name, filename in MODEL_FILES.items():
        path = mdir / filename
        out[name] = {
            "name": name,
            "filename": filename,
            "path": str(path),
            "available": path.exists(),
            "loaded": name in _MODEL_CACHE,
        }
    return out


def _load_model(model_name: str):
    if model_name not in MODEL_FILES:
        raise ValueError(f"Unknown model_name '{model_name}'. Available: {sorted(MODEL_FILES.keys())}")
    if model_name in _MODEL_CACHE:
        return _MODEL_CACHE[model_name]
    path = _model_dir() / MODEL_FILES[model_name]
    if not path.exists():
        raise FileNotFoundError(f"Model file not found: {path}")
    obj = joblib.load(path)
    _MODEL_CACHE[model_name] = obj
    return obj


def _sigmoid(x: float) -> float:
    # stable enough for typical SVM margins
    if x >= 0:
        z = math.exp(-x)
        return 1 / (1 + z)
    z = math.exp(x)
    return z / (1 + z)


def _probabilities(model: Any, source_code: str) -> tuple[float, float, dict[str, Any]]:
    """Return (benign_prob, malicious_prob, details)."""
    classes = list(getattr(model, "classes_", []))
    # Pipeline may hold classes on final estimator
    if not classes and hasattr(model, "named_steps"):
        last = list(model.named_steps.values())[-1]
        classes = list(getattr(last, "classes_", []))
    details: dict[str, Any] = {"classes": [str(c) for c in classes]}

    if hasattr(model, "predict_proba"):
        proba = model.predict_proba([source_code])[0]
        details["method"] = "predict_proba"
        # map by class value
        prob_map = {str(cls): float(p) for cls, p in zip(classes, proba)}
        # support 0/1 or benign/malicious labels
        if "1" in prob_map or 1 in classes:
            mal = float(prob_map.get("1", prob_map.get("malicious", 0.5)))
            ben = float(prob_map.get("0", prob_map.get("benign", 1.0 - mal)))
        else:
            mal = float(prob_map.get("malicious", 0.5))
            ben = float(prob_map.get("benign", 1.0 - mal))
        # normalize
        total = mal + ben
        if total > 0:
            mal, ben = mal / total, ben / total
        details["raw_proba"] = prob_map
        return ben, mal, details

    # decision_function fallback (e.g. LinearSVC)
    if hasattr(model, "decision_function"):
        decision = float(model.decision_function([source_code])[0])
        mal = _sigmoid(decision)
        ben = 1.0 - mal
        details["method"] = "decision_function_sigmoid"
        details["decision_value"] = round(decision, 6)
        return ben, mal, details

    # last resort: predict only
    pred = model.predict([source_code])[0]
    details["method"] = "predict_only"
    is_mal = str(pred) in ("1", "malicious", "True")
    return (0.05, 0.95, details) if is_mal else (0.95, 0.05, details)


def predict_malicious_js(source_code: str, model_name: str = DEFAULT_MODEL_NAME) -> MlPrediction:
    model = _load_model(model_name)
    ben, mal, details = _probabilities(model, source_code)

    # Score & verdict
    risk_score = round(mal * 100, 2)
    # Conservative thresholds (honest about uncertainty around middle)
    if mal >= 0.70:
        verdict = "Malicious"
        label = "malicious"
    elif mal <= 0.30:
        verdict = "Benign"
        label = "benign"
    else:
        verdict = "Unknown"
        label = "malicious" if mal >= 0.5 else "benign"

    confidence = round(max(mal, ben), 4)

    return MlPrediction(
        model_name=model_name,
        label=label,
        malicious_probability=round(mal, 6),
        benign_probability=round(ben, 6),
        risk_score=risk_score,
        confidence=confidence,
        verdict=verdict,
        details=details,
    )
