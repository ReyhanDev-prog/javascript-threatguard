"""ML inference for malicious-JS model (scikit-learn joblib artifact)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from app.core.config import get_settings


@dataclass
class MlPrediction:
    available: bool
    label: str | None
    malicious_probability: float | None
    benign_probability: float | None
    confidence: float | None
    model_name: str | None
    model_version: str | None
    artifact_path: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "label": self.label,
            "malicious_probability": self.malicious_probability,
            "benign_probability": self.benign_probability,
            "confidence": self.confidence,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "artifact_path": self.artifact_path,
            "error": self.error,
        }


_CACHE: dict[str, Any] = {"path": None, "mtime": None, "artifact": None}


def _load_artifact(path: Path) -> dict[str, Any]:
    resolved = str(path)
    mtime = path.stat().st_mtime if path.exists() else None
    if _CACHE["path"] == resolved and _CACHE["mtime"] == mtime and _CACHE["artifact"] is not None:
        return _CACHE["artifact"]
    artifact = joblib.load(path)
    if not isinstance(artifact, dict) or "pipeline" not in artifact:
        raise ValueError("Invalid ML artifact format: expected dict with 'pipeline'")
    _CACHE.update({"path": resolved, "mtime": mtime, "artifact": artifact})
    return artifact


def predict_malicious_js(source_code: str) -> MlPrediction:
    settings = get_settings()
    path = settings.resolved_ml_model_path
    if not path.exists():
        return MlPrediction(
            available=False,
            label=None,
            malicious_probability=None,
            benign_probability=None,
            confidence=None,
            model_name=None,
            model_version=None,
            artifact_path=str(path),
            error=f"Model artifact not found: {path}",
        )

    try:
        artifact = _load_artifact(path)
        pipe = artifact["pipeline"]
        labels = list(artifact.get("labels") or getattr(pipe, "classes_", []))
        probs = pipe.predict_proba([source_code])[0]
        # Align probabilities to labels order.
        classes = list(getattr(pipe, "classes_", labels))
        prob_map = {str(cls): float(p) for cls, p in zip(classes, probs)}
        benign_p = float(prob_map.get("benign", 0.0))
        malicious_p = float(prob_map.get("malicious", 0.0))
        # normalize defensively if labels differ
        total = benign_p + malicious_p
        if total > 0:
            benign_p, malicious_p = benign_p / total, malicious_p / total
        label = "malicious" if malicious_p >= benign_p else "benign"
        conf = max(benign_p, malicious_p)
        return MlPrediction(
            available=True,
            label=label,
            malicious_probability=round(malicious_p, 6),
            benign_probability=round(benign_p, 6),
            confidence=round(conf, 6),
            model_name=str(artifact.get("model_name") or "malicious_js_ml_model"),
            model_version=str(artifact.get("version") or "unknown"),
            artifact_path=str(path),
        )
    except Exception as e:
        return MlPrediction(
            available=False,
            label=None,
            malicious_probability=None,
            benign_probability=None,
            confidence=None,
            model_name=None,
            model_version=None,
            artifact_path=str(path),
            error=f"{type(e).__name__}: {e}",
        )


def model_status() -> dict[str, Any]:
    settings = get_settings()
    path = settings.resolved_ml_model_path
    status: dict[str, Any] = {
        "configured_path": str(path),
        "exists": path.exists(),
        "available": False,
    }
    if not path.exists():
        status["error"] = "Model artifact not found"
        return status
    try:
        artifact = _load_artifact(path)
        status.update({
            "available": True,
            "model_name": artifact.get("model_name"),
            "version": artifact.get("version"),
            "trained_at": artifact.get("trained_at"),
            "labels": artifact.get("labels"),
            "dataset": artifact.get("dataset"),
            "metrics_summary": artifact.get("metrics_summary"),
        })
    except Exception as e:
        status["error"] = f"{type(e).__name__}: {e}"
    return status
