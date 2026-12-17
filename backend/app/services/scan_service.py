"""Scan orchestration service: analyze, persist, and return scan records."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.ai.ml.model_service import DEFAULT_MODEL_NAME, predict_malicious_js
from app.analyzers.js_ast.analyzer import analyze_malicious_js
from app.core.config import get_settings
from app.db.models import Scan


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _should_store_snippet(request_override: Optional[bool]) -> bool:
    settings = get_settings()
    # Server default is the safety baseline; allow explicit request override only when True/False provided.
    # (For MVP we honor explicit override; policy can be tightened later.)
    if request_override is None:
        return bool(settings.store_raw_snippets)
    return bool(request_override)


def _verdict_from_score(score: float) -> str:
    if score >= 60:
        return "Malicious"
    if score >= 25:
        return "Unknown"
    return "Benign"


def _combine_confidence(rule_conf: float, ml_conf: float, rule_score: float, ml_score: float) -> float:
    # Higher when models agree and far from boundary.
    agreement = 1.0 - (abs(rule_score - ml_score) / 100.0)
    base = (rule_conf + ml_conf) / 2.0
    return round(max(0.30, min(0.99, 0.6 * base + 0.4 * agreement)), 3)


def create_malicious_js_scan(
    db: Session,
    *,
    source_code: str,
    source_url: Optional[str],
    filename: Optional[str],
    mode: str,
    model_name: Optional[str] = None,
    store_raw_snippet: Optional[bool],
) -> Scan:
    settings = get_settings()
    requested_mode = (mode or "RULE-ONLY").upper()
    selected_model = (model_name or settings.ml_default_model or DEFAULT_MODEL_NAME).strip()

    rule_result = analyze_malicious_js(source_code)

    ml_pred = None
    ml_error: str | None = None
    if requested_mode in {"ML-ONLY", "HYBRID"}:
        try:
            ml_pred = predict_malicious_js(source_code, model_name=selected_model)
        except Exception as e:
            ml_error = f"{type(e).__name__}: {e}"

    effective_mode = requested_mode
    if requested_mode == "LLM-ONLY":
        # Not implemented yet; transparent fallback.
        effective_mode = "RULE-ONLY"
    elif requested_mode in {"ML-ONLY", "HYBRID"} and ml_pred is None:
        effective_mode = "RULE-ONLY"

    if effective_mode == "RULE-ONLY":
        verdict = rule_result.verdict
        risk_score = float(rule_result.risk_score)
        confidence = float(rule_result.confidence)
        reasons = list(rule_result.reasons)
        evidence = {**rule_result.evidence}
        features = dict(rule_result.features)
    elif effective_mode == "ML-ONLY" and ml_pred is not None:
        verdict = ml_pred.verdict
        risk_score = float(ml_pred.risk_score)
        confidence = float(ml_pred.confidence)
        reasons = [
            {
                "rule": "ML_PREDICTION",
                "message": f"Model {ml_pred.model_name} memprediksi {ml_pred.label} (p_malicious={ml_pred.malicious_probability:.4f}).",
                "severity": "high" if ml_pred.verdict == "Malicious" else ("medium" if ml_pred.verdict == "Unknown" else "info"),
                "points": round(ml_pred.risk_score, 2),
                "data": {
                    "model_name": ml_pred.model_name,
                    "malicious_probability": ml_pred.malicious_probability,
                    "benign_probability": ml_pred.benign_probability,
                },
            }
        ]
        evidence = {"ml": ml_pred.details, "model_name": ml_pred.model_name}
        # Keep rule features for transparency/debug even in ML-ONLY.
        features = dict(rule_result.features)
        features["ml"] = {
            "model_name": ml_pred.model_name,
            "malicious_probability": ml_pred.malicious_probability,
            "benign_probability": ml_pred.benign_probability,
            "risk_score": ml_pred.risk_score,
        }
    else:  # HYBRID
        assert ml_pred is not None
        # Weighted combination: rules give explainable signals, ML gives statistical signal.
        risk_score = round(0.5 * float(rule_result.risk_score) + 0.5 * float(ml_pred.risk_score), 2)
        verdict = _verdict_from_score(risk_score)
        confidence = _combine_confidence(rule_result.confidence, ml_pred.confidence, rule_result.risk_score, ml_pred.risk_score)
        reasons = [
            {
                "rule": "HYBRID_COMBINATION",
                "message": f"Skor gabungan (50% rule + 50% ML {ml_pred.model_name}) = {risk_score}.",
                "severity": "info",
                "points": 0,
                "data": {
                    "rule_score": rule_result.risk_score,
                    "ml_score": ml_pred.risk_score,
                    "ml_model": ml_pred.model_name,
                    "ml_malicious_probability": ml_pred.malicious_probability,
                },
            },
            *list(rule_result.reasons),
        ]
        evidence = {
            "hybrid": {
                "rule_score": rule_result.risk_score,
                "ml_score": ml_pred.risk_score,
                "combined_score": risk_score,
                "weights": {"rule": 0.5, "ml": 0.5},
            },
            "rule": rule_result.evidence,
            "ml": {**ml_pred.details, "model_name": ml_pred.model_name},
        }
        features = dict(rule_result.features)
        features["ml"] = {
            "model_name": ml_pred.model_name,
            "malicious_probability": ml_pred.malicious_probability,
            "benign_probability": ml_pred.benign_probability,
            "risk_score": ml_pred.risk_score,
        }

    # Attach mode-resolution notes
    if ml_error:
        reasons = list(reasons) + [{
            "rule": "ML_FALLBACK",
            "message": f"Model ML gagal dipakai ({ml_error}). Fallback ke RULE-ONLY.",
            "severity": "low",
            "points": 0,
        }]
        evidence = {**evidence, "ml_error": ml_error}

    evidence = {
        **evidence,
        "requested_mode": requested_mode,
        "effective_mode": effective_mode,
        "model_name": selected_model if requested_mode in {"ML-ONLY", "HYBRID"} else None,
    }

    snippet_stored = _should_store_snippet(store_raw_snippet)
    now = datetime.now(timezone.utc)
    scan = Scan(
        scan_type="malicious_js",
        source_url=source_url,
        filename=filename,
        content_hash=_sha256_text(source_code),
        content_length=len(source_code),
        verdict=verdict,
        risk_score=float(risk_score),
        confidence=float(confidence),
        mode=effective_mode,
        reasons=reasons,
        features=features,
        evidence=evidence,
        raw_snippet=source_code if snippet_stored else None,
        snippet_stored=snippet_stored,
        analyzed_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def get_scan(db: Session, scan_id: int) -> Scan | None:
    return db.get(Scan, scan_id)


def list_scans(
    db: Session,
    *,
    limit: int = 20,
    offset: int = 0,
    scan_type: Optional[str] = None,
    verdict: Optional[str] = None,
) -> tuple[list[Scan], int]:
    stmt: Select[tuple[Scan]] = select(Scan)
    count_stmt = select(func.count()).select_from(Scan)

    if scan_type:
        stmt = stmt.where(Scan.scan_type == scan_type)
        count_stmt = count_stmt.where(Scan.scan_type == scan_type)
    if verdict:
        stmt = stmt.where(Scan.verdict == verdict)
        count_stmt = count_stmt.where(Scan.verdict == verdict)

    total = int(db.execute(count_stmt).scalar_one())
    items = list(db.execute(stmt.order_by(Scan.id.desc()).limit(limit).offset(offset)).scalars().all())
    return items, total


def delete_scan(db: Session, scan_id: int) -> bool:
    scan = db.get(Scan, scan_id)
    if scan is None:
        return False
    db.delete(scan)
    db.commit()
    return True


def cleanup_old_scans(db: Session) -> int:
    """Delete scans older than DATA_RETENTION_DAYS. Returns number deleted."""
    settings = get_settings()
    days = max(1, int(settings.data_retention_days))
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    # ORM delete for portability
    old_items = list(db.execute(select(Scan).where(Scan.analyzed_at < cutoff)).scalars().all())
    count = len(old_items)
    for item in old_items:
        db.delete(item)
    if count:
        db.commit()
    return count
