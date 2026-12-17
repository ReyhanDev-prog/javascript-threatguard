"""Scan API endpoints (malicious JS MVP)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.ai.ml.model_service import available_models
from app.api.v1.schemas import (
    MaliciousJsScanRequest,
    ScanListItem,
    ScanListResponse,
    ScanResponse,
)
from app.core.security import require_local_token
from app.db.session import get_db
from app.services import scan_service

router = APIRouter(prefix="/scans", tags=["scans"], dependencies=[Depends(require_local_token)])


@router.get("/models")
def list_models() -> dict:
    return {"models": available_models()}


@router.post("/malicious-js", response_model=ScanResponse)
def scan_malicious_js(payload: MaliciousJsScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    scan = scan_service.create_malicious_js_scan(
        db,
        source_code=payload.source_code,
        source_url=payload.source_url,
        filename=payload.filename,
        mode=payload.mode,
        model_name=payload.model_name,
        store_raw_snippet=payload.store_raw_snippet,
    )
    return ScanResponse.model_validate(scan, from_attributes=True)


@router.get("", response_model=ScanListResponse)
def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    scan_type: Optional[str] = Query(default=None),
    verdict: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    items, total = scan_service.list_scans(
        db, limit=limit, offset=offset, scan_type=scan_type, verdict=verdict
    )
    return ScanListResponse(
        items=[ScanListItem.model_validate(i, from_attributes=True) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/stats")
def scan_stats(db: Session = Depends(get_db)) -> dict:
    # Simple aggregate stats for dashboard MVP.
    from sqlalchemy import func, select
    from app.db.models import Scan

    total = int(db.execute(select(func.count()).select_from(Scan)).scalar_one())
    by_verdict_rows = db.execute(select(Scan.verdict, func.count()).group_by(Scan.verdict)).all()
    by_type_rows = db.execute(select(Scan.scan_type, func.count()).group_by(Scan.scan_type)).all()
    return {
        "total": total,
        "by_verdict": {k: int(v) for k, v in by_verdict_rows},
        "by_scan_type": {k: int(v) for k, v in by_type_rows},
    }


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanResponse:
    scan = scan_service.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanResponse.model_validate(scan, from_attributes=True)


@router.delete("/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    ok = scan_service.delete_scan(db, scan_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"deleted": True, "id": scan_id}


@router.post("/cleanup")
def cleanup_scans(db: Session = Depends(get_db)) -> dict:
    deleted = scan_service.cleanup_old_scans(db)
    return {"deleted": deleted}
