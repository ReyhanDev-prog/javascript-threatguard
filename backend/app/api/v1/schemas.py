"""Pydantic schemas for scan APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


ScanType = Literal["malicious_js", "dom_xss"]
Mode = Literal["RULE-ONLY", "ML-ONLY", "HYBRID", "LLM-ONLY"]
Verdict = Literal["Benign", "Malicious", "Unknown", "Safe", "Vulnerable", "Unconfirmed"]


class MaliciousJsScanRequest(BaseModel):
    source_code: str = Field(..., min_length=1, max_length=500_000, description="JavaScript source code to analyze")
    source_url: Optional[str] = Field(default=None, max_length=2048)
    filename: Optional[str] = Field(default=None, max_length=255)
    mode: Mode = Field(default="RULE-ONLY")
    model_name: Optional[str] = Field(default=None, description="ML model to use (e.g. lr_tfidf, svm_tfidf). Default from server config.")
    store_raw_snippet: Optional[bool] = Field(default=None, description="Override server default (subject to policy)")


class Reason(BaseModel):
    rule: str
    message: str
    severity: str
    points: float = 0
    data: Optional[dict[str, Any]] = None


class ScanResponse(BaseModel):
    id: int
    scan_type: ScanType
    verdict: Verdict
    risk_score: float
    confidence: float
    mode: Mode
    source_url: Optional[str] = None
    filename: Optional[str] = None
    content_hash: str
    content_length: int
    analyzed_at: datetime
    snippet_stored: bool
    reasons: list[Reason]
    features: dict[str, Any]
    evidence: dict[str, Any]


class ScanListItem(BaseModel):
    id: int
    scan_type: ScanType
    verdict: Verdict
    risk_score: float
    confidence: float
    mode: Mode
    source_url: Optional[str] = None
    filename: Optional[str] = None
    content_hash: str
    content_length: int
    analyzed_at: datetime
    snippet_stored: bool


class ScanListResponse(BaseModel):
    items: list[ScanListItem]
    total: int
    limit: int
    offset: int
