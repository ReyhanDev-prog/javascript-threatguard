"""Database models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # malicious_js | dom_xss
    source_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    filename: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)  # sha256
    content_length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    verdict: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # Benign/Malicious/Unknown/Safe/Vulnerable/Unconfirmed
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)  # 0..100
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)  # 0..1

    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="RULE-ONLY")  # RULE-ONLY/ML-ONLY/LLM-ONLY/HYBRID
    reasons: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    # Stored only when STORE_RAW_SNIPPETS=true (default false).
    raw_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    snippet_stored: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
