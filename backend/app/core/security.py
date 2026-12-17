"""Simple local-token auth (ADR-03).

If THREATGUARD_LOCAL_TOKEN is set, requests must include it via
`X-ThreatGuard-Token` header or `Authorization: Bearer <token>`.
If token is empty (not configured), auth is skipped (dev convenience) but this
should be treated as misconfiguration outside local dev.
"""

from __future__ import annotations

from fastapi import Header, HTTPException, status

from app.core.config import get_settings


def require_local_token(
    x_threatguard_token: str | None = Header(default=None, alias="X-ThreatGuard-Token"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> None:
    settings = get_settings()
    expected = (settings.threatguard_local_token or "").strip()
    if not expected:
        # Not configured; allow for bootstrap/dev.
        return

    provided = (x_threatguard_token or "").strip()
    if not provided and authorization:
        auth = authorization.strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()

    if not provided or provided != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing local token.",
        )
