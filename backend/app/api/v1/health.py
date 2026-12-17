"""Health endpoint for liveness/readiness checks."""

from fastapi import APIRouter

from app.core.config import get_settings
from app.db.session import check_database_connection

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    settings = get_settings()
    db_ok = check_database_connection()
    return {
        "status": "ok" if db_ok else "degraded",
        "service": "javascript-threatguard-backend",
        "environment": settings.app_env,
        "checks": {
            "database": "ok" if db_ok else "error",
        },
    }
