"""FastAPI application entrypoint."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.api.v1.health import router as health_router
from app.api.v1.scans import router as scans_router
from app.core.config import get_settings
from app.db.session import init_db

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # MVP bootstrap: create tables if missing. (Replace with Alembic migrations later.)
    init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="JavaScript-ThreatGuard API",
        version="0.1.0",
        description="Local API for static JS threat analysis (Malicious JS MVP).",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-ThreatGuard-Token"],
    )

    app.include_router(health_router, prefix="/api/v1")
    app.include_router(scans_router, prefix="/api/v1")

    @app.get("/", include_in_schema=False)
    def dashboard():
        index = STATIC_DIR / "index.html"
        if index.exists():
            return FileResponse(index)
        return {"message": "JavaScript-ThreatGuard API. See /docs"}

    return app


app = create_app()
