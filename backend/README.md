# Run from the backend/ directory:
#   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
#
# Health check:
#   http://127.0.0.1:8000/api/v1/health
#
# Local MVP UI:
#   http://127.0.0.1:8000/
#
# Notes:
# - Backend reads configuration from ../.env (repo root).
# - If THREATGUARD_LOCAL_TOKEN is set, scan endpoints require X-ThreatGuard-Token.
# - Tables are auto-created on startup (MVP bootstrap; migrations come later).
