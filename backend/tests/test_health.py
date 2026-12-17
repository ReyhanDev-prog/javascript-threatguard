"""Basic tests for the health endpoint."""

from fastapi.testclient import TestClient

from app.main import create_app


def test_health_endpoint_returns_200() -> None:
    app = create_app()
    client = TestClient(app)
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["service"] == "javascript-threatguard-backend"
    assert "status" in body
    assert "checks" in body
    assert "database" in body["checks"]
