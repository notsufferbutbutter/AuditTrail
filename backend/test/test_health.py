"""Liveness, readiness and behaviour when the database fails."""

import psycopg
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.test.fakes import FakeLogAnalyticsIngestor
from backend.test.test_audit_api import ADMIN, ORIGIN, FakeAuditRepository, event_payload, API_KEY


class PingableRepository(FakeAuditRepository):
    def __init__(self, healthy=True):
        super().__init__()
        self.healthy = healthy

    def ping(self):
        if not self.healthy:
            raise psycopg.OperationalError("connection refused")


class BrokenRepository(PingableRepository):
    def verify_api_key(self, raw_key):
        raise psycopg.OperationalError("server closed the connection")


def make_client(repository, log_analytics=True):
    app = create_app(Settings(origin=ORIGIN))
    client = TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN})
    client.__enter__()
    client.app.state.identity_provider.identity = lambda *_: ADMIN
    client.app.state.audit_repository = repository
    client.app.state.log_analytics_ingestor = FakeLogAnalyticsIngestor() if log_analytics else None
    return client


def test_liveness_is_always_ok():
    assert make_client(PingableRepository(healthy=False)).get("/health").json() == {"status": "OK"}


def test_ready_when_database_and_log_analytics_work():
    response = make_client(PingableRepository()).get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok", "log_analytics": "ok"}}


def test_not_ready_when_database_is_down(caplog):
    response = make_client(PingableRepository(healthy=False)).get("/health/ready")
    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "failed"
    assert "connection refused" not in response.text          # no internals leak to the public
    assert "Readiness check failed: database unreachable (OperationalError)" in caplog.text


def test_not_ready_without_log_analytics():
    response = make_client(PingableRepository(), log_analytics=False).get("/health/ready")
    assert response.status_code == 503 and response.json()["checks"]["log_analytics"] == "not_configured"


def test_database_error_during_request_becomes_503_and_is_logged(caplog):
    caplog.set_level("INFO")
    client = make_client(BrokenRepository())
    response = client.post("/v1/ingest", headers={"X-API-Key": API_KEY}, json=event_payload("x"))
    assert response.status_code == 503
    assert response.json()["detail"].startswith("Audit storage temporarily unavailable")
    assert "Database error on POST /v1/ingest: OperationalError" in caplog.text
    assert "status=503" in caplog.text                          # request line for the 5xx alert
