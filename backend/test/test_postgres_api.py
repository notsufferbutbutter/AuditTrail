"""End-to-end: the real audit API on top of the real PostgreSQL adapter.

Uses the database fixtures from test_database.py (needs TEST_DATABASE_URL, otherwise skipped).
"""
import json

import psycopg
import pytest
from fastapi.testclient import TestClient

from backend.audit.postgres import PostgresAuditRepository
from backend.auth.entra import Identity
from backend.config import Settings
from backend.main import create_app
from backend.repositories import ApiKeyRepository
from backend.test.test_database import ADMIN_URL, database  # noqa: F401  (shared fixture)
from backend.test.fakes import FakeLogAnalyticsIngestor

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="TEST_DATABASE_URL not set")
ORIGIN = "https://audittrail.example.com"


@pytest.fixture
def setup(database):  # noqa: F811
    owner_info, app_info = database
    with psycopg.connect(owner_info, autocommit=True) as owner:
        app_id = owner.execute("INSERT INTO applications (name) VALUES ('api-test') RETURNING id").fetchone()[0]
        owner.execute("INSERT INTO services (application_id, source_id, name) VALUES (%s, 'auth-service', 'Auth')",
                      (app_id,))
    with psycopg.connect(app_info, autocommit=True) as conn:
        key = ApiKeyRepository(conn).create(app_id, "dev").plaintext
    app = create_app(Settings(origin=ORIGIN))
    with TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}) as client:
        client.app.state.identity_provider.identity = lambda *_: Identity("person@example.com", frozenset({"Admin"}))
        client.app.state.audit_repository = PostgresAuditRepository(lambda: psycopg.connect(app_info))
        client.app.state.log_analytics_ingestor = FakeLogAnalyticsIngestor()
        yield client, key, app_id


def payload(event_id, **extra):
    return {"event_id": event_id, "source_id": "auth-service", "action": "user.login",
            "outcome": "failure", "actor": {"type": "user", "id": "user-9"}, "targets": [],
            "occurred_at": "2026-11-27T00:00:00Z", "metadata": {"ip": "192.0.2.10"}, **extra}


def test_full_flow_against_postgres(setup):
    client, key, app_id = setup
    ingest = lambda p: client.post("/v1/ingest", headers={"X-API-Key": key}, json=p)

    assert client.post("/v1/ingest", headers={"X-API-Key": "at_x.wrongwrongwrongwrongwrong"},
                       json=payload("e0")).status_code == 401
    first = ingest(payload("e1"))
    assert first.status_code == 201 and first.json()["application_id"] == str(app_id)
    assert ingest(payload("e1")).status_code == 200                     # idempotent retry
    assert ingest(payload("e1", action="user.logout")).status_code == 409  # same id, new content
    assert ingest(payload("e2", source_id="unknown")).status_code == 422

    for i in range(2, 6):
        assert ingest(payload(f"e{i}")).status_code == 201             # 5 failures in total

    assert client.get("/v1/events").status_code == 401                 # dashboard needs login
    assert client.post("/api/auth/login", headers={"Authorization": "Bearer t"}).status_code == 200
    events = client.get("/v1/events", params={"application_id": str(app_id)}).json()
    assert len(events) == 5
    assert client.get(f"/v1/events/{first.json()['id']}").json()["event_id"] == "e1"

    alerts = client.get("/v1/alerts", params={"application_id": str(app_id)}).json()
    assert len(alerts) == 1 and alerts[0]["failure_count"] == 5
    assert client.get(f"/v1/alerts/{alerts[0]['id']}").status_code == 200


def test_admin_functions_against_postgres(setup):
    """Upload, key revocation and alert status work with the restricted app role."""
    client, key, app_id = setup
    assert client.post("/api/auth/login", headers={"Authorization": "Bearer t"}).status_code == 200

    apps = client.get("/v1/applications").json()
    assert any(a["id"] == str(app_id) and a["services"][0]["source_id"] == "auth-service" for a in apps)

    lines = "\n".join(json.dumps(payload(f"up-{i}")) for i in range(5))
    result = client.post("/v1/uploads", params={"application_id": str(app_id), "environment": "dev"},
                         content=lines.encode()).json()
    assert result["created"] == 5 and result["rejected"] == []

    alert = client.get("/v1/alerts", params={"application_id": str(app_id)}).json()[0]
    resolved = client.patch(f"/v1/alerts/{alert['id']}", json={"status": "resolved"}).json()
    assert resolved["status"] == "resolved"

    key_id = key.split(".", 1)[0]
    keys = client.get("/v1/api-keys", params={"application_id": str(app_id)}).json()
    assert keys[0]["key_id"] == key_id and "key_hash" not in keys[0]
    assert client.post(f"/v1/api-keys/{key_id}/revoke").json()["status"] == "revoked"
    # A revoked key can no longer send events.
    assert client.post("/v1/ingest", headers={"X-API-Key": key}, json=payload("after")).status_code == 401


def test_takeover_alert_with_critical_severity_in_postgres(setup):
    """Migration 002 allows severity 'critical'; the app role can store the alert."""
    client, key, app_id = setup
    ingest = lambda p: client.post("/v1/ingest", headers={"X-API-Key": key}, json=p)
    for i in range(5):
        assert ingest(payload(f"t-{i}")).status_code == 201
    assert ingest(payload("t-ok", outcome="success")).status_code == 201
    assert client.post("/api/auth/login", headers={"Authorization": "Bearer t"}).status_code == 200
    alerts = client.get("/v1/alerts", params={"application_id": str(app_id)}).json()
    assert any(a["rule_code"] == "login_success_after_failures" and a["severity"] == "critical" for a in alerts)


def test_azure_monitor_alert_roundtrip_against_postgres(database):  # noqa: F811
    from backend.audit.azure_monitor import parse_common_alert
    from backend.test.test_azure_monitor import common_alert

    _, app_info = database
    repository = PostgresAuditRepository(lambda: psycopg.connect(app_info))
    fired = repository.upsert_cloud_alert(parse_common_alert(common_alert(alert_id="pg-1")))
    resolved = repository.upsert_cloud_alert(parse_common_alert(common_alert("Resolved", alert_id="pg-1")))
    assert resolved.id == fired.id and resolved.monitor_condition == "Resolved"
    assert resolved.dimensions["ActorId"] == "eve"
    assert any(a.azure_alert_id == "pg-1" for a in repository.list_cloud_alerts(limit=10))

    with psycopg.connect(app_info, autocommit=True) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("DELETE FROM cloud_alerts")                       # least privilege: no delete
