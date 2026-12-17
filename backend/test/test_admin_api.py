"""Admin endpoints: file upload, API key revocation, alert status."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.audit.schemas import ApiKeyRecord, ApplicationRecord, ServiceInfo
from backend.auth.entra import Identity
from backend.config import Settings
from backend.main import create_app
from backend.test.fakes import FakeLogAnalyticsIngestor
from backend.test.test_audit_api import (
    ADMIN,
    APPLICATION_ID,
    EMAIL,
    ORIGIN,
    SERVICE_ID,
    FakeAuditRepository,
    event_payload,
    login,
)

NOW = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)


class FakeAdminRepository(FakeAuditRepository):
    def __init__(self) -> None:
        super().__init__()
        self.keys = {
            "at_demo": ApiKeyRecord(key_id="at_demo", application_id=APPLICATION_ID, environment="dev",
                                    status="active", created_at=NOW, expires_at=None, revoked_at=None),
        }

    def list_applications(self):
        return [ApplicationRecord(id=APPLICATION_ID, name="Demo Shop", services=[
            ServiceInfo(id=SERVICE_ID, source_id="auth-service", name="Auth")])]

    def list_api_keys(self, *, application_id):
        return [k for k in self.keys.values() if application_id in (None, k.application_id)]

    def revoke_api_key(self, key_id):
        key = self.keys.get(key_id)
        if key and key.status == "active":
            key = key.model_copy(update={"status": "revoked", "revoked_at": NOW})
            self.keys[key_id] = key
        return key

    def set_alert_status(self, alert_id, status):
        alert = self.alerts.get(alert_id)
        if alert:
            alert = alert.model_copy(update={"status": status})
            self.alerts[alert_id] = alert
        return alert


@pytest.fixture
def client():
    app = create_app(Settings(origin=ORIGIN))
    with TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}) as test_client:
        test_client.app.state.identity_provider.identity = lambda *_: ADMIN
        test_client.app.state.audit_repository = FakeAdminRepository()
        test_client.app.state.log_analytics_ingestor = FakeLogAnalyticsIngestor()
        login(test_client)
        yield test_client


def upload(client, body: str, fmt="jsonl", app=APPLICATION_ID, env="dev", **kwargs):
    return client.post("/v1/uploads", params={"application_id": str(app), "environment": env,
                                              "format": fmt}, content=body.encode(), **kwargs)


def jsonl(*events) -> str:
    import json
    return "\n".join(json.dumps(e) for e in events)


def test_upload_jsonl_stores_events_with_uploader_and_scope(client):
    response = upload(client, jsonl(event_payload("f-1"), event_payload("f-2", outcome="success")))
    assert response.status_code == 200
    assert response.json() == {"received": 2, "created": 2, "duplicates": 0, "rejected": []}
    events = list(client.app.state.audit_repository.events.values())
    assert {e.application_id for e in events} == {APPLICATION_ID}
    assert all(e.metadata["uploaded_by"] == EMAIL for e in events)
    assert all(e.metadata["ingest_channel"] == "file_upload" for e in events)
    assert len(client.app.state.log_analytics_ingestor.records) == 2


def test_uploader_cannot_be_spoofed_by_file_content(client):
    upload(client, jsonl(event_payload("f-1", metadata={"uploaded_by": "someone@else"})))
    event = next(iter(client.app.state.audit_repository.events.values()))
    assert event.metadata["uploaded_by"] == EMAIL


def test_upload_same_file_twice_creates_no_duplicates(client):
    body = jsonl(event_payload("f-1"), event_payload("f-2"))
    upload(client, body)
    assert upload(client, body).json()["duplicates"] == 2
    assert len(client.app.state.audit_repository.events) == 2


def test_upload_reports_bad_lines_with_line_numbers(client):
    body = "\n".join([jsonl(event_payload("ok-1")), "{not json", jsonl(event_payload("bad", outcome="maybe")),
                      jsonl(event_payload("x", source_id="unknown"))])
    result = upload(client, body).json()
    assert result["created"] == 1
    assert [r["line"] for r in result["rejected"]] == [2, 3, 4]
    assert "outcome" in result["rejected"][1]["error"]
    assert "unknown source service" in result["rejected"][2]["error"]


def test_upload_csv(client):
    body = ("event_id,source_id,action,outcome,actor_type,actor_id,occurred_at,ip\n"
            "c-1,auth-service,user.login,failure,user,alice,2026-12-02T09:00:00Z,203.0.113.5\n")
    result = upload(client, body, fmt="csv").json()
    assert result["created"] == 1
    event = next(iter(client.app.state.audit_repository.events.values()))
    assert event.actor == {"type": "user", "id": "alice"} and event.metadata["ip"] == "203.0.113.5"


def test_upload_csv_without_required_columns_is_rejected(client):
    assert upload(client, "event_id,action\nx,y\n", fmt="csv").status_code == 422


def test_uploaded_failures_trigger_the_analysis_rule(client):
    upload(client, jsonl(*[event_payload(f"f-{i}") for i in range(5)]))
    alerts = list(client.app.state.audit_repository.alerts.values())
    assert len(alerts) == 1 and alerts[0].failure_count == 5


def test_upload_limits_and_unknown_application(client):
    assert upload(client, "x" * (1024 * 1024 + 1)).status_code == 413
    assert upload(client, "").status_code == 422
    assert upload(client, jsonl(event_payload("a")), app=uuid4()).status_code == 404


def test_admin_routes_require_admin_role_and_same_origin(client):
    client.app.state.identity_provider.identity = lambda *_: Identity(EMAIL, frozenset())
    assert upload(client, jsonl(event_payload("a"))).status_code == 403
    assert client.get("/v1/api-keys").status_code == 403
    client.app.state.identity_provider.identity = lambda *_: ADMIN
    assert upload(client, jsonl(event_payload("a")), headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post("/v1/api-keys/at_demo/revoke", headers={"origin": "https://evil.example"}).status_code == 403


def test_admin_routes_require_sign_in():
    app = create_app(Settings(origin=ORIGIN))
    with TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}) as anonymous:
        anonymous.app.state.audit_repository = FakeAdminRepository()
        assert anonymous.get("/v1/applications").status_code == 401
        assert anonymous.post("/v1/api-keys/at_demo/revoke").status_code == 401


def test_list_applications_and_keys_without_secrets(client):
    apps = client.get("/v1/applications").json()
    assert apps[0]["name"] == "Demo Shop" and apps[0]["services"][0]["source_id"] == "auth-service"
    keys = client.get("/v1/api-keys").json()
    assert keys[0]["key_id"] == "at_demo"
    assert "key_hash" not in keys[0] and "secret" not in keys[0]


def test_revoke_api_key(client, caplog):
    caplog.set_level("INFO")
    response = client.post("/v1/api-keys/at_demo/revoke")
    assert response.status_code == 200 and response.json()["status"] == "revoked"
    assert client.post("/v1/api-keys/at_demo/revoke").status_code == 200  # idempotent
    assert client.post("/v1/api-keys/missing/revoke").status_code == 404
    assert "API key revoked: key_id=at_demo by=person@example.com" in caplog.text


def test_resolve_alert(client):
    upload(client, jsonl(*[event_payload(f"f-{i}") for i in range(5)]))
    alert_id = next(iter(client.app.state.audit_repository.alerts))
    response = client.patch(f"/v1/alerts/{alert_id}", json={"status": "resolved"})
    assert response.status_code == 200 and response.json()["status"] == "resolved"
    assert client.patch(f"/v1/alerts/{alert_id}", json={"status": "deleted"}).status_code == 422
    assert client.patch(f"/v1/alerts/{uuid4()}", json={"status": "resolved"}).status_code == 404


def test_events_stay_undeletable(client):
    upload(client, jsonl(event_payload("keep")))
    event_id = next(iter(client.app.state.audit_repository.events))
    assert client.delete(f"/v1/events/{event_id}").status_code == 405
