"""Google Cloud variants: Cloud SQL IAM login, stdout log sink, Cloud Monitoring webhook."""

import io
import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend import db
from backend.audit.azure_monitor import InvalidAlert, parse_gcp_incident
from backend.audit.log_analytics import StdoutLogSink, create_log_analytics_ingestor
from backend.audit.schemas import EventRecord
from backend.config import Settings
from backend.main import create_app
from backend.test.test_audit_api import ORIGIN
from backend.test.test_azure_monitor import TOKEN, FakeCloudAlertRepository

GCP_ENV = {"DB_AUTH": "gcp-iam", "PGHOST": "/cloudsql/proj:europe-west3:audittrail-db",
           "PGDATABASE": "audittrail", "PGUSER": "audittrail-api@proj.iam"}


def event_record() -> EventRecord:
    now = datetime(2026, 12, 17, 9, 0, tzinfo=timezone.utc)
    return EventRecord(id=uuid4(), event_id="evt-1", application_id=uuid4(), environment="prod",
                       service_id=uuid4(), action="user.login", outcome="failure",
                       actor={"type": "user", "id": "eve"}, targets=[], occurred_at=now,
                       received_at=now, metadata={"ip": "203.0.113.7"})


def test_gcp_iam_conninfo_uses_token_as_password_over_cloud_sql_socket(monkeypatch):
    monkeypatch.setattr(db, "_google_token", lambda: "short-lived-token")
    info = db.conninfo(GCP_ENV)
    assert "host=/cloudsql/proj:europe-west3:audittrail-db" in info
    assert "password=short-lived-token" in info
    assert "user=audittrail-api@proj.iam" in info
    assert db.is_configured(GCP_ENV)


def test_gcp_iam_refuses_a_public_host(monkeypatch):
    monkeypatch.setattr(db, "_google_token", lambda: "t")
    with pytest.raises(ValueError, match="Cloud SQL socket"):
        db.conninfo(GCP_ENV | {"PGHOST": "34.1.2.3"})


def test_stdout_sink_writes_minimal_record_without_ip():
    out = io.StringIO()
    StdoutLogSink(out).send_event(event_record())
    line = json.loads(out.getvalue())
    assert line["message"] == "audittrail_event"
    record = line["audittrail_event"]
    assert record["ActorId"] == "eve" and record["Outcome"] == "failure"
    assert "203.0.113.7" not in out.getvalue()


def test_log_sink_selection():
    assert isinstance(create_log_analytics_ingestor(Settings(origin=ORIGIN, log_sink="stdout")), StdoutLogSink)
    assert create_log_analytics_ingestor(Settings(origin=ORIGIN)) is None
    with pytest.raises(ValueError):
        Settings(origin=ORIGIN, log_sink="azure")
    with pytest.raises(ValueError):
        Settings(origin=ORIGIN, log_sink="s3")


def incident(state="open", **extra) -> dict:
    return {"version": "1.2", "incident": {
        "incident_id": "0.abc123", "state": state, "started_at": 1797498000,
        "ended_at": 1797498600 if state == "closed" else None,
        "policy_name": "audittrail-repeated-login-failures", "condition_name": "failures >= 5",
        "summary": "Repeated failed logins", "severity": "Error",
        "url": "https://console.cloud.google.com/monitoring/alerting/incidents/0.abc123",
        "metric": {"type": "logging.googleapis.com/user/audittrail_failed_logins",
                   "labels": {"ActorId": "eve", "Environment": "prod"}}, **extra}}


def test_parse_gcp_incident():
    alert = parse_gcp_incident(incident())
    assert alert.azure_alert_id == "gcp:0.abc123"
    assert alert.severity == "high" and alert.monitor_condition == "Fired"
    assert alert.actor_id == "eve" and alert.environment == "prod"
    closed = parse_gcp_incident(incident("closed"))
    assert closed.monitor_condition == "Resolved" and closed.resolved_at is not None
    with pytest.raises(InvalidAlert):
        parse_gcp_incident({"version": "1.2"})


@pytest.fixture
def client():
    app = create_app(Settings(origin=ORIGIN, monitor_webhook_token=TOKEN))
    with TestClient(app, base_url=ORIGIN) as test_client:
        test_client.app.state.audit_repository = FakeCloudAlertRepository()
        yield test_client


def test_gcp_webhook_stores_and_resolves(client):
    url = "/v1/integrations/gcp-monitoring"
    assert client.post(url, params={"token": TOKEN}, json=incident()).status_code == 200
    assert client.post(url, params={"token": TOKEN}, json=incident("closed")).status_code == 200
    alerts = client.app.state.audit_repository.cloud_alerts
    assert len(alerts) == 1 and next(iter(alerts.values())).monitor_condition == "Resolved"


def test_gcp_webhook_rejects_wrong_token_and_bad_payload(client):
    url = "/v1/integrations/gcp-monitoring"
    assert client.post(url, params={"token": "x" * 40}, json=incident()).status_code == 401
    assert client.post(url, params={"token": TOKEN}, json={"foo": 1}).status_code == 422
