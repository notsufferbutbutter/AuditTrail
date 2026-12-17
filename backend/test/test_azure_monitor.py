"""Azure Monitor webhook: alerts from the KQL rules are stored and shown to admins."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.audit.azure_monitor import parse_common_alert
from backend.audit.schemas import CloudAlertRecord
from backend.config import Settings
from backend.main import create_app
from backend.test.fakes import FakeLogAnalyticsIngestor
from backend.test.test_audit_api import ADMIN, ORIGIN, FakeAuditRepository, login

TOKEN = "t" * 40


class FakeCloudAlertRepository(FakeAuditRepository):
    def __init__(self) -> None:
        super().__init__()
        self.cloud_alerts: dict[str, CloudAlertRecord] = {}

    def upsert_cloud_alert(self, alert):
        now = datetime.now(timezone.utc)
        existing = self.cloud_alerts.get(alert.azure_alert_id)
        if existing:
            record = existing.model_copy(update={
                "monitor_condition": alert.monitor_condition,
                "resolved_at": alert.resolved_at or existing.resolved_at, "updated_at": now})
        else:
            record = CloudAlertRecord(**alert.model_dump(), id=uuid4(), received_at=now, updated_at=now)
        self.cloud_alerts[alert.azure_alert_id] = record
        return record

    def list_cloud_alerts(self, *, limit):
        return sorted(self.cloud_alerts.values(), key=lambda a: a.fired_at, reverse=True)[:limit]


def common_alert(condition="Fired", alert_id="/subscriptions/x/alerts/1", **essentials) -> dict:
    return {
        "schemaId": "azureMonitorCommonAlertSchema",
        "data": {
            "essentials": {
                "alertId": alert_id,
                "alertRule": "audittrail-login-success-after-failures",
                "severity": "Sev0",
                "signalType": "Log",
                "monitorCondition": condition,
                "firedDateTime": "2026-12-04T09:12:00.123Z",
                "resolvedDateTime": "2026-12-04T09:30:00Z" if condition == "Resolved" else None,
                "description": "Possible account takeover",
                **essentials,
            },
            "alertContext": {
                "conditionType": "LogQueryCriteria",
                "condition": {"allOf": [{
                    "dimensions": [
                        {"name": "ApplicationId", "value": "app-1"},
                        {"name": "Environment", "value": "prod"},
                        {"name": "ServiceId", "value": "svc-1"},
                        {"name": "ActorId", "value": "eve"},
                    ],
                    "linkToSearchResultsUI": "https://portal.azure.com/#blade/results",
                }]},
            },
        },
    }


@pytest.fixture
def client():
    app = create_app(Settings(origin=ORIGIN, monitor_webhook_token=TOKEN))
    with TestClient(app, base_url=ORIGIN) as test_client:
        test_client.app.state.identity_provider.identity = lambda *_: ADMIN
        test_client.app.state.audit_repository = FakeCloudAlertRepository()
        test_client.app.state.log_analytics_ingestor = FakeLogAnalyticsIngestor()
        yield test_client


def post_alert(client, payload, token=TOKEN):
    return client.post("/v1/integrations/azure-monitor", params={"token": token}, json=payload)


def test_parse_maps_severity_and_dimensions():
    alert = parse_common_alert(common_alert())
    assert alert.severity == "critical"
    assert alert.actor_id == "eve" and alert.environment == "prod"
    assert alert.monitor_condition == "Fired"
    assert alert.results_link.startswith("https://portal.azure.com")


def test_webhook_stores_alert_and_admin_sees_it(client):
    response = post_alert(client, common_alert())
    assert response.status_code == 200
    assert response.json()["actor_id"] == "eve"

    client.headers["origin"] = ORIGIN  # login is a browser request (CSRF check)
    login(client)
    listed = client.get("/v1/cloud-alerts").json()
    assert [a["rule_name"] for a in listed] == ["audittrail-login-success-after-failures"]


def test_resolved_notification_updates_the_same_alert(client):
    post_alert(client, common_alert())
    post_alert(client, common_alert(condition="Resolved"))
    alerts = client.app.state.audit_repository.cloud_alerts
    assert len(alerts) == 1
    stored = next(iter(alerts.values()))
    assert stored.monitor_condition == "Resolved" and stored.resolved_at is not None


@pytest.mark.parametrize("token", [None, "", "wrong" * 10])
def test_webhook_rejects_missing_or_wrong_token(client, token):
    params = {} if token is None else {"token": token}
    response = client.post("/v1/integrations/azure-monitor", params=params, json=common_alert())
    assert response.status_code == 401
    assert client.app.state.audit_repository.cloud_alerts == {}


def test_webhook_rejects_other_payloads(client):
    assert post_alert(client, {"schemaId": "something-else"}).status_code == 422
    assert post_alert(client, {"schemaId": "azureMonitorCommonAlertSchema", "data": {}}).status_code == 422


def test_webhook_is_off_without_configured_token():
    app = create_app(Settings(origin=ORIGIN))
    with TestClient(app, base_url=ORIGIN) as test_client:
        test_client.app.state.audit_repository = FakeCloudAlertRepository()
        assert post_alert(test_client, common_alert()).status_code == 404


def test_cloud_alert_list_requires_login(client):
    assert client.get("/v1/cloud-alerts").status_code == 401


def test_short_token_is_refused():
    with pytest.raises(ValueError):
        Settings(origin=ORIGIN, monitor_webhook_token="short")
