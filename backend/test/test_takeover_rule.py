"""Rule: successful login right after a brute-force burst (possible account takeover)."""

from backend.test.test_audit_api import client, event_payload, ingest  # noqa: F401 (fixture)


def takeover_alerts(client):
    return [a for a in client.app.state.audit_repository.alerts.values()
            if a.rule_code == "login_success_after_failures"]


def test_success_after_five_failures_creates_critical_alert(client):
    for i in range(5):
        ingest(client, event_payload(f"f-{i}"))
    assert takeover_alerts(client) == []          # failures alone: only the brute-force alert
    ingest(client, event_payload("ok", outcome="success", metadata={"ip": "203.0.113.77"}))
    [alert] = takeover_alerts(client)
    assert alert.severity == "critical" and alert.failure_count == 5
    assert alert.title == "Possible account takeover"
    assert "203.0.113.77" in alert.description


def test_success_after_few_failures_is_normal(client):
    for i in range(2):
        ingest(client, event_payload(f"f-{i}"))
    ingest(client, event_payload("ok", outcome="success"))
    assert takeover_alerts(client) == []


def test_success_of_other_user_does_not_trigger(client):
    for i in range(5):
        ingest(client, event_payload(f"f-{i}"))
    ingest(client, event_payload("ok", outcome="success", actor={"type": "user", "id": "someone-else"}))
    assert takeover_alerts(client) == []


def test_retried_success_event_does_not_duplicate_alert(client):
    for i in range(5):
        ingest(client, event_payload(f"f-{i}"))
    success = event_payload("ok", outcome="success")
    assert ingest(client, success).status_code == 201
    assert ingest(client, success).status_code == 200
    assert len(takeover_alerts(client)) == 1
