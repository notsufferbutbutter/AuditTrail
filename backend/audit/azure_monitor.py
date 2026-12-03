"""Webhook for Azure Monitor: results of the KQL alert rules flow back into AuditTrail.

Azure Monitor (scheduled query rules on AuditTrail_CL and the container logs) analyses
the data; its action group calls this endpoint with the Common Alert Schema. We store
each alert in cloud_alerts so it stays visible in the dashboard after the e-mail.

Security: Azure action-group webhooks cannot send custom headers, so the caller proves
itself with a long random token in the query string (?token=...). The token lives only
in a Container App secret and in the action group, never in the repository. Without a
configured token the endpoint is switched off (404).
"""

import hmac
import json
import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from backend.audit.dependencies import get_repository
from backend.audit.repository import AuditRepository
from backend.audit.schemas import CloudAlertRecord, CloudAlertWrite
from backend.auth.dependencies import require_admin

router = APIRouter(prefix="/v1", tags=["azure-monitor"])
logger = logging.getLogger(__name__)

MAX_WEBHOOK_BYTES = 64 * 1024
COMMON_SCHEMA = "azureMonitorCommonAlertSchema"
SEVERITIES = {"Sev0": "critical", "Sev1": "high", "Sev2": "medium", "Sev3": "low", "Sev4": "low"}


class InvalidAlert(ValueError):
    pass


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def parse_common_alert(payload: dict) -> CloudAlertWrite:
    """Turn an Azure Monitor Common Alert Schema payload into a cloud alert."""
    if payload.get("schemaId") != COMMON_SCHEMA:
        raise InvalidAlert("schemaId must be azureMonitorCommonAlertSchema")
    data = payload.get("data") or {}
    essentials = data.get("essentials") or {}
    condition = (data.get("alertContext") or {}).get("condition") or {}

    dimensions: dict[str, str] = {}
    results_link = None
    for criterion in condition.get("allOf") or []:
        for dimension in criterion.get("dimensions") or []:
            name, value = dimension.get("name"), dimension.get("value")
            if isinstance(name, str) and isinstance(value, str):
                dimensions[name[:100]] = value[:200]
        results_link = results_link or criterion.get("linkToSearchResultsUI")

    try:
        return CloudAlertWrite(
            azure_alert_id=essentials["alertId"],
            rule_name=essentials["alertRule"],
            severity=SEVERITIES.get(essentials.get("severity"), "medium"),
            monitor_condition=essentials["monitorCondition"],
            description=essentials.get("description") or None,
            application_id=dimensions.get("ApplicationId"),
            environment=dimensions.get("Environment"),
            service_id=dimensions.get("ServiceId"),
            actor_id=dimensions.get("ActorId"),
            dimensions=dimensions,
            fired_at=_time(essentials.get("firedDateTime")),
            resolved_at=_time(essentials.get("resolvedDateTime")),
            results_link=results_link if isinstance(results_link, str)
            and results_link.startswith("https://") else None,
        )
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        raise InvalidAlert("missing or invalid essentials") from exc


def _check_token(request: Request, token: str | None) -> None:
    expected = request.app.state.settings.monitor_webhook_token
    if not expected:
        raise HTTPException(status_code=404, detail="Not Found")
    if not token or not hmac.compare_digest(token.encode(), expected.encode()):
        logger.warning("Azure Monitor webhook rejected: invalid token")
        raise HTTPException(status_code=401, detail="Invalid webhook token")


@router.post("/integrations/azure-monitor", response_model=CloudAlertRecord)
async def azure_monitor_webhook(
    request: Request,
    token: str | None = Query(default=None, max_length=200),
    repository: AuditRepository = Depends(get_repository),
) -> CloudAlertRecord:
    _check_token(request, token)
    body = await request.body()
    if len(body) > MAX_WEBHOOK_BYTES:
        raise HTTPException(status_code=413, detail="Alert payload is too large")
    try:
        alert = parse_common_alert(json.loads(body))
    except (json.JSONDecodeError, InvalidAlert, AttributeError) as exc:
        raise HTTPException(status_code=422, detail="Not a valid Azure Monitor common alert") from exc

    stored = await run_in_threadpool(repository.upsert_cloud_alert, alert)
    logger.info("Azure Monitor alert %s %s (severity %s)", alert.rule_name, alert.monitor_condition,
                alert.severity)
    return stored


@router.get("/cloud-alerts", response_model=list[CloudAlertRecord], dependencies=[Depends(require_admin)])
def list_cloud_alerts(
    repository: AuditRepository = Depends(get_repository),
    limit: int = Query(default=50, ge=1, le=100),
) -> list[CloudAlertRecord]:
    return repository.list_cloud_alerts(limit=limit)
