"""HTTP endpoints for ingesting and querying audit events and alerts."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from backend.audit.dependencies import (
    get_log_analytics_ingestor,
    get_repository,
    require_source_key,
)
from backend.audit.log_analytics import LogAnalyticsDeliveryError, LogAnalyticsIngestor
from backend.audit.pipeline import UnknownService, process_event
from backend.audit.repository import ApiKeyScope, AuditRepository, EventConflict
from backend.audit.schemas import (
    AlertRecord,
    AlertStatus,
    Environment,
    EventInput,
    EventRecord,
    Outcome,
)
from backend.auth.dependencies import require_admin

router = APIRouter(prefix="/v1", tags=["audit"])
MAX_INGEST_BYTES = 64 * 1024


@router.post("/ingest", response_model=EventRecord)
async def ingest_event(
    payload: EventInput,
    request: Request,
    response: Response,
    scope: ApiKeyScope = Depends(require_source_key),
    repository: AuditRepository = Depends(get_repository),
    log_analytics: LogAnalyticsIngestor = Depends(get_log_analytics_ingestor),
) -> EventRecord:
    if len(await request.body()) > MAX_INGEST_BYTES:
        raise HTTPException(status_code=413, detail="Event payload is too large")

    try:
        stored_event, created = await process_event(
            payload,
            application_id=scope.application_id,
            environment=scope.environment,
            repository=repository,
            log_analytics=log_analytics,
        )
    except UnknownService as exc:
        raise HTTPException(status_code=422, detail="Unknown source service") from exc
    except EventConflict as exc:
        raise HTTPException(
            status_code=409,
            detail="event_id already exists with different content",
        ) from exc
    except LogAnalyticsDeliveryError as exc:
        raise HTTPException(
            status_code=503,
            detail="Could not forward event to Azure Log Analytics; retry the request",
        ) from exc

    response.status_code = 201 if created else 200
    return stored_event


@router.get(
    "/events",
    response_model=list[EventRecord],
    dependencies=[Depends(require_admin)],
)
def list_events(
    repository: AuditRepository = Depends(get_repository),
    application_id: UUID | None = None,
    environment: Environment | None = None,
    service_id: UUID | None = None,
    action: str | None = Query(default=None, max_length=200),
    outcome: Outcome | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[EventRecord]:
    return repository.list_events(
        application_id=application_id,
        environment=environment,
        service_id=service_id,
        action=action,
        outcome=outcome,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/events/{event_id}",
    response_model=EventRecord,
    dependencies=[Depends(require_admin)],
)
def get_event(
    event_id: UUID,
    repository: AuditRepository = Depends(get_repository),
) -> EventRecord:
    event = repository.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


@router.get(
    "/alerts",
    response_model=list[AlertRecord],
    dependencies=[Depends(require_admin)],
)
def list_alerts(
    repository: AuditRepository = Depends(get_repository),
    application_id: UUID | None = None,
    environment: Environment | None = None,
    status: AlertStatus | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[AlertRecord]:
    return repository.list_alerts(
        application_id=application_id,
        environment=environment,
        status=status,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/alerts/{alert_id}",
    response_model=AlertRecord,
    dependencies=[Depends(require_admin)],
)
def get_alert(
    alert_id: UUID,
    repository: AuditRepository = Depends(get_repository),
) -> AlertRecord:
    alert = repository.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert
