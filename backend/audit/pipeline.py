"""One path for every new event, whether it comes from the ingest API or a file upload.

Steps: resolve the service inside the application, store append-only, run the
analysis rule, forward the minimal copy to Azure Log Analytics.
"""

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from starlette.concurrency import run_in_threadpool

from backend.audit.analysis import analyze_login_failure, analyze_login_success
from backend.audit.log_analytics import LogAnalyticsIngestor
from backend.audit.repository import AuditRepository
from backend.audit.schemas import Environment, EventInput, EventRecord, EventWrite


class UnknownService(Exception):
    """The event names a source service that is not registered for the application."""


async def process_event(
    payload: EventInput,
    *,
    application_id: UUID,
    environment: Environment,
    repository: AuditRepository,
    log_analytics: LogAnalyticsIngestor,
    extra_metadata: dict[str, Any] | None = None,
) -> tuple[EventRecord, bool]:
    """Return (stored event, created). Raises UnknownService, EventConflict,
    LogAnalyticsDeliveryError. Scope always comes from the caller, never the payload."""
    service_id = await run_in_threadpool(
        repository.find_service_id, application_id, payload.source_id
    )
    if service_id is None:
        raise UnknownService(payload.source_id)

    metadata = payload.metadata
    if extra_metadata:
        metadata = {**(metadata or {}), **extra_metadata}  # server values win

    event = EventWrite(
        event_id=payload.event_id,
        application_id=application_id,
        environment=environment,
        service_id=service_id,
        action=payload.action,
        outcome=payload.outcome,
        actor=payload.actor.model_dump(),
        targets=[target.model_dump() for target in payload.targets],
        occurred_at=payload.occurred_at,
        received_at=datetime.now(timezone.utc),
        metadata=metadata,
    )
    stored, created = await run_in_threadpool(repository.insert_or_get_event, event)
    if created and stored.action == "user.login" and stored.actor.get("type") == "user":
        if stored.outcome == "failure":
            await analyze_login_failure(repository, stored)
        else:
            await analyze_login_success(repository, stored)
    await run_in_threadpool(log_analytics.send_event, stored)
    return stored, created
