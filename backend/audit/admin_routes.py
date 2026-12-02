"""Admin endpoints for the dashboard: upload log files, manage API keys, close alerts.

All routes need a signed-in user with the Entra app role Admin. Routes that change
data also need the browser's Origin header to match (CSRF protection).
Audit events themselves can never be changed or deleted, not even here.
"""

import csv
import io
import json
import logging
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from backend.audit.dependencies import get_log_analytics_ingestor, get_repository
from backend.audit.log_analytics import LogAnalyticsDeliveryError, LogAnalyticsIngestor
from backend.audit.pipeline import UnknownService, process_event
from backend.audit.repository import AuditRepository, EventConflict
from backend.audit.schemas import (
    AlertRecord,
    AlertStatusUpdate,
    ApiKeyRecord,
    ApplicationRecord,
    Environment,
    EventInput,
    UploadRejection,
    UploadResult,
)
from backend.auth.dependencies import User, require_admin, same_origin

router = APIRouter(prefix="/v1", tags=["admin"])
logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = 1024 * 1024
MAX_UPLOAD_EVENTS = 1000
MAX_LISTED_REJECTIONS = 50
CSV_COLUMNS = ("event_id", "source_id", "action", "outcome", "actor_type", "actor_id", "occurred_at")


def _short_error(exc: ValidationError) -> str:
    first = exc.errors()[0]
    field = ".".join(str(part) for part in first["loc"]) or "line"
    return f"{field}: {first['msg']}"[:200]


def parse_upload(text: str, fmt: str) -> list[tuple[int, dict | str]]:
    """Return (line number, parsed dict) or (line number, error text) per data line."""
    rows: list[tuple[int, dict | str]] = []
    if fmt == "jsonl":
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
                rows.append((number, value if isinstance(value, dict) else "line must be a JSON object"))
            except json.JSONDecodeError:
                rows.append((number, "invalid JSON"))
        return rows

    reader = csv.DictReader(io.StringIO(text))
    missing = [column for column in CSV_COLUMNS if column not in (reader.fieldnames or [])]
    if missing:
        raise HTTPException(status_code=422, detail=f"CSV header is missing: {', '.join(missing)}")
    for row in reader:
        number = reader.line_num
        event = {
            "event_id": row["event_id"],
            "source_id": row["source_id"],
            "action": row["action"],
            "outcome": row["outcome"],
            "actor": {"type": row["actor_type"], "id": row["actor_id"]},
            "occurred_at": row["occurred_at"],
        }
        if row.get("ip"):
            event["metadata"] = {"ip": row["ip"]}
        rows.append((number, event))
    return rows


@router.get("/applications", response_model=list[ApplicationRecord],
            dependencies=[Depends(require_admin)])
def list_applications(repository: AuditRepository = Depends(get_repository)):
    return repository.list_applications()


@router.post("/uploads", response_model=UploadResult, dependencies=[Depends(same_origin)])
async def upload_events(
    request: Request,
    application_id: UUID,
    environment: Environment,
    format: str = Query(default="jsonl", pattern="^(jsonl|csv)$"),
    user: User = Depends(require_admin),
    repository: AuditRepository = Depends(get_repository),
    log_analytics: LogAnalyticsIngestor = Depends(get_log_analytics_ingestor),
) -> UploadResult:
    body = await request.body()
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than 1 MB")
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=422, detail="File must be UTF-8 text") from exc

    applications = await run_in_threadpool(repository.list_applications)
    if not any(app.id == application_id for app in applications):
        raise HTTPException(status_code=404, detail="Unknown application")

    rows = parse_upload(text, format)
    if not rows:
        raise HTTPException(status_code=422, detail="File contains no events")
    if len(rows) > MAX_UPLOAD_EVENTS:
        raise HTTPException(status_code=413, detail=f"At most {MAX_UPLOAD_EVENTS} events per file")

    created = duplicates = 0
    rejected: list[UploadRejection] = []
    for number, row in rows:
        if isinstance(row, str):
            rejected.append(UploadRejection(line=number, error=row))
            continue
        try:
            payload = EventInput.model_validate(row)
            _, was_created = await process_event(
                payload,
                application_id=application_id,
                environment=environment,
                repository=repository,
                log_analytics=log_analytics,
                extra_metadata={"uploaded_by": user.email, "ingest_channel": "file_upload"},
            )
        except ValidationError as exc:
            rejected.append(UploadRejection(line=number, error=_short_error(exc)))
            continue
        except UnknownService as exc:
            rejected.append(UploadRejection(line=number, error=f"unknown source service '{exc}'"))
            continue
        except EventConflict:
            rejected.append(UploadRejection(line=number, error="event_id already exists with different content"))
            continue
        except LogAnalyticsDeliveryError:
            # The event is stored; uploading the file again forwards it without a duplicate.
            rejected.append(UploadRejection(line=number, error="stored, but not forwarded to Log Analytics; upload again"))
            continue
        if was_created:
            created += 1
        else:
            duplicates += 1

    logger.info("File upload by %s: application=%s environment=%s received=%d created=%d "
                "duplicates=%d rejected=%d", user.email, application_id, environment,
                len(rows), created, duplicates, len(rejected))
    return UploadResult(received=len(rows), created=created, duplicates=duplicates,
                        rejected=rejected[:MAX_LISTED_REJECTIONS])


@router.get("/api-keys", response_model=list[ApiKeyRecord], dependencies=[Depends(require_admin)])
def list_api_keys(
    application_id: UUID | None = None,
    repository: AuditRepository = Depends(get_repository),
):
    return repository.list_api_keys(application_id=application_id)


@router.post("/api-keys/{key_id}/revoke", response_model=ApiKeyRecord,
             dependencies=[Depends(same_origin)])
def revoke_api_key(
    key_id: str,
    user: User = Depends(require_admin),
    repository: AuditRepository = Depends(get_repository),
) -> ApiKeyRecord:
    record = repository.revoke_api_key(key_id)
    if record is None:
        raise HTTPException(status_code=404, detail="API key not found")
    logger.info("API key revoked: key_id=%s by=%s", key_id, user.email)
    return record


@router.patch("/alerts/{alert_id}", response_model=AlertRecord, dependencies=[Depends(same_origin)])
def update_alert_status(
    alert_id: UUID,
    update: AlertStatusUpdate,
    user: User = Depends(require_admin),
    repository: AuditRepository = Depends(get_repository),
) -> AlertRecord:
    record = repository.set_alert_status(alert_id, update.status)
    if record is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    logger.info("Alert %s set to %s by %s", alert_id, update.status, user.email)
    return record
