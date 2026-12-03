"""Request and response models for audit events and alerts."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

Environment = Literal["dev", "stg", "prod"]
Outcome = Literal["success", "failure"]
AlertStatus = Literal["open", "acknowledged", "resolved"]


class Actor(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str = Field(min_length=1, max_length=50)
    id: str = Field(min_length=1, max_length=200)


class EventInput(BaseModel):
    """Allowed data from an event source; app and environment come from its API key."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=100)
    source_id: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=200)
    outcome: Outcome
    actor: Actor
    targets: list[Actor] = Field(default_factory=list, max_length=100)
    occurred_at: datetime
    metadata: dict[str, Any] | None = None

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value


class EventWrite(BaseModel):
    event_id: str
    application_id: UUID
    environment: Environment
    service_id: UUID
    action: str
    outcome: Outcome
    actor: dict[str, Any]
    targets: list[dict[str, Any]]
    occurred_at: datetime
    received_at: datetime
    metadata: dict[str, Any] | None


class EventRecord(EventWrite):
    id: UUID


class AlertWrite(BaseModel):
    application_id: UUID
    environment: Environment
    service_id: UUID
    rule_code: str
    actor_id: str
    severity: str
    status: AlertStatus = "open"
    title: str
    description: str
    failure_count: int
    window_start: datetime
    window_end: datetime
    first_seen_at: datetime
    last_seen_at: datetime


class AlertRecord(AlertWrite):
    id: UUID
    created_at: datetime
    updated_at: datetime


class ServiceInfo(BaseModel):
    id: UUID
    source_id: str
    name: str


class ApplicationRecord(BaseModel):
    id: UUID
    name: str
    services: list[ServiceInfo]


class ApiKeyRecord(BaseModel):
    """Public metadata of an API key. The secret and its hash are never returned."""

    key_id: str
    application_id: UUID
    environment: Environment
    status: Literal["active", "revoked"]
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus


class UploadRejection(BaseModel):
    line: int
    error: str


class UploadResult(BaseModel):
    received: int
    created: int
    duplicates: int
    rejected: list[UploadRejection]


class CloudAlertWrite(BaseModel):
    """An alert raised by Azure Monitor and delivered to our webhook."""

    azure_alert_id: str = Field(min_length=1, max_length=400)
    rule_name: str = Field(min_length=1, max_length=200)
    severity: Literal["low", "medium", "high", "critical"]
    monitor_condition: Literal["Fired", "Resolved"]
    description: str | None = Field(default=None, max_length=2000)
    application_id: str | None = None
    environment: str | None = Field(default=None, max_length=10)
    service_id: str | None = None
    actor_id: str | None = None
    dimensions: dict[str, str] = {}
    fired_at: datetime
    resolved_at: datetime | None = None
    results_link: str | None = None


class CloudAlertRecord(CloudAlertWrite):
    id: UUID
    received_at: datetime
    updated_at: datetime
