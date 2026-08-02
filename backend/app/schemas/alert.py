"""Pydantic v2 schemas for Alert — request/response shapes for the API.
Distinct from the SQLAlchemy ORM model (app.models.alert.Alert) so DB
concerns (columns, relationships) stay separate from API contracts.
"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AlertStatus


class Entities(BaseModel):
    """Entities involved in an alert — IPs, hosts, users, hashes."""
    ips: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)


class AlertCreate(BaseModel):
    """Payload for creating an alert (used by ingestion in Phase 3, and
    directly for basic CRUD in Phase 2)."""
    source: str
    raw_payload: dict
    event_time: datetime
    severity_raw: str | None = None
    entities: Entities = Field(default_factory=Entities)
    mitre_technique_guess: list[str] = Field(default_factory=list)


class AlertUpdate(BaseModel):
    """Partial update — all fields optional."""
    severity_raw: str | None = None
    status: AlertStatus | None = None
    incident_id: str | None = None


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source: str
    raw_payload: dict
    event_time: datetime
    severity_raw: str | None
    entities: dict
    mitre_technique_guess: list[str]
    status: AlertStatus
    incident_id: str | None
    created_at: datetime
