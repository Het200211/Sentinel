"""Pydantic v2 schemas for Incident."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import IncidentStatus, Severity


class IncidentCreate(BaseModel):
    """Payload for manually creating an incident. In later phases,
    incidents are usually created by the Correlation Agent rather than
    directly via this endpoint, but manual creation stays available for
    analysts and for CRUD testing."""
    severity: Severity | None = None
    status: IncidentStatus = IncidentStatus.NEW
    assigned_analyst: str | None = None
    alert_ids: list[str] = []


class IncidentUpdate(BaseModel):
    severity: Severity | None = None
    status: IncidentStatus | None = None
    assigned_analyst: str | None = None


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    severity: Severity | None
    status: IncidentStatus
    assigned_analyst: str | None
    created_at: datetime
    updated_at: datetime
