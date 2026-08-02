"""Incident — a correlated grouping of one or more Alerts (§4). Severity
here is the agent-assessed value (distinct from each Alert's severity_raw
from the source), and status tracks the SOC workflow lifecycle.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.models.enums import IncidentStatus, Severity


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    severity: Mapped[Severity | None] = mapped_column(String(16), nullable=True)

    status: Mapped[IncidentStatus] = mapped_column(
        String(32), nullable=False, default=IncidentStatus.NEW
    )

    assigned_analyst: Mapped[str | None] = mapped_column(String(128), nullable=True)

    alerts: Mapped[list["Alert"]] = relationship(back_populates="incident")

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
