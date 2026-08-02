"""Alert — canonical, OCSF-inspired schema for a single normalized security
event (§4). Raw payloads from any source adapter are mapped into this
shape before anything else touches them.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.core.db import Base
from app.models.enums import AlertStatus


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    # Where the alert came from (e.g. "synthetic_generator", "webhook:elastic_ecs")
    source: Mapped[str] = mapped_column(String(128), nullable=False)

    # Full original payload as received, before normalization — kept for
    # audit/hallucination-check purposes (§8) so every claim can be traced
    # back to real source data.
    raw_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    severity_raw: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # Entities involved: IPs, hostnames, usernames, file hashes, etc.
    # Structured as {"ips": [...], "hosts": [...], "users": [...], "hashes": [...]}
    entities: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    # Agent's best-guess MITRE technique IDs, e.g. ["T1110", "T1059.001"]
    mitre_technique_guess: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    status: Mapped[AlertStatus] = mapped_column(
        String(32), nullable=False, default=AlertStatus.NEW
    )

    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id"), nullable=True
    )
    incident: Mapped["Incident | None"] = relationship(back_populates="alerts")

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
