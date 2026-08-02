"""EnrichmentResult — cached output of a threat-intel lookup for an Alert
(§4, §6). Cached with a TTL so repeated enrichment doesn't hit rate limits
or re-spend on paid API calls.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON

from app.core.db import Base
from app.models.enums import EnrichmentSource


class EnrichmentResult(Base):
    __tablename__ = "enrichment_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    alert_id: Mapped[str] = mapped_column(String(36), ForeignKey("alerts.id"), nullable=False)

    source: Mapped[EnrichmentSource] = mapped_column(String(32), nullable=False)

    raw_response: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=3600)

    cached_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
