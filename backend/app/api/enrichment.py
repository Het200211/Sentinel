"""Enrichment API (§6, §10.4) — triggers selective enrichment for an
existing alert and returns the created EnrichmentResult rows.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.enrichment.service import EnrichmentService
from app.models.alert import Alert
from app.models.enums import EnrichmentSource

router = APIRouter(prefix="/api/v1/alerts", tags=["enrichment"])


class EnrichmentResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    source: EnrichmentSource
    raw_response: dict
    risk_score: float | None
    ttl_seconds: int


@router.post("/{alert_id}/enrich", response_model=list[EnrichmentResultRead], status_code=201)
async def enrich_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    service = EnrichmentService()
    results = await service.enrich_alert(alert, session)
    return results
