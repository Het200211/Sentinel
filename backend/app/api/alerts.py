"""Basic CRUD API for Alerts (§10.2). Ingestion-specific normalization
adapters and the webhook endpoint are added in Phase 3 — this router is
deliberately minimal: list/get/create/update/delete against the canonical
Alert model.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.alert import Alert
from app.schemas.alert import AlertCreate, AlertRead, AlertUpdate

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post("", response_model=AlertRead, status_code=201)
async def create_alert(payload: AlertCreate, session: AsyncSession = Depends(get_session)):
    alert = Alert(
        source=payload.source,
        raw_payload=payload.raw_payload,
        event_time=payload.event_time,
        severity_raw=payload.severity_raw,
        entities=payload.entities.model_dump(),
        mitre_technique_guess=payload.mitre_technique_guess,
    )
    session.add(alert)
    await session.commit()
    await session.refresh(alert)
    return alert


@router.get("", response_model=list[AlertRead])
async def list_alerts(
    limit: int = 50,
    offset: int = 0,
    session: AsyncSession = Depends(get_session),
):
    result = await session.execute(
        select(Alert).order_by(Alert.created_at.desc()).limit(limit).offset(offset)
    )
    return result.scalars().all()


@router.get("/{alert_id}", response_model=AlertRead)
async def get_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertRead)
async def update_alert(
    alert_id: str, payload: AlertUpdate, session: AsyncSession = Depends(get_session)
):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(alert, field, value)
    await session.commit()
    await session.refresh(alert)
    return alert


@router.delete("/{alert_id}", status_code=204)
async def delete_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    await session.delete(alert)
    await session.commit()
