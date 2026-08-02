"""Basic CRUD API for Incidents (§10.2)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.alert import Alert
from app.models.incident import Incident
from app.schemas.incident import IncidentCreate, IncidentRead, IncidentUpdate

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


@router.post("", response_model=IncidentRead, status_code=201)
async def create_incident(payload: IncidentCreate, session: AsyncSession = Depends(get_session)):
    incident = Incident(
        severity=payload.severity,
        status=payload.status,
        assigned_analyst=payload.assigned_analyst,
    )
    session.add(incident)
    await session.flush()  # assigns incident.id before linking alerts

    if payload.alert_ids:
        result = await session.execute(select(Alert).where(Alert.id.in_(payload.alert_ids)))
        for alert in result.scalars().all():
            alert.incident_id = incident.id

    await session.commit()
    await session.refresh(incident)
    return incident


@router.get("", response_model=list[IncidentRead])
async def list_incidents(
    limit: int = 50,
    offset: int = 0,
    session: AsyncSession = Depends(get_session),
):
    result = await session.execute(
        select(Incident).order_by(Incident.created_at.desc()).limit(limit).offset(offset)
    )
    return result.scalars().all()


@router.get("/{incident_id}", response_model=IncidentRead)
async def get_incident(incident_id: str, session: AsyncSession = Depends(get_session)):
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch("/{incident_id}", response_model=IncidentRead)
async def update_incident(
    incident_id: str, payload: IncidentUpdate, session: AsyncSession = Depends(get_session)
):
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(incident, field, value)
    await session.commit()
    await session.refresh(incident)
    return incident


@router.delete("/{incident_id}", status_code=204)
async def delete_incident(incident_id: str, session: AsyncSession = Depends(get_session)):
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    await session.delete(incident)
    await session.commit()
