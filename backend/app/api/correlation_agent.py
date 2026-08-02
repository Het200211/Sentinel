"""Correlation Agent API (§7.3, §10.6) — runs the Correlation Agent in
isolation against an existing "anchor" alert, mirroring the pattern used
for `app/api/triage.py` and `app/api/enrichment_agent.py`.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.correlation_agent import CorrelationAgent
from app.core.db import get_session
from app.models.alert import Alert

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])


class CorrelationAgentResponse(BaseModel):
    agent_run_id: str
    is_same_incident: bool
    related_alert_ids: list[str]
    confidence: float
    attack_chain_narrative: str
    incident_id: str | None
    model_version: str
    tokens_used: int
    latency_ms: int


@router.post("/{alert_id}/correlate", response_model=CorrelationAgentResponse, status_code=201)
async def correlate_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    output, agent_run = await CorrelationAgent().correlate(alert, session)
    await session.refresh(alert)

    return CorrelationAgentResponse(
        agent_run_id=agent_run.id,
        is_same_incident=output.is_same_incident,
        related_alert_ids=output.related_alert_ids,
        confidence=output.confidence,
        attack_chain_narrative=output.attack_chain_narrative,
        incident_id=alert.incident_id,
        model_version=agent_run.model_version,
        tokens_used=agent_run.tokens_used,
        latency_ms=agent_run.latency_ms,
    )
