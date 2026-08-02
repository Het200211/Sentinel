"""Triage API (§7.1, §10.6) — runs the Triage Agent in isolation against
an existing alert and returns the structured triage assessment plus the
AgentRun record for the "glass box" trace.

Deliberately calls `TriageAgent` directly rather than the full graph
(`app/agents/graph.py`) — per §10.6 ("test each in isolation before
wiring the next"), this endpoint exists to exercise Triage on its own.
The full multi-agent pipeline is exposed separately by
`POST /{alert_id}/run-pipeline` in `app/api/pipeline.py`.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.triage import TriageAgent
from app.core.db import get_session
from app.models.alert import Alert
from app.models.enums import AlertStatus

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])


class ToolCallRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    tool_name: str
    arguments: dict
    result: dict
    success: bool
    error: str | None


class TriageResponse(BaseModel):
    agent_run_id: str
    severity: str
    confidence: float
    is_likely_false_positive: bool
    reasoning: str
    suggested_mitre_techniques: list[str]
    model_version: str
    tokens_used: int
    latency_ms: int


@router.post("/{alert_id}/triage", response_model=TriageResponse, status_code=201)
async def triage_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    triage_output, agent_run = await TriageAgent().triage(alert, session)

    alert.status = AlertStatus.TRIAGED
    await session.commit()

    return TriageResponse(
        agent_run_id=agent_run.id,
        severity=triage_output.severity.value,
        confidence=triage_output.confidence,
        is_likely_false_positive=triage_output.is_likely_false_positive,
        reasoning=triage_output.reasoning,
        suggested_mitre_techniques=triage_output.suggested_mitre_techniques,
        model_version=agent_run.model_version,
        tokens_used=agent_run.tokens_used,
        latency_ms=agent_run.latency_ms,
    )
