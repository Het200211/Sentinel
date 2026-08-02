"""Enrichment/Threat-Intel Agent API (§7.2, §10.6) — runs the Enrichment
Agent in isolation against an existing alert, mirroring the pattern used
for `app/api/triage.py`. Exposed at `/agent-enrich` (distinct from
`app/api/enrichment.py`'s `/enrich`, Phase 4's non-agentic bulk
`EnrichmentService.enrich_alert` endpoint) — this one goes through the
selective, tool-use-driven Enrichment Agent instead.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.enrichment_agent import EnrichmentAgent
from app.core.db import get_session
from app.models.alert import Alert

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])


class IndicatorAssessmentRead(BaseModel):
    indicator: str
    indicator_type: str
    sources_checked: list[str]
    risk_score: float | None
    is_malicious: bool


class EnrichmentAgentResponse(BaseModel):
    agent_run_id: str
    overall_risk_score: float
    any_indicator_malicious: bool
    indicators: list[IndicatorAssessmentRead]
    summary: str
    model_version: str
    tokens_used: int
    latency_ms: int


@router.post("/{alert_id}/agent-enrich", response_model=EnrichmentAgentResponse, status_code=201)
async def enrich_alert(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    output, agent_run = await EnrichmentAgent().enrich(alert, session)

    return EnrichmentAgentResponse(
        agent_run_id=agent_run.id,
        overall_risk_score=output.overall_risk_score,
        any_indicator_malicious=output.any_indicator_malicious,
        indicators=[IndicatorAssessmentRead(**i.model_dump()) for i in output.indicators],
        summary=output.summary,
        model_version=agent_run.model_version,
        tokens_used=agent_run.tokens_used,
        latency_ms=agent_run.latency_ms,
    )
