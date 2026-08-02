"""Recommendation Agent API (§7.5, §10.6) — runs the Recommendation Agent
in isolation against an existing alert, mirroring the pattern used for
`app/api/triage.py`, `app/api/enrichment_agent.py`,
`app/api/correlation_agent.py`, and `app/api/report_writer.py`.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.recommendation_agent import RecommendationAgent
from app.core.db import get_session
from app.models.alert import Alert

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])


class RecommendationResponse(BaseModel):
    agent_run_id: str
    approval_id: str
    recommended_action: str
    confidence: float
    reasoning: str
    approval_decision: str
    incident_id: str
    model_version: str
    tokens_used: int
    latency_ms: int


@router.post("/{alert_id}/recommend", response_model=RecommendationResponse, status_code=201)
async def recommend_action(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    output, agent_run, approval = await RecommendationAgent().recommend(alert, session)

    return RecommendationResponse(
        agent_run_id=agent_run.id,
        approval_id=approval.id,
        recommended_action=output.recommended_action.value,
        confidence=output.confidence,
        reasoning=output.reasoning,
        approval_decision=approval.decision.value if hasattr(approval.decision, "value") else approval.decision,
        incident_id=approval.incident_id,
        model_version=agent_run.model_version,
        tokens_used=agent_run.tokens_used,
        latency_ms=agent_run.latency_ms,
    )
