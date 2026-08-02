"""Pipeline API (§7, §10.6) — runs the full agent graph (Triage ->
conditional -> Enrichment -> conditional -> Correlation -> Report Writer)
against an existing alert in one call, for exercising the wired-up graph
end-to-end rather than one node at a time. `app/api/triage.py`,
`app/api/enrichment_agent.py`, `app/api/correlation_agent.py`, and
`app/api/report_writer.py` remain the per-node isolation endpoints.
"""
import asyncio

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.graph import run_graph
from app.core.config import settings
from app.core.db import get_session
from app.models.alert import Alert
from app.models.enums import AlertStatus

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])

# Caps concurrent in-flight agent-graph runs within this process (see
# `settings.max_concurrent_pipeline_runs` and README.md's `worker/`
# limitation entry). Requests beyond the cap queue on this semaphore
# rather than all hitting the DB/LLM at once — a lightweight mitigation
# for the lack of a real task queue, not a replacement for one.
_pipeline_semaphore = asyncio.Semaphore(settings.max_concurrent_pipeline_runs)


class IndicatorAssessmentRead(BaseModel):
    indicator: str
    indicator_type: str
    sources_checked: list[str]
    risk_score: float | None
    is_malicious: bool


class IndicatorClaimRead(BaseModel):
    value: str
    ioc_type: str


class PipelineResponse(BaseModel):
    triage_agent_run_id: str
    severity: str
    confidence: float
    is_likely_false_positive: bool
    reasoning: str
    suggested_mitre_techniques: list[str]

    enrichment_skipped: bool
    enrichment_agent_run_id: str | None = None
    overall_risk_score: float | None = None
    any_indicator_malicious: bool | None = None
    indicators: list[IndicatorAssessmentRead] | None = None
    enrichment_summary: str | None = None

    correlation_skipped: bool
    correlation_agent_run_id: str | None = None
    is_same_incident: bool | None = None
    related_alert_ids: list[str] | None = None
    incident_id: str | None = None
    attack_chain_narrative: str | None = None

    report_agent_run_id: str
    executive_summary: str
    timeline: list[str]
    indicators_of_compromise: list[IndicatorClaimRead]
    mitre_attack_mapping: list[str]
    impact_assessment: str
    recommended_remediation: str
    analyst_notes: str

    recommendation_agent_run_id: str
    recommended_action: str
    recommendation_confidence: float
    recommendation_reasoning: str
    approval_id: str
    approval_decision: str


@router.post("/{alert_id}/run-pipeline", response_model=PipelineResponse, status_code=201)
async def run_pipeline(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Queue here rather than let every concurrent request run the full
    # (potentially 1-2 minute, in live mode) agent graph simultaneously —
    # see `_pipeline_semaphore` above and README.md's `worker/` entry.
    async with _pipeline_semaphore:
        state = await run_graph(alert, session)
    triage_output = state["triage_output"]
    triage_agent_run = state["triage_agent_run"]

    alert.status = AlertStatus.TRIAGED
    await session.commit()
    await session.refresh(alert)

    report_output = state["report_output"]
    report_agent_run = state["report_agent_run"]
    recommendation_output = state["recommendation_output"]
    recommendation_agent_run = state["recommendation_agent_run"]
    approval = state["approval"]

    response = PipelineResponse(
        triage_agent_run_id=triage_agent_run.id,
        severity=triage_output.severity.value,
        confidence=triage_output.confidence,
        is_likely_false_positive=triage_output.is_likely_false_positive,
        reasoning=triage_output.reasoning,
        suggested_mitre_techniques=triage_output.suggested_mitre_techniques,
        enrichment_skipped=state["enrichment_skipped"],
        correlation_skipped=state["correlation_skipped"],
        report_agent_run_id=report_agent_run.id,
        executive_summary=report_output.executive_summary,
        timeline=report_output.timeline,
        indicators_of_compromise=[
            IndicatorClaimRead(**c.model_dump()) for c in report_output.indicators_of_compromise
        ],
        mitre_attack_mapping=report_output.mitre_attack_mapping,
        impact_assessment=report_output.impact_assessment,
        recommended_remediation=report_output.recommended_remediation,
        analyst_notes=report_output.analyst_notes,
        recommendation_agent_run_id=recommendation_agent_run.id,
        recommended_action=recommendation_output.recommended_action.value,
        recommendation_confidence=recommendation_output.confidence,
        recommendation_reasoning=recommendation_output.reasoning,
        approval_id=approval.id,
        approval_decision=approval.decision.value if hasattr(approval.decision, "value") else approval.decision,
    )

    if not state["enrichment_skipped"]:
        enrichment_output = state["enrichment_output"]
        enrichment_agent_run = state["enrichment_agent_run"]
        response.enrichment_agent_run_id = enrichment_agent_run.id
        response.overall_risk_score = enrichment_output.overall_risk_score
        response.any_indicator_malicious = enrichment_output.any_indicator_malicious
        response.indicators = [IndicatorAssessmentRead(**i.model_dump()) for i in enrichment_output.indicators]
        response.enrichment_summary = enrichment_output.summary

    if not state["correlation_skipped"]:
        correlation_output = state["correlation_output"]
        correlation_agent_run = state["correlation_agent_run"]
        response.correlation_agent_run_id = correlation_agent_run.id
        response.is_same_incident = correlation_output.is_same_incident
        response.related_alert_ids = correlation_output.related_alert_ids
        response.attack_chain_narrative = correlation_output.attack_chain_narrative

    # `incident_id` must always be surfaced when one exists, not only when
    # Correlation ran: for a lone alert (no related alerts to correlate
    # against), Correlation is skipped but the Recommendation Agent still
    # lazily creates an Incident (§13.3 — every recommendation must land
    # against a real incident for the Approval to attach to). Re-fetch
    # from the DB rather than the possibly-stale in-memory `alert` object,
    # since the Recommendation Agent node commits its own session changes.
    await session.refresh(alert)
    response.incident_id = alert.incident_id

    return response
