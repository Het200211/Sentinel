"""Report Writer Agent API (§7.4, §10.6) — runs the Report Writer Agent
in isolation against an existing "anchor" alert, mirroring the pattern
used for `app/api/triage.py`, `app/api/enrichment_agent.py`, and
`app/api/correlation_agent.py`.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.report_writer import ReportWriterAgent
from app.agents.schemas import IOCClaim
from app.core.db import get_session
from app.models.alert import Alert

router = APIRouter(prefix="/api/v1/alerts", tags=["agents"])


class IOCClaimRead(BaseModel):
    value: str
    ioc_type: str


class ReportWriterResponse(BaseModel):
    agent_run_id: str
    executive_summary: str
    timeline: list[str]
    indicators_of_compromise: list[IOCClaimRead]
    mitre_attack_mapping: list[str]
    impact_assessment: str
    recommended_remediation: str
    analyst_notes: str
    model_version: str
    tokens_used: int
    latency_ms: int


@router.post("/{alert_id}/write-report", response_model=ReportWriterResponse, status_code=201)
async def write_report(alert_id: str, session: AsyncSession = Depends(get_session)):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    output, agent_run = await ReportWriterAgent().write_report(alert, session)

    return ReportWriterResponse(
        agent_run_id=agent_run.id,
        executive_summary=output.executive_summary,
        timeline=output.timeline,
        indicators_of_compromise=[IOCClaimRead(**c.model_dump()) for c in output.indicators_of_compromise],
        mitre_attack_mapping=output.mitre_attack_mapping,
        impact_assessment=output.impact_assessment,
        recommended_remediation=output.recommended_remediation,
        analyst_notes=output.analyst_notes,
        model_version=agent_run.model_version,
        tokens_used=agent_run.tokens_used,
        latency_ms=agent_run.latency_ms,
    )
