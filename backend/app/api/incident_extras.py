"""Incident-scoped read endpoints that support the frontend (§9): the
agent trace ("glass box") viewer, the alerts belonging to an incident,
the latest generated report, and report export as Markdown/PDF.

Kept separate from `app/api/incidents.py` (basic CRUD, Phase 2) since
these are read-only aggregation views assembled from `AgentRun` records
rather than new persisted resources.
"""
import io
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.agent_run import AgentRun
from app.models.alert import Alert
from app.models.incident import Incident
from app.schemas.agent_run import AgentRunRead
from app.schemas.alert import AlertRead

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

# Agent-graph execution order, for sorting the trace view deterministically
# even when two runs share a started_at timestamp (e.g. sub-millisecond
# ties under SQLite's DATETIME precision).
_AGENT_ORDER = {"triage": 0, "enrichment": 1, "correlation": 2, "report_writer": 3, "recommendation": 4}


async def _get_incident_or_404(incident_id: str, session: AsyncSession) -> Incident:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


async def _alerts_for_incident(incident_id: str, session: AsyncSession) -> list[Alert]:
    result = await session.execute(
        select(Alert).where(Alert.incident_id == incident_id).order_by(Alert.created_at.asc())
    )
    return list(result.scalars().all())


async def _agent_runs_for_incident(incident_id: str, session: AsyncSession) -> list[AgentRun]:
    """AgentRun rows aren't all tagged with `incident_id` directly (only
    the Recommendation Agent's run is, since incidents are usually
    created mid-pipeline by Correlation) — most carry the originating
    `alert_id`/`anchor_alert_id` in their JSON `input_snapshot` instead.
    So: fetch every alert belonging to this incident, then match runs by
    either FK `incident_id` or by alert-id membership in
    `input_snapshot`. Fine at this project's demo scale (dozens-hundreds
    of rows); would need a real `incident_id` FK column on every agent
    run at production scale.
    """
    alerts = await _alerts_for_incident(incident_id, session)
    alert_ids = {a.id for a in alerts}

    result = await session.execute(select(AgentRun))
    all_runs = result.scalars().all()

    matched = []
    for run in all_runs:
        if run.incident_id == incident_id:
            matched.append(run)
            continue
        snapshot = run.input_snapshot or {}
        candidate_ids = {snapshot.get("alert_id"), snapshot.get("anchor_alert_id")}
        candidate_ids.update(snapshot.get("alert_ids") or [])
        if candidate_ids & alert_ids:
            matched.append(run)

    matched.sort(key=lambda r: (r.started_at, _AGENT_ORDER.get(r.agent_name, 99)))
    return matched


@router.get("/{incident_id}/alerts", response_model=list[AlertRead])
async def get_incident_alerts(incident_id: str, session: AsyncSession = Depends(get_session)):
    await _get_incident_or_404(incident_id, session)
    return await _alerts_for_incident(incident_id, session)


@router.get("/{incident_id}/agent-runs", response_model=list[AgentRunRead])
async def get_incident_agent_runs(incident_id: str, session: AsyncSession = Depends(get_session)):
    """The "glass box" trace: every agent-graph node invoked for this
    incident, in execution order, with its full input snapshot and
    validated output — including tool calls implicitly visible via the
    enrichment/correlation output fields. Powers the Incident Detail
    view's expandable reasoning timeline (§9)."""
    await _get_incident_or_404(incident_id, session)
    return await _agent_runs_for_incident(incident_id, session)


@router.get("/{incident_id}/report")
async def get_incident_report(incident_id: str, session: AsyncSession = Depends(get_session)):
    """Latest Report Writer Agent output for this incident (the most
    recent `report_writer` AgentRun matched to it), for the Incident
    Detail view's report panel and for report export."""
    await _get_incident_or_404(incident_id, session)
    runs = await _agent_runs_for_incident(incident_id, session)
    report_runs = [r for r in runs if r.agent_name == "report_writer"]
    if not report_runs:
        raise HTTPException(status_code=404, detail="No report has been generated for this incident yet")
    latest = report_runs[-1]
    return {"agent_run_id": latest.id, "generated_at": latest.ended_at, **latest.output}


def _render_report_markdown(incident_id: str, report: dict) -> str:
    lines = [
        f"# Incident Report — {incident_id}",
        "",
        f"_Generated: {report.get('generated_at')}_",
        "",
        "## Executive Summary",
        report.get("executive_summary", ""),
        "",
        "## Timeline",
    ]
    lines += [f"- {entry}" for entry in report.get("timeline", [])] or ["- (none recorded)"]
    lines += ["", "## Indicators of Compromise"]
    iocs = report.get("indicators_of_compromise", [])
    if iocs:
        lines += ["| Value | Type |", "|---|---|"]
        lines += [f"| `{ioc['value']}` | {ioc['ioc_type']} |" for ioc in iocs]
    else:
        lines.append("(none recorded)")
    lines += ["", "## MITRE ATT&CK Mapping"]
    lines += [f"- {t}" for t in report.get("mitre_attack_mapping", [])] or ["- (none recorded)"]
    lines += [
        "",
        "## Impact Assessment",
        report.get("impact_assessment", ""),
        "",
        "## Recommended Remediation",
        report.get("recommended_remediation", ""),
        "",
        "## Analyst Notes",
        report.get("analyst_notes") or "_(none added yet)_",
        "",
    ]
    return "\n".join(lines)


def _wrap_long_tokens(text: str, max_len: int = 90) -> str:
    """fpdf2 raises if a single unbroken run of characters (e.g. a long
    hash, URL, or table cell value with no spaces) exceeds the page's
    printable width. Insert soft breaks every `max_len` characters into
    any token that long so PDF export degrades gracefully instead of
    raising a 500."""
    words = text.split(" ")
    wrapped = []
    for word in words:
        if len(word) > max_len:
            wrapped.append(" ".join(word[i : i + max_len] for i in range(0, len(word), max_len)))
        else:
            wrapped.append(word)
    return " ".join(wrapped)


@router.get("/{incident_id}/export")
async def export_incident_report(
    incident_id: str,
    format: str = "markdown",
    session: AsyncSession = Depends(get_session),
):
    """Report export (§9: "download incident report as PDF/Markdown").
    `format` is `markdown` (default) or `pdf`."""
    await _get_incident_or_404(incident_id, session)
    runs = await _agent_runs_for_incident(incident_id, session)
    report_runs = [r for r in runs if r.agent_name == "report_writer"]
    if not report_runs:
        raise HTTPException(status_code=404, detail="No report has been generated for this incident yet")
    latest = report_runs[-1]
    report = {"generated_at": latest.ended_at, **latest.output}

    markdown = _render_report_markdown(incident_id, report)

    if format == "markdown":
        return Response(
            content=markdown,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.md"'},
        )
    if format == "pdf":
        from fpdf import FPDF  # local import — optional-feature dependency, not core

        pdf = FPDF()
        pdf.add_page()

        def _line(text: str, size: int = 11, bold: bool = False) -> None:
            # fpdf2's core-font Latin-1 encoding can't render every
            # character an LLM might produce (smart quotes, em dashes,
            # etc.) — degrade those to '?' rather than raise. Wrap any
            # single unbroken token (long hash/URL/table value) that
            # would otherwise exceed the printable page width, and skip
            # multi_cell entirely for a blank line (fpdf2 raises on a
            # genuinely empty string).
            pdf.set_font("Helvetica", style="B" if bold else "", size=size)
            safe_text = text.encode("latin-1", "replace").decode("latin-1")
            safe_text = _wrap_long_tokens(safe_text, max_len=60)
            if not safe_text.strip():
                pdf.ln(6)
            else:
                # fpdf2 leaves `x` wherever the previous multi_cell ended
                # rather than resetting it to the left margin, so a
                # `width=0` ("use remaining width") call right after can
                # compute a near-zero/negative width and raise. Reset `x`
                # explicitly before every line.
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(0, 6, safe_text)

        _line(f"Incident Report — {incident_id}", size=16, bold=True)
        _line(f"Generated: {report.get('generated_at')}", size=9)
        _line("")

        _line("Executive Summary", size=13, bold=True)
        _line(report.get("executive_summary", ""))
        _line("")

        _line("Timeline", size=13, bold=True)
        for entry in report.get("timeline", []) or ["(none recorded)"]:
            _line(f"- {entry}")
        _line("")

        _line("Indicators of Compromise", size=13, bold=True)
        iocs = report.get("indicators_of_compromise", [])
        if iocs:
            for ioc in iocs:
                _line(f"- [{ioc['ioc_type']}] {ioc['value']}")
        else:
            _line("(none recorded)")
        _line("")

        _line("MITRE ATT&CK Mapping", size=13, bold=True)
        for technique in report.get("mitre_attack_mapping", []) or ["(none recorded)"]:
            _line(f"- {technique}")
        _line("")

        _line("Impact Assessment", size=13, bold=True)
        _line(report.get("impact_assessment", ""))
        _line("")

        _line("Recommended Remediation", size=13, bold=True)
        _line(report.get("recommended_remediation", ""))
        _line("")

        _line("Analyst Notes", size=13, bold=True)
        _line(report.get("analyst_notes") or "(none added yet)")

        buffer = io.BytesIO(pdf.output())
        buffer.seek(0)
        return StreamingResponse(
            buffer,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.pdf"'},
        )
    raise HTTPException(status_code=400, detail="format must be 'markdown' or 'pdf'")
