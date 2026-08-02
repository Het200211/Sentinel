"""Tests for the Report Writer Agent in mock mode (§7.4, §12).

Covers: context gathering (single alert vs. multi-alert incident), the
mock brain producing a report whose every IOC claim traces back to real
alert entities (so the hallucination check trivially passes for the mock
path), AgentRun/ToolCall persistence, and — the specific failure-mode
proof the user asked for — that `check_report_for_hallucinations` (wired
in as `extra_check`) actually rejects a report containing a fabricated
IOC when driven through the full `ReportWriterAgent.write_report` path,
not just unit-tested in isolation.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import select

from app.agents.llm_client import AgentRunResult, ToolCallRecord
from app.agents.report_writer import ReportWriterAgent
from app.agents.schemas import IOCClaim, ReportOutput
from app.agents.structured_output import SchemaValidationFailure
from app.models.agent_run import AgentRun
from app.models.alert import Alert
from app.models.enrichment_result import EnrichmentResult
from app.models.incident import Incident
from app.models.tool_call import ToolCall

BASE_TIME = datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_alert(alert_id: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic alert {alert_id}"},
        event_time=BASE_TIME,
        severity_raw="brute_force",
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=["T1110"],
    )


@pytest.mark.asyncio
async def test_write_report_single_alert_no_incident(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-alert-1", ips=["203.0.113.5"])
        session.add(alert)
        await session.flush()

        agent = ReportWriterAgent()
        output, agent_run = await agent.write_report(alert, session)

        assert isinstance(output, ReportOutput)
        assert output.analyst_notes == ""
        assert any(c.value == "203.0.113.5" for c in output.indicators_of_compromise)

        result = await session.execute(select(AgentRun).where(AgentRun.id == agent_run.id))
        assert result.scalar_one().agent_name == "report_writer"


@pytest.mark.asyncio
async def test_write_report_gathers_all_alerts_in_incident(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        incident = Incident()
        session.add(incident)
        await session.flush()

        anchor = _make_alert("rw-anchor-2", ips=["203.0.113.5"])
        related = _make_alert("rw-related-2", hosts=["ws-9"])
        anchor.incident_id = incident.id
        related.incident_id = incident.id
        session.add(anchor)
        session.add(related)
        await session.flush()

        agent = ReportWriterAgent()
        output, _ = await agent.write_report(anchor, session)

        # Both alerts' entities should be reachable in the report — the
        # timeline should mention both alert IDs, proving the full
        # incident context (not just the anchor) was gathered.
        timeline_text = " ".join(output.timeline)
        assert "rw-anchor-2" in timeline_text
        assert "rw-related-2" in timeline_text
        assert any(c.value == "203.0.113.5" for c in output.indicators_of_compromise)
        assert any(c.value == "ws-9" for c in output.indicators_of_compromise)


@pytest.mark.asyncio
async def test_write_report_persists_tool_calls_and_agent_run(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-alert-3", ips=["198.51.100.9"])
        session.add(alert)
        await session.flush()

        agent = ReportWriterAgent()
        _, agent_run = await agent.write_report(alert, session)

        result = await session.execute(select(ToolCall).where(ToolCall.agent_run_id == agent_run.id))
        # The mock brain doesn't call any tools (context is already
        # gathered directly from the DB), so this should be empty — not
        # an error, just confirms no phantom tool calls are recorded.
        assert result.scalars().all() == []


@pytest.mark.asyncio
async def test_write_report_includes_enrichment_context_in_impact_assessment(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-alert-4", ips=["203.0.113.99"])
        session.add(alert)
        await session.flush()

        enrichment = EnrichmentResult(
            alert_id=alert.id,
            source="virustotal",
            raw_response={"malicious": True},
            risk_score=95.0,
        )
        session.add(enrichment)
        await session.flush()

        agent = ReportWriterAgent()
        output, _ = await agent.write_report(alert, session)

        assert "95" in output.impact_assessment


@pytest.mark.asyncio
async def test_hallucination_check_actually_rejects_fabricated_report(isolated_db_sessionmaker):
    """The specific failure-mode proof requested: drive a fabricated IOC
    through the *real* `write_report` call path (not a standalone unit
    test of the checker function) and confirm the run fails loudly after
    the retry, exactly like a schema validation failure would.
    """
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rw-alert-5", ips=["203.0.113.5"])
        session.add(alert)
        await session.flush()

        fabricated_report = {
            "executive_summary": "A fabricated summary.",
            "timeline": ["Something happened."],
            "indicators_of_compromise": [
                {"value": "9.9.9.9", "ioc_type": "ip"}  # not present anywhere in source data
            ],
            "mitre_attack_mapping": ["T1110"],
            "impact_assessment": "Impact.",
            "recommended_remediation": "Remediate.",
            "analyst_notes": "",
        }

        async def fake_mock_brain(tool_executor, session_arg):
            return fabricated_report, []

        with patch(
            "app.agents.report_writer._build_mock_brain",
            return_value=fake_mock_brain,
        ):
            agent = ReportWriterAgent()
            with pytest.raises(SchemaValidationFailure) as exc_info:
                await agent.write_report(alert, session)

            assert "9.9.9.9" in str(exc_info.value)
            assert "fabricated" in str(exc_info.value)

        # No AgentRun should have been committed for a run that never
        # produced a valid, checked-and-passed output.
        result = await session.execute(select(AgentRun).where(AgentRun.agent_name == "report_writer"))
        assert result.scalars().all() == []
