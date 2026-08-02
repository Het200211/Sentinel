"""Tests for the Triage Agent in mock mode (§7.1, §12) — the default mode
with placeholder Anthropic keys. Verifies structured output, persisted
AgentRun/ToolCall trace records, category-based classification, and the
false-positive fallback for unrecognized categories.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.agents.triage import TriageAgent
from app.models.alert import Alert
from app.models.tool_call import ToolCall


def _make_alert(alert_id: str, category: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic {category} alert"},
        event_time=datetime.now(timezone.utc),
        severity_raw=category,
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=["T1110"] if category == "brute_force" else [],
    )


@pytest.mark.asyncio
async def test_triage_mock_mode_produces_valid_output(isolated_db_sessionmaker):
    alert = _make_alert("triage-1", "brute_force", hosts=["web-01"], users=["jdoe"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = TriageAgent()
        assert agent.llm.is_mock is True

        output, agent_run = await agent.triage(alert, session)

        assert output.severity.value == "medium"
        assert output.is_likely_false_positive is False
        assert output.suggested_mitre_techniques == ["T1110"]
        assert agent_run.model_version == "mock"
        assert agent_run.agent_name == "triage"
        assert agent_run.tokens_used == 0


@pytest.mark.asyncio
async def test_triage_persists_tool_calls(isolated_db_sessionmaker):
    alert = _make_alert("triage-2", "data_exfiltration", hosts=["db-primary"], users=["rjohnson"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = TriageAgent()
        output, agent_run = await agent.triage(alert, session)

        result = await session.execute(
            select(ToolCall).where(ToolCall.agent_run_id == agent_run.id)
        )
        tool_calls = result.scalars().all()
        tool_names = {tc.tool_name for tc in tool_calls}
        assert "get_asset_context" in tool_names
        assert "get_user_context" in tool_names
        assert "lookup_similar_past_incidents" in tool_names
        assert all(tc.success for tc in tool_calls)


@pytest.mark.asyncio
async def test_triage_unknown_category_flags_likely_false_positive(isolated_db_sessionmaker):
    alert = _make_alert("triage-3", "totally_unrecognized_category")
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = TriageAgent()
        output, _ = await agent.triage(alert, session)

        assert output.is_likely_false_positive is True
        assert output.severity.value == "low"


@pytest.mark.asyncio
async def test_triage_severity_mapping_per_category(isolated_db_sessionmaker):
    expected = {
        "brute_force": "medium",
        "suspicious_outbound": "high",
        "malware_edr": "critical",
        "data_exfiltration": "critical",
        "privilege_escalation": "high",
        "phishing_reported": "medium",
    }
    async with isolated_db_sessionmaker() as session:
        agent = TriageAgent()
        for category, expected_severity in expected.items():
            alert = _make_alert(f"triage-cat-{category}", category)
            session.add(alert)
            await session.flush()
            output, _ = await agent.triage(alert, session)
            assert output.severity.value == expected_severity, category
