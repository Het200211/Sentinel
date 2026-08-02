"""Tests for the Enrichment/Threat-Intel Agent in mock mode (§7.2, §12).
Verifies selective tool use (no tools called when no hash/IP present),
structured output, persisted AgentRun/ToolCall trace, and that real
EnrichmentResult rows are written for every indicator actually looked up.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.agents.enrichment_agent import EnrichmentAgent
from app.models.alert import Alert
from app.models.enrichment_result import EnrichmentResult
from app.models.tool_call import ToolCall


def _make_alert(alert_id: str, category: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic {category} alert"},
        event_time=datetime.now(timezone.utc),
        severity_raw=category,
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=[],
    )


@pytest.mark.asyncio
async def test_enrichment_no_entities_calls_no_tools(isolated_db_sessionmaker):
    alert = _make_alert("enrich-1", "privilege_escalation", hosts=["db-1"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = EnrichmentAgent()
        assert agent.llm.is_mock is True

        output, agent_run = await agent.enrich(alert, session)

        assert output.indicators == []
        assert output.any_indicator_malicious is False
        assert output.overall_risk_score == 0.0
        assert "no hash or ip" in output.summary.lower()

        result = await session.execute(select(ToolCall).where(ToolCall.agent_run_id == agent_run.id))
        assert result.scalars().all() == []

        result = await session.execute(select(EnrichmentResult).where(EnrichmentResult.alert_id == alert.id))
        assert result.scalars().all() == []


@pytest.mark.asyncio
async def test_enrichment_ip_entity_calls_all_four_ip_tools_and_persists_results(isolated_db_sessionmaker):
    alert = _make_alert("enrich-2", "suspicious_outbound", ips=["198.51.100.23"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = EnrichmentAgent()
        output, agent_run = await agent.enrich(alert, session)

        assert len(output.indicators) == 1
        indicator = output.indicators[0]
        assert indicator.indicator == "198.51.100.23"
        assert indicator.indicator_type == "ip"
        assert set(indicator.sources_checked) == {"virustotal", "abuseipdb", "otx", "geoip"}

        tc_result = await session.execute(select(ToolCall).where(ToolCall.agent_run_id == agent_run.id))
        tool_names = {tc.tool_name for tc in tc_result.scalars().all()}
        assert tool_names == {"virustotal_lookup", "abuseipdb_lookup", "otx_lookup", "geoip_lookup"}

        er_result = await session.execute(select(EnrichmentResult).where(EnrichmentResult.alert_id == alert.id))
        # EnrichmentResult.source is stored via a plain String(32) column
        # (not a SQLAlchemy Enum type), so a value freshly read back from
        # the DB is a plain str, not an EnrichmentSource instance — same
        # behavior already relied on elsewhere in this codebase.
        er_sources = {er.source for er in er_result.scalars().all()}
        assert er_sources == {"virustotal", "abuseipdb", "otx", "geoip"}


@pytest.mark.asyncio
async def test_enrichment_hash_entity_only_calls_hash_relevant_tools(isolated_db_sessionmaker):
    alert = _make_alert("enrich-3", "malware_edr", hashes=["d41d8cd98f00b204e9800998ecf8427e"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = EnrichmentAgent()
        output, agent_run = await agent.enrich(alert, session)

        assert len(output.indicators) == 1
        assert output.indicators[0].indicator_type == "hash"
        # Selective tool use: AbuseIPDB and GeoIP are IP-only sources and
        # must NOT be called for a hash-only alert.
        assert set(output.indicators[0].sources_checked) == {"virustotal", "otx"}

        tc_result = await session.execute(select(ToolCall).where(ToolCall.agent_run_id == agent_run.id))
        tool_names = {tc.tool_name for tc in tc_result.scalars().all()}
        assert "abuseipdb_lookup" not in tool_names
        assert "geoip_lookup" not in tool_names
        assert tool_names == {"virustotal_lookup", "otx_lookup"}


@pytest.mark.asyncio
async def test_enrichment_agent_run_persisted_with_mock_metadata(isolated_db_sessionmaker):
    alert = _make_alert("enrich-4", "data_exfiltration", ips=["203.0.113.5"])
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        agent = EnrichmentAgent()
        _, agent_run = await agent.enrich(alert, session)

        assert agent_run.agent_name == "enrichment"
        assert agent_run.model_version == "mock"
        assert agent_run.tokens_used == 0
