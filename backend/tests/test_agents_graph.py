"""Tests for the agent graph wiring (§7, §10.6) — LangGraph state graph
with Triage -> conditional -> Enrichment -> conditional -> Correlation ->
Report Writer. Recommendation node is added in a later phase.
"""
from datetime import datetime, timezone

import pytest

from app.agents.graph import (
    SentinelGraphState,
    _route_after_triage,
    _route_to_correlation,
    _skip_correlation_node,
    _skip_enrichment_node,
    build_graph,
    run_graph,
)
from app.agents.schemas import TriageOutput
from app.models.alert import Alert


def _alert(alert_id: str, category: str, entities: dict) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        severity_raw=category,
        raw_payload={},
        event_time=datetime.now(timezone.utc),
        entities=entities,
        mitre_technique_guess=["T1110"],
    )


@pytest.mark.asyncio
async def test_run_graph_recognized_category_runs_enrichment(isolated_db_sessionmaker):
    alert = _alert(
        "graph-test-1",
        "brute_force",
        {"ips": [], "hosts": [], "users": [], "hashes": []},
    )
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        state = await run_graph(alert, session)

        assert "triage_output" in state
        assert "triage_agent_run" in state
        assert state["triage_output"].severity.value == "medium"
        assert state["triage_agent_run"].agent_name == "triage"
        # brute_force is a recognized category -> not a false positive ->
        # the conditional edge must route to Enrichment, not skip it.
        assert state["enrichment_skipped"] is False
        assert "enrichment_output" in state
        assert "enrichment_agent_run" in state
        assert state["enrichment_agent_run"].agent_name == "enrichment"
        # This is the only alert in the DB -> Correlation must be skipped.
        assert state["correlation_skipped"] is True
        assert "correlation_agent_run" not in state
        # Report Writer is unconditional and always runs.
        assert "report_output" in state
        assert state["report_agent_run"].agent_name == "report_writer"
        # Recommendation is also unconditional and always runs, writing a
        # pending Approval — never anything more than that.
        assert "recommendation_output" in state
        assert state["recommendation_agent_run"].agent_name == "recommendation"
        approval_decision = state["approval"].decision
        assert (approval_decision.value if hasattr(approval_decision, "value") else approval_decision) == "pending"


@pytest.mark.asyncio
async def test_run_graph_enriches_alert_with_ip_entity(isolated_db_sessionmaker):
    alert = _alert(
        "graph-test-2",
        "suspicious_outbound",
        {"ips": ["203.0.113.77"], "hosts": ["ws-1"], "users": [], "hashes": []},
    )
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        state = await run_graph(alert, session)

        enrichment_output = state["enrichment_output"]
        assert len(enrichment_output.indicators) == 1
        assert enrichment_output.indicators[0].indicator == "203.0.113.77"
        assert set(enrichment_output.indicators[0].sources_checked) == {
            "virustotal",
            "abuseipdb",
            "otx",
            "geoip",
        }


def test_route_after_triage_skips_enrichment_on_high_confidence_false_positive():
    state: SentinelGraphState = {
        "triage_output": TriageOutput(
            severity="low",
            confidence=0.9,
            is_likely_false_positive=True,
            reasoning="test",
            suggested_mitre_techniques=[],
        )
    }
    assert _route_after_triage(state) == "skip_enrichment"


def test_route_after_triage_runs_enrichment_on_low_confidence_false_positive():
    # Flagged as a likely false positive, but confidence is below the
    # skip threshold — not confident enough to skip enrichment outright.
    state: SentinelGraphState = {
        "triage_output": TriageOutput(
            severity="low",
            confidence=0.4,
            is_likely_false_positive=True,
            reasoning="test",
            suggested_mitre_techniques=[],
        )
    }
    assert _route_after_triage(state) == "enrichment"


def test_route_after_triage_runs_enrichment_when_not_false_positive():
    state: SentinelGraphState = {
        "triage_output": TriageOutput(
            severity="high",
            confidence=0.95,
            is_likely_false_positive=False,
            reasoning="test",
            suggested_mitre_techniques=[],
        )
    }
    assert _route_after_triage(state) == "enrichment"


@pytest.mark.asyncio
async def test_skip_enrichment_node_never_creates_an_agent_run():
    # An unrecognized category maps to (confidence=0.4) under the mock
    # brain's baseline heuristic, which is below the 0.75 skip threshold —
    # so the mock brain alone can't demonstrate the skip path end-to-end.
    # The conditional-edge unit tests above already prove the routing
    # decision in isolation; this test confirms the skip node itself
    # never creates an AgentRun (i.e. skipping really means "didn't run",
    # not "ran silently").
    state: SentinelGraphState = {}
    result = await _skip_enrichment_node(state)
    assert result["enrichment_skipped"] is True
    assert "enrichment_agent_run" not in result


@pytest.mark.asyncio
async def test_route_to_correlation_skips_when_only_one_alert(isolated_db_sessionmaker):
    alert = _alert("graph-corr-route-1", "brute_force", {"ips": [], "hosts": [], "users": [], "hashes": []})
    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        state: SentinelGraphState = {"session": session}
        assert await _route_to_correlation(state) == "skip_correlation"


@pytest.mark.asyncio
async def test_route_to_correlation_runs_when_multiple_alerts_exist(isolated_db_sessionmaker):
    alert1 = _alert("graph-corr-route-2a", "brute_force", {"ips": [], "hosts": [], "users": [], "hashes": []})
    alert2 = _alert("graph-corr-route-2b", "malware_edr", {"ips": [], "hosts": [], "users": [], "hashes": []})
    async with isolated_db_sessionmaker() as session:
        session.add(alert1)
        session.add(alert2)
        await session.flush()

        state: SentinelGraphState = {"session": session}
        assert await _route_to_correlation(state) == "correlation"


@pytest.mark.asyncio
async def test_skip_correlation_node_never_creates_an_agent_run():
    state: SentinelGraphState = {}
    result = await _skip_correlation_node(state)
    assert result["correlation_skipped"] is True
    assert "correlation_agent_run" not in result


@pytest.mark.asyncio
async def test_run_graph_runs_correlation_when_a_second_alert_shares_a_host(isolated_db_sessionmaker):
    other = _alert(
        "graph-corr-3-other", "malware_edr", {"ips": [], "hosts": ["shared-host"], "users": [], "hashes": []}
    )
    anchor = _alert(
        "graph-corr-3-anchor",
        "suspicious_outbound",
        {"ips": [], "hosts": ["shared-host"], "users": [], "hashes": []},
    )
    async with isolated_db_sessionmaker() as session:
        session.add(other)
        session.add(anchor)
        await session.flush()

        state = await run_graph(anchor, session)

        assert state["correlation_skipped"] is False
        assert "correlation_output" in state
        assert "correlation_agent_run" in state
        assert state["correlation_agent_run"].agent_name == "correlation"
        assert state["correlation_output"].is_same_incident is True
        assert state["correlation_output"].related_alert_ids == ["graph-corr-3-other"]
        # Report Writer still runs unconditionally after Correlation.
        assert "report_output" in state
        assert state["report_agent_run"].agent_name == "report_writer"
        assert "recommendation_output" in state
        assert state["recommendation_agent_run"].agent_name == "recommendation"


def test_build_graph_compiles():
    compiled = build_graph()
    assert compiled is not None
