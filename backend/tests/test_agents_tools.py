"""Tests for agent tool implementations (§7.1) — get_asset_context,
get_user_context, lookup_similar_past_incidents.
"""
from datetime import datetime, timezone

import pytest

from app.agents.tools import execute_tool, get_asset_context, get_user_context
from app.models.alert import Alert
from app.rag.ingest import ingest_mitre_attack, ingest_runbooks
from app.rag.retrieval import index_incident


def _make_alert(alert_id: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={},
        event_time=datetime.now(timezone.utc),
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=[],
    )


@pytest.mark.asyncio
async def test_get_asset_context_counts_prior_alerts(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        session.add(_make_alert("a1", hosts=["web-02"]))
        session.add(_make_alert("a2", hosts=["web-02"]))
        session.add(_make_alert("a3", hosts=["other-host"]))
        await session.flush()

        result = await get_asset_context("web-02", session)
        assert result["prior_alert_count"] == 2
        assert result["hostname"] == "web-02"
        assert "not a real CMDB" in result["note"]


@pytest.mark.asyncio
async def test_get_asset_context_no_prior_alerts(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        result = await get_asset_context("never-seen-host", session)
        assert result["prior_alert_count"] == 0


@pytest.mark.asyncio
async def test_get_user_context_counts_prior_alerts(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        session.add(_make_alert("a1", users=["jdoe"]))
        session.add(_make_alert("a2", users=["asmith"]))
        await session.flush()

        result = await get_user_context("jdoe", session)
        assert result["prior_alert_count"] == 1


@pytest.mark.asyncio
async def test_execute_tool_dispatches_correctly(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        result = await execute_tool("get_asset_context", {"hostname": "x"}, session)
        assert result["hostname"] == "x"


@pytest.mark.asyncio
async def test_execute_tool_unknown_tool_raises(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        with pytest.raises(ValueError):
            await execute_tool("not_a_real_tool", {}, session)


@pytest.mark.asyncio
async def test_lookup_similar_past_incidents_via_execute_tool(isolated_db_sessionmaker):
    index_incident(
        "tools-test-incident-1",
        "Brute force attack against admin account, source IP blocked.",
        {"category": "brute_force"},
    )
    async with isolated_db_sessionmaker() as session:
        result = await execute_tool(
            "lookup_similar_past_incidents",
            {"query": "repeated failed login attempts against admin"},
            session,
        )
        assert any(m["incident_id"] == "tools-test-incident-1" for m in result["matches"])
