"""Tests for the Correlation Agent in mock mode (§7.3, §12).

Covers: `query_related_alerts` scope (shared entity + symmetric time
window, clamped window), the mock brain's grouping decision, and — the
explicit non-destructive-merge guarantee — that merging alerts into an
incident only ever sets `incident_id` and never mutates any other Alert
field.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.agents.correlation_agent import CorrelationAgent
from app.agents.correlation_tools import _clamp_window, query_related_alerts
from app.core.config import settings
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.tool_call import ToolCall

BASE_TIME = datetime(2026, 7, 20, 12, 0, 0, tzinfo=timezone.utc)


def _make_alert(alert_id: str, category: str, event_time: datetime, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic {category} alert"},
        event_time=event_time,
        severity_raw=category,
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=[],
    )


def test_clamp_window_uses_default_when_none():
    assert _clamp_window(None) == settings.correlation_default_time_window_minutes


def test_clamp_window_clamps_to_max():
    assert _clamp_window(999999) == settings.correlation_max_time_window_minutes


def test_clamp_window_clamps_to_min():
    assert _clamp_window(0) == settings.correlation_min_time_window_minutes


@pytest.mark.asyncio
async def test_query_related_alerts_matches_shared_entity_within_window(isolated_db_sessionmaker):
    anchor = _make_alert("corr-anchor-1", "brute_force", BASE_TIME, hosts=["web-01"])
    nearby = _make_alert(
        "corr-related-1", "privilege_escalation", BASE_TIME + timedelta(minutes=10), hosts=["web-01"]
    )
    far_away = _make_alert(
        "corr-unrelated-1", "brute_force", BASE_TIME + timedelta(hours=5), hosts=["web-01"]
    )
    different_host = _make_alert(
        "corr-unrelated-2", "brute_force", BASE_TIME + timedelta(minutes=5), hosts=["other-host"]
    )
    async with isolated_db_sessionmaker() as session:
        for a in (anchor, nearby, far_away, different_host):
            session.add(a)
        await session.flush()

        result = await query_related_alerts(anchor, "web-01", session)

        matched_ids = {m["alert_id"] for m in result["matches"]}
        assert matched_ids == {"corr-related-1"}
        assert result["time_window_minutes"] == settings.correlation_default_time_window_minutes


@pytest.mark.asyncio
async def test_query_related_alerts_respects_requested_window(isolated_db_sessionmaker):
    anchor = _make_alert("corr-anchor-2", "brute_force", BASE_TIME, hosts=["web-02"])
    just_outside_5min = _make_alert(
        "corr-related-2", "brute_force", BASE_TIME + timedelta(minutes=8), hosts=["web-02"]
    )
    async with isolated_db_sessionmaker() as session:
        session.add(anchor)
        session.add(just_outside_5min)
        await session.flush()

        result = await query_related_alerts(anchor, "web-02", session, time_window_minutes=5)

        assert result["matches"] == []
        assert result["time_window_minutes"] == 5


@pytest.mark.asyncio
async def test_correlation_mock_groups_alerts_sharing_a_host(isolated_db_sessionmaker):
    anchor = _make_alert("corr-anchor-3", "malware_edr", BASE_TIME, hosts=["ws-9"])
    related = _make_alert(
        "corr-related-3", "suspicious_outbound", BASE_TIME + timedelta(minutes=15), hosts=["ws-9"]
    )
    async with isolated_db_sessionmaker() as session:
        session.add(anchor)
        session.add(related)
        await session.flush()

        agent = CorrelationAgent()
        assert agent.llm.is_mock is True

        output, agent_run = await agent.correlate(anchor, session)

        assert output.is_same_incident is True
        assert output.related_alert_ids == ["corr-related-3"]
        assert agent_run.agent_name == "correlation"
        assert agent_run.model_version == "mock"

        tc_result = await session.execute(select(ToolCall).where(ToolCall.agent_run_id == agent_run.id))
        assert any(tc.tool_name == "query_related_alerts" for tc in tc_result.scalars().all())


@pytest.mark.asyncio
async def test_correlation_mock_standalone_when_no_shared_entities(isolated_db_sessionmaker):
    anchor = _make_alert("corr-anchor-4", "phishing_reported", BASE_TIME, users=["mwilliams"])
    unrelated = _make_alert("corr-unrelated-4", "brute_force", BASE_TIME, hosts=["totally-different"])
    async with isolated_db_sessionmaker() as session:
        session.add(anchor)
        session.add(unrelated)
        await session.flush()

        agent = CorrelationAgent()
        output, _ = await agent.correlate(anchor, session)

        assert output.is_same_incident is False
        assert output.related_alert_ids == []


@pytest.mark.asyncio
async def test_correlation_merge_sets_incident_id_on_both_alerts(isolated_db_sessionmaker):
    anchor = _make_alert("corr-anchor-5", "malware_edr", BASE_TIME, hosts=["ws-5"])
    related = _make_alert(
        "corr-related-5", "data_exfiltration", BASE_TIME + timedelta(minutes=20), hosts=["ws-5"]
    )
    async with isolated_db_sessionmaker() as session:
        session.add(anchor)
        session.add(related)
        await session.flush()

        agent = CorrelationAgent()
        await agent.correlate(anchor, session)

        await session.refresh(anchor)
        result = await session.execute(select(Alert).where(Alert.id == "corr-related-5"))
        refreshed_related = result.scalar_one()

        assert anchor.incident_id is not None
        assert refreshed_related.incident_id == anchor.incident_id

        incident = await session.get(Incident, anchor.incident_id)
        assert incident is not None


@pytest.mark.asyncio
async def test_correlation_merge_does_not_mutate_alert_fields(isolated_db_sessionmaker):
    """The explicit non-destructive-merge guarantee: merging must only
    ever set `incident_id`. Snapshot every other field on both the
    anchor and the related alert before correlating, then assert none of
    them changed afterward — a wrongly-merged incident must never lose
    or overwrite the underlying alert data.
    """
    anchor = _make_alert("corr-anchor-6", "malware_edr", BASE_TIME, hosts=["ws-6"], users=["asmith"])
    related = _make_alert(
        "corr-related-6", "data_exfiltration", BASE_TIME + timedelta(minutes=30), hosts=["ws-6"]
    )
    async with isolated_db_sessionmaker() as session:
        session.add(anchor)
        session.add(related)
        await session.flush()

        def snapshot(alert: Alert) -> dict:
            # SQLite round-trips datetimes as naive (drops tzinfo) even
            # though they're written as aware UTC — that's a storage
            # quirk of this dev substitute, not a mutation of the data
            # itself, so compare naive isoformat strings to avoid a false
            # positive on the very guarantee this test exists to check.
            return {
                "source": alert.source,
                "raw_payload": alert.raw_payload,
                "event_time": alert.event_time.replace(tzinfo=None).isoformat(),
                "severity_raw": alert.severity_raw,
                "entities": alert.entities,
                "mitre_technique_guess": alert.mitre_technique_guess,
                "status": alert.status,
                "created_at": alert.created_at.replace(tzinfo=None).isoformat(),
            }

        anchor_before = snapshot(anchor)
        related_before = snapshot(related)

        agent = CorrelationAgent()
        await agent.correlate(anchor, session)

        await session.refresh(anchor)
        result = await session.execute(select(Alert).where(Alert.id == "corr-related-6"))
        refreshed_related = result.scalar_one()

        assert snapshot(anchor) == anchor_before
        assert snapshot(refreshed_related) == related_before
        # The only field allowed to have changed is incident_id.
        assert anchor.incident_id is not None
        assert refreshed_related.incident_id == anchor.incident_id


@pytest.mark.asyncio
async def test_correlation_reuses_existing_incident_instead_of_duplicating(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        incident = Incident()
        session.add(incident)
        await session.flush()

        already_grouped = _make_alert(
            "corr-existing-7", "malware_edr", BASE_TIME, hosts=["ws-7"]
        )
        already_grouped.incident_id = incident.id
        anchor = _make_alert(
            "corr-anchor-7", "data_exfiltration", BASE_TIME + timedelta(minutes=5), hosts=["ws-7"]
        )
        session.add(already_grouped)
        session.add(anchor)
        await session.flush()

        agent = CorrelationAgent()
        await agent.correlate(anchor, session)

        await session.refresh(anchor)
        assert anchor.incident_id == incident.id

        # No duplicate incident should have been created.
        result = await session.execute(select(Incident))
        assert len(result.scalars().all()) == 1
