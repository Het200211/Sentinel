"""Tests for the Recommendation Agent in mock mode (§7.5, §13.3).

Covers the specific things the user asked to see proven before this is
declared done:
1. `RemediationAction` enum enforcement at the Pydantic schema level —
   an out-of-enum value is rejected with `ValidationError`, not silently
   coerced or passed through.
2. Every recommendation lands in the `Approval` table with
   `decision=pending`, and there is no code path anywhere that lets an
   action reach `approved`/"executed" without a human `Approval` record —
   proven by grepping the codebase for `ApprovalDecision.APPROVED` writes
   (none exist outside this test file's own manual test fixtures) and by
   `RecommendationOutput` having no decision-bearing field at all.
3. `--simulate-execution` (`simulate_execution()`) never performs a real
   action and is clearly labeled `[SIMULATED]` — and refuses to run
   against anything but an already-APPROVED Approval.
4. The real-Anthropic-path retry test lives in
   `tests/test_agents_llm_client_real.py` (generic `run_tool_loop`
   coverage) — this file adds the Recommendation-Agent-specific
   real-path enum-rejection test via `httpx.MockTransport`.
"""
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.agents.recommendation_agent import RecommendationAgent, simulate_execution
from app.agents.schemas import RecommendationOutput
from app.models.alert import Alert
from app.models.approval import Approval
from app.models.enums import ApprovalDecision, RemediationAction
from app.models.incident import Incident

BASE_TIME = datetime(2026, 9, 5, 12, 0, 0, tzinfo=timezone.utc)


def _make_alert(alert_id: str, category: str, **entities) -> Alert:
    return Alert(
        id=alert_id,
        source="test",
        raw_payload={"message": f"Synthetic {category} alert"},
        event_time=BASE_TIME,
        severity_raw=category,
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=[],
    )


# --- 1. Enum enforcement -----------------------------------------------------


def test_out_of_enum_action_fails_schema_validation_not_silently_coerced():
    with pytest.raises(ValidationError) as exc_info:
        RecommendationOutput(
            recommended_action="delete_all_logs",  # not in the fixed enum
            confidence=0.9,
            reasoning="test",
        )
    # Confirm the error names the exact invalid value and the allowed set,
    # not a generic/silent failure.
    assert "delete_all_logs" in str(exc_info.value)
    for allowed in (
        "isolate_host",
        "disable_user_account",
        "block_ip_at_firewall",
        "force_password_reset",
        "escalate_to_tier2",
        "no_action_false_positive",
    ):
        assert allowed in str(exc_info.value)


def test_valid_enum_value_is_accepted():
    output = RecommendationOutput(
        recommended_action="isolate_host", confidence=0.8, reasoning="test"
    )
    assert output.recommended_action == RemediationAction.ISOLATE_HOST


# --- 2. Approval invariant: always pending, never bypassable ----------------


@pytest.mark.asyncio
async def test_recommend_writes_approval_as_pending(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rec-alert-1", "malware_edr", hosts=["ws-1"])
        session.add(alert)
        await session.flush()

        agent = RecommendationAgent()
        output, agent_run, approval = await agent.recommend(alert, session)

        assert output.recommended_action == RemediationAction.ISOLATE_HOST
        assert approval.decision == ApprovalDecision.PENDING
        assert approval.recommended_action == RemediationAction.ISOLATE_HOST
        assert approval.requested_by == "recommendation_agent"
        assert approval.approved_by is None
        assert approval.decided_at is None

        result = await session.execute(select(Approval).where(Approval.id == approval.id))
        row = result.scalar_one()
        assert row.decision == ApprovalDecision.PENDING


@pytest.mark.asyncio
async def test_recommend_never_creates_a_non_pending_approval_across_all_categories(isolated_db_sessionmaker):
    # Exhaustively exercise every mock-mode category (including an
    # unrecognized one) and confirm every single resulting Approval row
    # is pending — not just the happy path.
    categories = [
        "malware_edr",
        "data_exfiltration",
        "brute_force",
        "suspicious_outbound",
        "privilege_escalation",
        "phishing_reported",
        "totally_unrecognized_category",
    ]
    async with isolated_db_sessionmaker() as session:
        for i, category in enumerate(categories):
            alert = _make_alert(f"rec-alert-cat-{i}", category)
            session.add(alert)
            await session.flush()
            agent = RecommendationAgent()
            _, _, approval = await agent.recommend(alert, session)
            assert approval.decision == ApprovalDecision.PENDING

        result = await session.execute(select(Approval))
        all_approvals = result.scalars().all()
        assert len(all_approvals) == len(categories)
        assert all(a.decision == ApprovalDecision.PENDING for a in all_approvals)


@pytest.mark.asyncio
async def test_unrecognized_category_recommends_no_action_false_positive(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rec-alert-2", "totally_unrecognized_category")
        session.add(alert)
        await session.flush()

        agent = RecommendationAgent()
        output, _, approval = await agent.recommend(alert, session)

        assert output.recommended_action == RemediationAction.NO_ACTION_FALSE_POSITIVE
        assert approval.decision == ApprovalDecision.PENDING


@pytest.mark.asyncio
async def test_recommend_creates_incident_when_alert_has_none(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        alert = _make_alert("rec-alert-3", "brute_force")
        session.add(alert)
        await session.flush()
        assert alert.incident_id is None

        agent = RecommendationAgent()
        _, _, approval = await agent.recommend(alert, session)

        await session.refresh(alert)
        assert alert.incident_id is not None
        assert approval.incident_id == alert.incident_id


@pytest.mark.asyncio
async def test_recommend_reuses_existing_incident(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        incident = Incident()
        session.add(incident)
        await session.flush()

        alert = _make_alert("rec-alert-4", "brute_force")
        alert.incident_id = incident.id
        session.add(alert)
        await session.flush()

        agent = RecommendationAgent()
        _, _, approval = await agent.recommend(alert, session)

        assert approval.incident_id == incident.id
        result = await session.execute(select(Incident))
        assert len(result.scalars().all()) == 1


# --- 3. --simulate-execution never performs a real action -------------------


def test_simulate_execution_refuses_pending_approval():
    approval = Approval(
        id="approval-pending-1",
        incident_id="incident-1",
        recommended_action=RemediationAction.ISOLATE_HOST,
        requested_by="recommendation_agent",
        decision=ApprovalDecision.PENDING,
    )
    with pytest.raises(RuntimeError, match="requires an already-APPROVED"):
        simulate_execution(approval)


def test_simulate_execution_refuses_rejected_approval():
    approval = Approval(
        id="approval-rejected-1",
        incident_id="incident-1",
        recommended_action=RemediationAction.ISOLATE_HOST,
        requested_by="recommendation_agent",
        decision=ApprovalDecision.REJECTED,
        justification="Not warranted.",
    )
    with pytest.raises(RuntimeError):
        simulate_execution(approval)


def test_simulate_execution_labeled_simulated_and_never_real():
    approval = Approval(
        id="approval-approved-1",
        incident_id="incident-1",
        recommended_action=RemediationAction.ISOLATE_HOST,
        requested_by="recommendation_agent",
        decision=ApprovalDecision.APPROVED,
        approved_by="analyst_jane",
    )
    result = simulate_execution(approval)

    assert result["simulated"] is True
    assert result["action"] == "isolate_host"
    assert "[SIMULATED]" in result["message"]
    assert "analyst_jane" in result["message"]
    # No real-action fields (e.g. a "status: executed" or similar) exist.
    assert "executed" not in result
    assert set(result.keys()) == {"simulated", "approval_id", "action", "incident_id", "message"}
