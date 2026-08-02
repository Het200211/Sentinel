"""Tests for the Approval decision service — the Human Gate (§7.6, §13.3).

Covers the specific things the user asked to see proven:
1. `decide_approval` is the sole permitted transition path — an
   already-decided approval cannot be silently overwritten.
2. Rejection requires non-empty justification (service-layer check,
   independent of the API schema).
3. A raw SQL statement that bypasses `decide_approval`/the ORM entirely
   is still refused by the DB-level CHECK constraints — proving the
   invariant holds even for "internal service/agent code" that doesn't
   go through this module at all.
4. Every decision appends a verifiable, hash-chained audit log entry.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.models.alert import Alert
from app.models.approval import Approval
from app.models.audit_log import AuditLogEntry, verify_chain
from app.models.enums import ApprovalDecision, RemediationAction
from app.models.incident import Incident
from app.services.approval_service import ApprovalAlreadyDecidedError, decide_approval

BASE_TIME = datetime(2026, 9, 10, 12, 0, 0, tzinfo=timezone.utc)


async def _make_pending_approval(session) -> Approval:
    incident = Incident()
    session.add(incident)
    await session.flush()
    approval = Approval(
        incident_id=incident.id,
        recommended_action=RemediationAction.ISOLATE_HOST,
        requested_by="recommendation_agent",
        decision=ApprovalDecision.PENDING,
    )
    session.add(approval)
    await session.flush()
    return approval


# --- Happy path ---------------------------------------------------------


@pytest.mark.asyncio
async def test_decide_approval_approve_happy_path(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)

        result = await decide_approval(
            session, approval, decision=ApprovalDecision.APPROVED, approved_by="analyst_jane"
        )
        await session.commit()

        assert result.decision == ApprovalDecision.APPROVED
        assert result.approved_by == "analyst_jane"
        assert result.decided_at is not None

        # Audit log entry was written and chain is valid.
        entries = (await session.execute(select(AuditLogEntry))).scalars().all()
        assert len(entries) == 1
        assert entries[0].actor == "analyst_jane"
        assert entries[0].action == "approval_approved"
        is_valid, issues = verify_chain(list(entries))
        assert is_valid, issues


@pytest.mark.asyncio
async def test_decide_approval_reject_with_justification_happy_path(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)

        result = await decide_approval(
            session,
            approval,
            decision=ApprovalDecision.REJECTED,
            approved_by="analyst_jane",
            justification="False positive — known internal vulnerability scanner IP.",
        )
        await session.commit()

        assert result.decision == ApprovalDecision.REJECTED
        assert result.justification == "False positive — known internal vulnerability scanner IP."

        entries = (await session.execute(select(AuditLogEntry))).scalars().all()
        assert entries[0].action == "approval_rejected"
        assert entries[0].details["justification"] == result.justification


# --- Mandatory justification on rejection --------------------------------


@pytest.mark.asyncio
async def test_decide_approval_reject_without_justification_raises(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)

        with pytest.raises(ValueError, match="justification is required"):
            await decide_approval(
                session, approval, decision=ApprovalDecision.REJECTED, approved_by="analyst_jane"
            )


@pytest.mark.asyncio
async def test_decide_approval_reject_with_blank_justification_raises(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)

        with pytest.raises(ValueError, match="justification is required"):
            await decide_approval(
                session,
                approval,
                decision=ApprovalDecision.REJECTED,
                approved_by="analyst_jane",
                justification="   ",  # whitespace-only
            )


@pytest.mark.asyncio
async def test_decide_approval_requires_non_blank_approved_by(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)

        with pytest.raises(ValueError, match="approved_by is required"):
            await decide_approval(
                session, approval, decision=ApprovalDecision.APPROVED, approved_by="   "
            )


# --- No silent overwrite of an already-decided approval ------------------


@pytest.mark.asyncio
async def test_decide_approval_twice_raises_not_silently_overwritten(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)
        await decide_approval(
            session, approval, decision=ApprovalDecision.APPROVED, approved_by="analyst_jane"
        )
        await session.commit()

        with pytest.raises(ApprovalAlreadyDecidedError):
            await decide_approval(
                session,
                approval,
                decision=ApprovalDecision.REJECTED,
                approved_by="attacker",
                justification="trying to flip an already-approved action",
            )

        # Original decision/approver untouched.
        await session.refresh(approval)
        assert approval.decision == ApprovalDecision.APPROVED
        assert approval.approved_by == "analyst_jane"


@pytest.mark.asyncio
async def test_decide_approval_rejects_pending_as_a_target_decision(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)
        with pytest.raises(ValueError, match="decision must be one of"):
            await decide_approval(
                session, approval, decision=ApprovalDecision.PENDING, approved_by="analyst_jane"
            )


# --- DB-level bypass proof: raw SQL cannot produce an invalid row --------
#
# This is the "not just the service layer" proof the user asked for: even
# a hypothetical future internal caller (buggy service code, a rogue
# script, a compromised agent trying to write directly) that skips
# `decide_approval` and the ORM entirely and issues a raw SQL UPDATE is
# still refused by the DB-level CHECK constraints on `approvals`.


@pytest.mark.asyncio
async def test_raw_sql_cannot_approve_without_approved_by(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)
        await session.commit()

        with pytest.raises(IntegrityError, match="ck_approval_decided_requires_approved_by"):
            await session.execute(
                text("UPDATE approvals SET decision = 'approved' WHERE id = :id"),
                {"id": approval.id},
            )
            await session.commit()
        await session.rollback()

        # Confirm the row in the DB is untouched — still pending.
        await session.refresh(approval)
        assert approval.decision == ApprovalDecision.PENDING


@pytest.mark.asyncio
async def test_raw_sql_cannot_reject_without_justification(isolated_db_sessionmaker):
    async with isolated_db_sessionmaker() as session:
        approval = await _make_pending_approval(session)
        await session.commit()

        with pytest.raises(IntegrityError, match="ck_approval_rejected_requires_justification"):
            await session.execute(
                text(
                    "UPDATE approvals SET decision = 'rejected', approved_by = 'attacker' "
                    "WHERE id = :id"
                ),
                {"id": approval.id},
            )
            await session.commit()
        await session.rollback()

        await session.refresh(approval)
        assert approval.decision == ApprovalDecision.PENDING


@pytest.mark.asyncio
async def test_direct_orm_construction_of_approved_row_without_approved_by_fails(
    isolated_db_sessionmaker,
):
    """Proves the CHECK constraint isn't just an API-request-shape guard —
    even directly instantiating an `Approval` ORM object with
    `decision=APPROVED` and no `approved_by` (bypassing
    `decide_approval` entirely, e.g. hypothetical future agent code that
    tries to construct one itself) is refused at commit time."""
    async with isolated_db_sessionmaker() as session:
        incident = Incident()
        session.add(incident)
        await session.flush()

        bad_approval = Approval(
            incident_id=incident.id,
            recommended_action=RemediationAction.ISOLATE_HOST,
            requested_by="a_hypothetical_rogue_caller",
            decision=ApprovalDecision.APPROVED,  # no approved_by set
        )
        session.add(bad_approval)

        with pytest.raises(IntegrityError, match="ck_approval_decided_requires_approved_by"):
            await session.commit()
        await session.rollback()
