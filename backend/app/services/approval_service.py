"""Approval decision service (§7.6, §13.3) — the Human Gate.

`decide_approval` is the **only** function anywhere in this codebase
permitted to move an `Approval.decision` away from `PENDING`. Every code
path that needs to approve or reject a recommendation — the API endpoint
today, any future internal caller, a CLI, a batch job — must go through
this single choke point, so the invariant only has to be enforced (and
audited) in one place.

Layered enforcement (defense-in-depth, per the "structurally impossible,
not just difficult" bar for this guardrail):

1. **Type/API layer** (`app/schemas/approval.py`): `ApprovalDecisionRequest.
   decision` is a `Literal["approved", "rejected"]` — `"pending"` (or any
   other string) is a 422 before this function is ever called, and a
   rejection with empty/missing `justification` is a 422 before this
   function is ever called.
2. **Service layer** (this module): re-validates everything from scratch,
   assuming the caller *might* be buggy or might not have gone through the
   Pydantic API schema at all (e.g. a hypothetical future internal caller
   that builds a `dict` by hand). Raises `ApprovalAlreadyDecidedError` if
   the approval isn't still `PENDING` (no silent overwrite of a prior
   decision), and `ValueError` for a missing `approved_by` or a rejection
   without justification.
3. **Database layer** (`app/models/approval.py` `__table_args__`): CHECK
   constraints make an invalid row (non-pending decision without
   `approved_by`, or `rejected` without non-empty `justification`)
   physically unwritable, even via a raw SQL statement that bypasses this
   service function and the ORM entirely.

Every decision (approve or reject) also appends one entry to the
hash-chained audit log (`app.models.audit_log`) — who decided what, when,
and (for rejections) why — as part of the same call, not a separate
best-effort step.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.approval import Approval
from app.models.audit_log import AuditLogEntry, new_entry
from app.models.enums import ApprovalDecision

_DECIDABLE_DECISIONS = {ApprovalDecision.APPROVED, ApprovalDecision.REJECTED}


class ApprovalAlreadyDecidedError(Exception):
    """Raised when attempting to decide an Approval that is no longer
    PENDING — a decision is final; nothing may silently overwrite it."""


async def decide_approval(
    session: AsyncSession,
    approval: Approval,
    *,
    decision: ApprovalDecision,
    approved_by: str,
    justification: str | None = None,
) -> Approval:
    """Transition `approval` from PENDING to APPROVED or REJECTED.

    Raises:
        ApprovalAlreadyDecidedError: `approval.decision` is not PENDING.
        ValueError: `decision` is not APPROVED/REJECTED, `approved_by` is
            empty, or `decision == REJECTED` with empty/missing
            `justification`.
    """
    if approval.decision != ApprovalDecision.PENDING:
        raise ApprovalAlreadyDecidedError(
            f"Approval {approval.id} has already been decided "
            f"(decision={approval.decision.value if hasattr(approval.decision, 'value') else approval.decision}, "
            f"approved_by={approval.approved_by!r}) — decisions are final and cannot be overwritten."
        )

    if decision not in _DECIDABLE_DECISIONS:
        raise ValueError(
            f"decision must be one of {[d.value for d in _DECIDABLE_DECISIONS]}, got {decision!r}. "
            "'pending' is not a valid target for a decision — it is only ever the starting state."
        )

    if not approved_by or not approved_by.strip():
        raise ValueError("approved_by is required and must be non-empty (§13.3 — no anonymous approvals).")

    if decision == ApprovalDecision.REJECTED and (not justification or not justification.strip()):
        raise ValueError(
            "justification is required and must be non-empty when rejecting an approval (§7.6)."
        )

    approval.decision = decision
    approval.approved_by = approved_by.strip()
    approval.justification = justification.strip() if justification else None
    approval.decided_at = datetime.now(timezone.utc)

    # Audit log (§4): append-only, hash-chained. Load the existing chain
    # so `new_entry` can compute the correct prev_hash/sequence.
    existing_entries_result = await session.execute(select(AuditLogEntry))
    existing_entries = list(existing_entries_result.scalars().all())
    entry = new_entry(
        existing_entries,
        actor=approval.approved_by,
        action=f"approval_{decision.value}",
        details={
            "approval_id": approval.id,
            "incident_id": approval.incident_id,
            "recommended_action": approval.recommended_action,
            "decision": decision.value,
            "justification": approval.justification,
        },
    )
    session.add(entry)

    await session.flush()
    return approval
