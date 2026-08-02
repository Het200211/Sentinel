"""Approval — the human-in-the-loop gate for every recommended remediation
action (§4, §7.6, §13.3). This is a hard architectural rule: a recommended
action is never "approved" or "executed" without a corresponding row here
whose decision was set via an explicit human API call. The sole permitted
transition path is `app.services.approval_service.decide_approval`, called
only from `POST /api/v1/approvals/{id}/decide` (Phase 7) — and even that is
backstopped by DB-level CHECK constraints below, so this invariant holds
regardless of which layer of the code someone tries to bypass it from.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.enums import ApprovalDecision, RemediationAction


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        # Defense-in-depth (§13.3): these two CHECK constraints are
        # enforced by SQLite itself, independent of the ORM/service/API
        # layer above. Even a raw SQL UPDATE that bypasses
        # `app.services.approval_service.decide_approval` entirely (or a
        # buggy future direct-ORM write from some other module) cannot
        # produce a non-pending decision without an `approved_by`, or a
        # rejection without non-empty `justification` — the database
        # itself refuses the write.
        CheckConstraint(
            "decision = 'pending' OR (approved_by IS NOT NULL AND length(approved_by) > 0)",
            name="ck_approval_decided_requires_approved_by",
        ),
        CheckConstraint(
            "decision != 'rejected' OR (justification IS NOT NULL AND length(justification) > 0)",
            name="ck_approval_rejected_requires_justification",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    incident_id: Mapped[str] = mapped_column(String(36), ForeignKey("incidents.id"), nullable=False)

    recommended_action: Mapped[RemediationAction] = mapped_column(String(32), nullable=False)

    # Which agent proposed this action (e.g. "recommendation_agent")
    requested_by: Mapped[str] = mapped_column(String(64), nullable=False)

    # Human analyst identifier — only populated once a decision is made
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)

    decision: Mapped[ApprovalDecision] = mapped_column(
        String(16), nullable=False, default=ApprovalDecision.PENDING
    )

    # Mandatory if decision == REJECTED (enforced at the API schema layer,
    # the service layer, AND a DB CHECK constraint — see __table_args__)
    justification: Mapped[str | None] = mapped_column(String(2048), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
