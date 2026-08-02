"""Pydantic schemas for the Approval / Human Gate API (§7.6, §13.3)."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class ApprovalRead(BaseModel):
    id: str
    incident_id: str
    recommended_action: str
    requested_by: str
    approved_by: str | None
    decision: str
    justification: str | None
    created_at: datetime
    decided_at: datetime | None

    model_config = {"from_attributes": True}


class ApprovalDecisionRequest(BaseModel):
    """Request body for `POST /api/v1/approvals/{id}/decide`.

    `decision` is deliberately typed as `Literal["approved", "rejected"]`
    — NOT the full `ApprovalDecision` enum — so `"pending"` (or any other
    value) is rejected by Pydantic itself (422) before this ever reaches
    application code. There is no way to "decide" an approval back to
    pending, and no way to spell your way into any status other than
    approved/rejected via this endpoint.

    The `justification`-required-on-rejection rule is enforced here as a
    `model_validator` (cross-field), so a malformed/crafted request with
    `decision: "rejected"` and empty/missing `justification` fails
    Pydantic validation (422) automatically — the route handler cannot
    accidentally skip this check, and the service layer
    (`app.services.approval_service.decide_approval`) re-checks it again
    independently as defense-in-depth.
    """

    decision: Literal["approved", "rejected"]
    approved_by: str = Field(min_length=1, description="Human analyst identifier making this decision.")
    justification: str | None = Field(
        default=None,
        max_length=2048,
        description="Required (non-empty) when decision == 'rejected' (§7.6).",
    )

    @field_validator("approved_by")
    @classmethod
    def approved_by_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("approved_by must not be blank/whitespace-only.")
        return value.strip()

    @field_validator("justification")
    @classmethod
    def justification_not_blank_if_present(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("justification must not be blank/whitespace-only if provided.")
        return value.strip() if value is not None else None

    @model_validator(mode="after")
    def justification_required_on_rejection(self) -> "ApprovalDecisionRequest":
        if self.decision == "rejected" and not self.justification:
            raise ValueError(
                "justification is required and must be non-empty when decision == 'rejected' (§7.6)."
            )
        return self
