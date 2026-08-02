"""Approval / Human Gate API (§7.6, §10.7, §13.3).

This router is the **only** place in the entire backend that exposes any
way to change `Approval.decision`. There is no generic PATCH/PUT endpoint
for approvals (unlike `incidents`/`alerts`) — the single `/decide` route
below is the sole write surface, and it delegates the actual state
transition to `app.services.approval_service.decide_approval`, which is
itself layered with a service-level re-check and a DB-level CHECK
constraint. See that module's docstring for the full defense-in-depth
rationale.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.approval import Approval
from app.models.enums import ApprovalDecision
from app.schemas.approval import ApprovalDecisionRequest, ApprovalRead
from app.services.approval_service import ApprovalAlreadyDecidedError, decide_approval

router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])


@router.get("", response_model=list[ApprovalRead])
async def list_approvals(
    status: str | None = None,
    incident_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
    session: AsyncSession = Depends(get_session),
):
    """List approvals, optionally filtered by decision status (e.g.
    `?status=pending` for the analyst's approval queue) and/or by
    `incident_id` (used by the Incident Detail view's approve/reject
    panel)."""
    query = select(Approval).order_by(Approval.created_at.desc())
    if status is not None:
        try:
            query = query.where(Approval.decision == ApprovalDecision(status))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid status filter: {status!r}")
    if incident_id is not None:
        query = query.where(Approval.incident_id == incident_id)
    query = query.limit(limit).offset(offset)
    result = await session.execute(query)
    return result.scalars().all()


@router.get("/{approval_id}", response_model=ApprovalRead)
async def get_approval(approval_id: str, session: AsyncSession = Depends(get_session)):
    approval = await session.get(Approval, approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    return approval


@router.post("/{approval_id}/decide", response_model=ApprovalRead)
async def decide(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    session: AsyncSession = Depends(get_session),
):
    approval = await session.get(Approval, approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")

    try:
        approval = await decide_approval(
            session,
            approval,
            decision=ApprovalDecision(payload.decision),
            approved_by=payload.approved_by,
            justification=payload.justification,
        )
    except ApprovalAlreadyDecidedError as exc:
        await session.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        await session.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    await session.commit()
    await session.refresh(approval)
    return approval
