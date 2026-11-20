from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import record_audit_log
from app.core.security import require_analyst, require_viewer
from app.db.models import (
    Finding,
    Ticket,
    TicketProvider,
    TicketStatus,
    User,
    Validation,
)
from app.db.session import get_db
from app.routers.findings import _to_ticket_read, _to_validation_read
from app.schemas.tickets import (
    TicketCreateRequest,
    TicketRead,
    TicketStatusUpdateRequest,
    ValidationRead,
)
from app.services.ticket_service import TicketService

router = APIRouter(prefix="/tickets", tags=["Closed-Loop Remediation Tickets"])
validations_router = APIRouter(prefix="/validations", tags=["Validation Workbench"])


@router.get("", response_model=List[TicketRead])
async def list_tickets(
    ticket_status: Optional[TicketStatus] = Query(default=None, alias="status"),
    provider: Optional[TicketProvider] = Query(default=None),
    finding_id: Optional[uuid.UUID] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[TicketRead]:
    """List remediation tickets across GitHub Issues and Jira."""
    stmt = (
        select(Ticket)
        .options(selectinload(Ticket.finding).selectinload(Finding.asset))
        .order_by(Ticket.created_at.desc())
        .limit(limit)
    )
    if ticket_status is not None:
        stmt = stmt.where(Ticket.status == ticket_status)
    if provider is not None:
        stmt = stmt.where(Ticket.provider == provider)
    if finding_id is not None:
        stmt = stmt.where(Ticket.finding_id == finding_id)

    rows = (await db.execute(stmt)).scalars().all()
    return [_to_ticket_read(t, t.finding) for t in rows]


@router.get("/{ticket_id}", response_model=TicketRead)
async def get_ticket(
    ticket_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> TicketRead:
    """Retrieve a single remediation ticket by UUID."""
    stmt = (
        select(Ticket)
        .options(selectinload(Ticket.finding).selectinload(Finding.asset))
        .where(Ticket.id == ticket_id)
    )
    ticket = (await db.execute(stmt)).scalar_one_or_none()
    if ticket is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")
    return _to_ticket_read(ticket, ticket.finding)


@router.post("", response_model=TicketRead, status_code=status.HTTP_201_CREATED)
async def create_ticket(
    payload: TicketCreateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> TicketRead:
    """Manually create (or return existing open) ticket for a finding."""
    stmt = (
        select(Finding)
        .options(selectinload(Finding.asset))
        .where(Finding.id == payload.finding_id)
    )
    finding = (await db.execute(stmt)).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    ticket = await TicketService.ensure_ticket_for_validated_finding(
        db,
        finding,
        provider_override=payload.provider,
        actor_id=current_user.id,
    )
    await db.commit()
    await db.refresh(ticket)
    return _to_ticket_read(ticket, finding)


@router.patch("/{ticket_id}", response_model=TicketRead)
async def update_ticket_status(
    ticket_id: uuid.UUID,
    payload: TicketStatusUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> TicketRead:
    """Close or reopen a remediation ticket."""
    stmt = (
        select(Ticket)
        .options(selectinload(Ticket.finding).selectinload(Finding.asset))
        .where(Ticket.id == ticket_id)
    )
    ticket = (await db.execute(stmt)).scalar_one_or_none()
    if ticket is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")

    prev_status = ticket.status
    ticket.status = payload.status
    if payload.status == TicketStatus.closed:
        ticket.closed_at = datetime.now(timezone.utc)
    else:
        ticket.closed_at = None

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action=f"ticket.status.{payload.status.value}",
        resource_type="ticket",
        resource_id=ticket.id,
        metadata={
            "external_id": ticket.external_id,
            "previous_status": prev_status.value,
            "new_status": payload.status.value,
            "comment": payload.comment,
        },
    )
    await db.commit()
    await db.refresh(ticket)
    return _to_ticket_read(ticket, ticket.finding)


@validations_router.get("", response_model=List[ValidationRead])
async def list_all_validations(
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[ValidationRead]:
    """List recent validation records across all findings."""
    stmt = (
        select(Validation)
        .options(selectinload(Validation.reviewer))
        .order_by(Validation.created_at.desc())
        .limit(limit)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [_to_validation_read(v) for v in rows]
