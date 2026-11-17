from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.scope_guard import ScopeGuard
from app.core.security import require_analyst, require_viewer
from app.db.models import ScopeAllowlist, User
from app.db.session import get_db
from app.schemas.scope import (
    ScopeAllowlistCreate,
    ScopeAllowlistRead,
    ScopeAllowlistUpdate,
    ScopeCheckRequest,
    ScopeCheckResponse,
)

router = APIRouter(prefix="/scope", tags=["Scope Guard & Allowlist"])


@router.get("", response_model=List[ScopeAllowlistRead])
async def list_scope_allowlist(
    active_only: Optional[bool] = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[ScopeAllowlistRead]:
    """List authorized external target patterns in `scope_allowlist`."""
    stmt = select(ScopeAllowlist).order_by(ScopeAllowlist.created_at.desc())
    if active_only is not None:
        stmt = stmt.where(ScopeAllowlist.is_active.is_(active_only))
    rows = (await db.execute(stmt)).scalars().all()
    return [ScopeAllowlistRead.model_validate(r) for r in rows]


@router.post("", response_model=ScopeAllowlistRead, status_code=status.HTTP_201_CREATED)
async def create_scope_allowlist(
    payload: ScopeAllowlistCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> ScopeAllowlistRead:
    """Add an authorized external scope entry with approval metadata (Constitution §3)."""
    entry = ScopeAllowlist(
        pattern=payload.pattern.strip(),
        approved_by=payload.approved_by.strip(),
        authorization_ref=payload.authorization_ref.strip(),
        expires_at=payload.expires_at,
        is_active=payload.is_active,
    )
    db.add(entry)
    await db.flush()

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="scope.allowlist.created",
        resource_type="scope_allowlist",
        resource_id=entry.id,
        metadata={
            "pattern": entry.pattern,
            "approved_by": entry.approved_by,
            "authorization_ref": entry.authorization_ref,
            "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
            "is_active": entry.is_active,
        },
    )
    await db.commit()
    await db.refresh(entry)
    return ScopeAllowlistRead.model_validate(entry)


@router.patch("/{scope_id}", response_model=ScopeAllowlistRead)
async def update_scope_allowlist(
    scope_id: uuid.UUID,
    payload: ScopeAllowlistUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> ScopeAllowlistRead:
    """Update or revoke an existing scope_allowlist entry."""
    entry = (
        await db.execute(select(ScopeAllowlist).where(ScopeAllowlist.id == scope_id))
    ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scope allowlist entry not found"
        )

    changes: dict[str, object] = {}
    if payload.pattern is not None and payload.pattern.strip() != entry.pattern:
        changes["pattern"] = {"from": entry.pattern, "to": payload.pattern.strip()}
        entry.pattern = payload.pattern.strip()
    if payload.approved_by is not None and payload.approved_by.strip() != entry.approved_by:
        changes["approved_by"] = {"from": entry.approved_by, "to": payload.approved_by.strip()}
        entry.approved_by = payload.approved_by.strip()
    if (
        payload.authorization_ref is not None
        and payload.authorization_ref.strip() != entry.authorization_ref
    ):
        changes["authorization_ref"] = {
            "from": entry.authorization_ref,
            "to": payload.authorization_ref.strip(),
        }
        entry.authorization_ref = payload.authorization_ref.strip()
    if payload.expires_at is not None and payload.expires_at != entry.expires_at:
        changes["expires_at"] = {
            "from": entry.expires_at.isoformat() if entry.expires_at else None,
            "to": payload.expires_at.isoformat(),
        }
        entry.expires_at = payload.expires_at
    if payload.is_active is not None and payload.is_active != entry.is_active:
        changes["is_active"] = {"from": entry.is_active, "to": payload.is_active}
        entry.is_active = payload.is_active

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="scope.allowlist.updated",
        resource_type="scope_allowlist",
        resource_id=entry.id,
        metadata={"pattern": entry.pattern, "changes": changes},
    )
    await db.commit()
    await db.refresh(entry)
    return ScopeAllowlistRead.model_validate(entry)


@router.delete("/{scope_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scope_allowlist(
    scope_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> None:
    """Remove an entry from `scope_allowlist`."""
    entry = (
        await db.execute(select(ScopeAllowlist).where(ScopeAllowlist.id == scope_id))
    ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scope allowlist entry not found"
        )

    pattern = entry.pattern
    await db.delete(entry)
    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="scope.allowlist.deleted",
        resource_type="scope_allowlist",
        resource_id=scope_id,
        metadata={"pattern": pattern},
    )
    await db.commit()


@router.post("/check", response_model=ScopeCheckResponse)
async def check_target_scope(
    payload: ScopeCheckRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> ScopeCheckResponse:
    """Evaluate a target against the centralized ScopeGuard and log the audit decision."""
    check_res = await ScopeGuard.check(
        db,
        payload.target,
        asset_type=payload.asset_type,
        actor_id=current_user.id,
        log_audit=True,
    )
    await db.commit()
    return ScopeCheckResponse(
        allowed=check_res.allowed,
        target=check_res.target,
        extracted_host=check_res.extracted_host,
        reason=check_res.reason,
        matched_allowlist_id=check_res.matched_allowlist_id,
        matched_pattern=check_res.matched_pattern,
    )
