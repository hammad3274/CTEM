from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog


async def record_audit_log(
    db: AsyncSession,
    *,
    action: str,
    resource_type: str,
    actor_id: Optional[uuid.UUID] = None,
    resource_id: Optional[str | uuid.UUID] = None,
    metadata: Optional[dict[str, Any]] = None,
    commit: bool = False,
) -> AuditLog:
    """Create a structured immutable audit log entry (Constitution §6)."""
    entry = AuditLog(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        audit_metadata=metadata or {},
    )
    db.add(entry)
    if commit:
        await db.commit()
        await db.refresh(entry)
    else:
        await db.flush()
    return entry
