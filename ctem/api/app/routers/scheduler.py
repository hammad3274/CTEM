from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import require_analyst, require_viewer
from app.db.models import User
from app.db.session import get_db
from app.services.scheduler import PlatformSchedulerService

router = APIRouter(prefix="/scheduler", tags=["Scheduler & Periodic Sync"])


@router.get("/status")
async def get_scheduler_status(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Inspect active per-asset cron schedules and daily EPSS/KEV threat-intel sync configuration."""
    return await PlatformSchedulerService.get_status(db)


@router.post("/run-due")
async def trigger_scheduler_tick(
    force_all: bool = Query(
        default=False,
        description="Execute all assets with a configured schedule_cron regardless of current minute match",
    ),
    include_intel_sync: bool = Query(
        default=False,
        description="Also run FIRST EPSS & CISA KEV sync during this tick",
    ),
    at_time: Optional[datetime] = Query(
        default=None,
        description="Optional ISO-8601 timestamp to evaluate cron schedules against",
    ),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """Evaluate per-asset cron schedules and dispatch due scan jobs (T4.3)."""
    return await PlatformSchedulerService.tick(
        db,
        now=at_time,
        force_all_scheduled=force_all,
        run_intel_if_due=include_intel_sync,
        actor_id=current_user.id,
    )
