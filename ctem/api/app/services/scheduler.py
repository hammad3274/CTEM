from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.db.models import Asset, ScanJob, ScanJobStatus
from app.services.intel_sync import IntelSyncService
from app.services.scan_orchestrator import ScanOrchestrator

logger = logging.getLogger("ctem.scheduler")


class CronMatcher:
    """Lightweight 5-field cron expression evaluator (`min hour dom month dow`)."""

    @staticmethod
    def _field_matches(field_expr: str, value: int, min_val: int, max_val: int) -> bool:
        expr = field_expr.strip()
        if expr == "*":
            return True

        for part in expr.split(","):
            token = part.strip()
            if not token:
                continue

            step = 1
            if "/" in token:
                base, step_str = token.split("/", 1)
                if not step_str.isdigit() or int(step_str) <= 0:
                    return False
                step = int(step_str)
            else:
                base = token

            if base == "*":
                if (value - min_val) % step == 0:
                    return True
            elif "-" in base:
                low_s, high_s = base.split("-", 1)
                if low_s.isdigit() and high_s.isdigit():
                    low, high = int(low_s), int(high_s)
                    if low <= value <= high and (value - low) % step == 0:
                        return True
            elif base.isdigit():
                num = int(base)
                # In cron, 7 is also Sunday (0) for day-of-week
                if max_val == 6 and num == 7:
                    num = 0
                if num == value:
                    return True
        return False

    @classmethod
    def is_valid(cls, cron_expr: str) -> bool:
        parts = (cron_expr or "").strip().split()
        if len(parts) != 5:
            return False
        test_dt = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        try:
            cls.matches(cron_expr, test_dt)
            return True
        except Exception:
            return False

    @classmethod
    def matches(cls, cron_expr: str, dt: Optional[datetime] = None) -> bool:
        """Return True if the 5-field cron expression matches the given UTC datetime."""
        parts = (cron_expr or "").strip().split()
        if len(parts) != 5:
            return False

        target_dt = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
        minute_expr, hour_expr, dom_expr, month_expr, dow_expr = parts

        # Convert Python weekday (Monday=0..Sunday=6) to Cron weekday (Sunday=0..Saturday=6)
        cron_dow = (target_dt.weekday() + 1) % 7

        return (
            cls._field_matches(minute_expr, target_dt.minute, 0, 59)
            and cls._field_matches(hour_expr, target_dt.hour, 0, 23)
            and cls._field_matches(dom_expr, target_dt.day, 1, 31)
            and cls._field_matches(month_expr, target_dt.month, 1, 12)
            and cls._field_matches(dow_expr, cron_dow, 0, 6)
        )


class PlatformSchedulerService:
    """
    Built-in Worker & Platform Scheduler (T4.3):
    - Evaluates per-asset `schedule_cron` expressions and dispatches multi-scanner jobs
    - Executes daily FIRST EPSS + CISA KEV threat-intelligence synchronization (`INTEL_SYNC_CRON`).
    """

    _last_tick_at: Optional[datetime] = None
    _last_intel_sync_at: Optional[datetime] = None

    @classmethod
    async def dispatch_scheduled_scans(
        cls,
        db: AsyncSession,
        *,
        now: Optional[datetime] = None,
        force_all_scheduled: bool = False,
        actor_id: Optional[uuid.UUID] = None,
    ) -> Dict[str, Any]:
        eval_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        cls._last_tick_at = eval_time

        assets = (
            await db.execute(select(Asset).where(Asset.schedule_cron.is_not(None)))
        ).scalars().all()

        matched_assets: List[str] = []
        created_job_ids: List[str] = []

        for asset in assets:
            cron_expr = (asset.schedule_cron or "").strip()
            if not cron_expr:
                continue
            if not force_all_scheduled and not CronMatcher.matches(cron_expr, eval_time):
                continue

            matched_assets.append(asset.name)
            scanners = list(asset.enabled_scanners or ["nuclei"])
            for scanner_name in scanners:
                job = ScanJob(
                    asset_id=asset.id,
                    scanner=scanner_name.strip().lower(),
                    status=ScanJobStatus.queued,
                    summary={"logs": [], "trigger": "schedule_cron", "cron": cron_expr},
                )
                db.add(job)
                await db.flush()
                job = await ScanOrchestrator.execute_scan_job(
                    db,
                    job.id,
                    actor_id=actor_id,
                )
                created_job_ids.append(str(job.id))

        summary = {
            "evaluated_at": eval_time.isoformat(),
            "scheduled_assets_checked": len(assets),
            "matched_assets": matched_assets,
            "dispatched_jobs_count": len(created_job_ids),
            "dispatched_job_ids": created_job_ids,
        }

        if created_job_ids:
            await record_audit_log(
                db,
                actor_id=actor_id,
                action="scheduler.asset_scans_dispatched",
                resource_type="scheduler",
                metadata=summary,
            )
            await db.commit()

        return summary

    @classmethod
    async def tick(
        cls,
        db: AsyncSession,
        *,
        now: Optional[datetime] = None,
        force_all_scheduled: bool = False,
        run_intel_if_due: bool = True,
        actor_id: Optional[uuid.UUID] = None,
    ) -> Dict[str, Any]:
        """Run one scheduler evaluation cycle for both per-asset cron scans and daily EPSS/KEV sync."""
        eval_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        scan_result = await cls.dispatch_scheduled_scans(
            db,
            now=eval_time,
            force_all_scheduled=force_all_scheduled,
            actor_id=actor_id,
        )

        intel_result: Optional[Dict[str, Any]] = None
        intel_due = CronMatcher.matches(settings.INTEL_SYNC_CRON, eval_time)
        if run_intel_if_due and (force_all_scheduled or intel_due):
            intel_result = await IntelSyncService.sync_feeds(db, actor_id=actor_id)
            cls._last_intel_sync_at = eval_time

        return {
            "status": "ok",
            "evaluated_at": eval_time.isoformat(),
            "intel_sync_cron": settings.INTEL_SYNC_CRON,
            "intel_sync_executed": intel_result is not None,
            "intel_sync_summary": intel_result,
            "scans": scan_result,
        }

    @classmethod
    async def get_status(cls, db: AsyncSession) -> Dict[str, Any]:
        assets = (
            await db.execute(select(Asset).where(Asset.schedule_cron.is_not(None)))
        ).scalars().all()
        scheduled_list = [
            {
                "asset_id": str(a.id),
                "name": a.name,
                "target": a.target,
                "schedule_cron": a.schedule_cron,
                "enabled_scanners": a.enabled_scanners,
            }
            for a in assets
            if a.schedule_cron and a.schedule_cron.strip()
        ]
        return {
            "status": "active",
            "intel_sync_cron": settings.INTEL_SYNC_CRON,
            "last_tick_at": cls._last_tick_at.isoformat() if cls._last_tick_at else None,
            "last_intel_sync_at": (
                cls._last_intel_sync_at.isoformat() if cls._last_intel_sync_at else None
            ),
            "scheduled_assets_count": len(scheduled_list),
            "scheduled_assets": scheduled_list,
        }
