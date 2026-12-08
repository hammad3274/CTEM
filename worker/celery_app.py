from __future__ import annotations

import asyncio
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from celery import Celery
from celery.schedules import crontab

# Ensure both `worker/` and `api/` are on sys.path when running inside the worker container or repo
_HERE = Path(__file__).resolve().parent
_API_DIR = _HERE.parent / "api"
for candidate in (_HERE, _API_DIR, Path("/app/api"), Path("/app")):
    if candidate.exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = os.getenv("REDIS_PORT", "6379")
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", f"redis://{REDIS_HOST}:{REDIS_PORT}/0")
CELERY_RESULT_BACKEND = os.getenv(
    "CELERY_RESULT_BACKEND", f"redis://{REDIS_HOST}:{REDIS_PORT}/1"
)

celery_app = Celery(
    "ctem_worker",
    broker=CELERY_BROKER_URL,
    backend=CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "daily-threat-intel-sync": {
            "task": "ctem.sync_threat_intel",
            "schedule": crontab(hour=2, minute=0),
        },
        "scheduled-asset-scans-dispatcher": {
            "task": "ctem.dispatch_scheduled_asset_scans",
            "schedule": crontab(minute="*"),
        },
    },
)


@celery_app.task(name="ctem.run_scan_job")
def run_scan_job_task(
    job_id: str,
    actor_id: Optional[str] = None,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Celery task executing a single ScanJob via ScanOrchestrator."""
    from app.db.session import AsyncSessionLocal, engine
    from app.services.scan_orchestrator import (
        ScanOrchestrator,
        register_ticket_closer_hook,
    )
    from app.services.ticket_service import _scan_orchestrator_ticket_closer

    register_ticket_closer_hook(_scan_orchestrator_ticket_closer)

    async def _run() -> Dict[str, Any]:
        try:
            async with AsyncSessionLocal() as db:
                job = await ScanOrchestrator.execute_scan_job(
                    db,
                    uuid.UUID(job_id),
                    actor_id=uuid.UUID(actor_id) if actor_id else None,
                    options=options,
                )
                return {
                    "job_id": str(job.id),
                    "status": job.status.value,
                    "summary": job.summary,
                }
        finally:
            await engine.dispose()

    return asyncio.run(_run())


@celery_app.task(name="ctem.sync_threat_intel")
def sync_threat_intel_task() -> Dict[str, Any]:
    """Periodic Celery task syncing FIRST EPSS & CISA KEV feeds into PostgreSQL."""
    from app.db.session import AsyncSessionLocal, engine
    from app.services.intel_sync import IntelSyncService

    async def _run() -> Dict[str, Any]:
        try:
            async with AsyncSessionLocal() as db:
                return await IntelSyncService.sync_feeds(db)
        finally:
            await engine.dispose()

    return asyncio.run(_run())


@celery_app.task(name="ctem.dispatch_scheduled_asset_scans")
def dispatch_scheduled_asset_scans_task() -> Dict[str, Any]:
    """Periodic Celery task evaluating per-asset `schedule_cron` and triggering scans (T4.3)."""
    from datetime import datetime, timezone

    from app.db.session import AsyncSessionLocal, engine
    from app.services.scan_orchestrator import register_ticket_closer_hook
    from app.services.scheduler import PlatformSchedulerService
    from app.services.ticket_service import _scan_orchestrator_ticket_closer

    register_ticket_closer_hook(_scan_orchestrator_ticket_closer)

    async def _run() -> Dict[str, Any]:
        try:
            tick_time = datetime.now(timezone.utc).replace(second=0, microsecond=0)
            if not await PlatformSchedulerService.try_acquire_minute_lock(tick_time):
                return {"skipped": True, "reason": "already_dispatched_for_minute"}
            async with AsyncSessionLocal() as db:
                return await PlatformSchedulerService.dispatch_scheduled_scans(
                    db, now=tick_time
                )
        finally:
            await engine.dispose()

    return asyncio.run(_run())
