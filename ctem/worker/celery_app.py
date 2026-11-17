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
            "schedule": crontab(minute="*/15"),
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
    from app.db.session import AsyncSessionLocal
    from app.services.scan_orchestrator import ScanOrchestrator

    async def _run() -> Dict[str, Any]:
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

    return asyncio.run(_run())


@celery_app.task(name="ctem.sync_threat_intel")
def sync_threat_intel_task() -> Dict[str, Any]:
    """Periodic Celery task syncing FIRST EPSS & CISA KEV feeds into PostgreSQL."""
    from app.db.session import AsyncSessionLocal
    from app.services.intel_sync import IntelSyncService

    async def _run() -> Dict[str, Any]:
        async with AsyncSessionLocal() as db:
            return await IntelSyncService.sync_feeds(db)

    return asyncio.run(_run())


@celery_app.task(name="ctem.dispatch_scheduled_asset_scans")
def dispatch_scheduled_asset_scans_task() -> Dict[str, Any]:
    """Periodic Celery task checking assets with `schedule_cron` configured and triggering scans."""
    from sqlalchemy import select
    from app.db.models import Asset, ScanJob, ScanJobStatus
    from app.db.session import AsyncSessionLocal
    from app.services.scan_orchestrator import ScanOrchestrator

    async def _run() -> Dict[str, Any]:
        dispatched = 0
        async with AsyncSessionLocal() as db:
            assets = (
                await db.execute(select(Asset).where(Asset.schedule_cron.is_not(None)))
            ).scalars().all()
            for asset in assets:
                if not asset.schedule_cron or not asset.schedule_cron.strip():
                    continue
                for scanner_name in asset.enabled_scanners or ["nuclei"]:
                    job = ScanJob(
                        asset_id=asset.id,
                        scanner=scanner_name,
                        status=ScanJobStatus.queued,
                        summary={"logs": []},
                    )
                    db.add(job)
                    await db.flush()
                    await ScanOrchestrator.execute_scan_job(db, job.id)
                    dispatched += 1
        return {"dispatched_jobs": dispatched}

    return asyncio.run(_run())
