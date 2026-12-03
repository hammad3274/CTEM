from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import record_audit_log
from app.core.security import require_analyst, require_viewer
from app.db.models import Asset, ScanJob, ScanJobStatus, User
from app.db.session import AsyncSessionLocal, get_db
from app.schemas.scans import ScanJobRead, ScanTriggerRequest
from app.services.scan_orchestrator import ScanLogBroadcaster, ScanOrchestrator

router = APIRouter(prefix="/scans", tags=["Scanner Orchestration & Live Logs"])
ws_router = APIRouter(tags=["Live Scan WebSockets"])


def _to_scan_job_read(job: ScanJob) -> ScanJobRead:
    asset = job.asset
    return ScanJobRead(
        id=job.id,
        asset_id=job.asset_id,
        asset_name=asset.name if asset else None,
        asset_target=asset.target if asset else None,
        scanner=job.scanner,
        status=job.status,
        external_task_id=job.external_task_id,
        started_at=job.started_at,
        finished_at=job.finished_at,
        summary=dict(job.summary or {}),
        error_message=job.error_message,
        created_at=job.created_at,
    )


@router.get("", response_model=List[ScanJobRead])
async def list_scan_jobs(
    asset_id: Optional[uuid.UUID] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    job_status: Optional[ScanJobStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[ScanJobRead]:
    """List scan jobs ordered from newest to oldest."""
    stmt = (
        select(ScanJob)
        .options(selectinload(ScanJob.asset))
        .order_by(ScanJob.created_at.desc())
        .limit(limit)
    )
    if asset_id is not None:
        stmt = stmt.where(ScanJob.asset_id == asset_id)
    if scanner:
        stmt = stmt.where(ScanJob.scanner == scanner.strip().lower())
    if job_status is not None:
        stmt = stmt.where(ScanJob.status == job_status)

    rows = (await db.execute(stmt)).scalars().all()
    return [_to_scan_job_read(j) for j in rows]


@router.get("/{job_id}", response_model=ScanJobRead)
async def get_scan_job(
    job_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> ScanJobRead:
    """Get details and reconciliation summary for a specific scan job."""
    stmt = (
        select(ScanJob)
        .options(selectinload(ScanJob.asset))
        .where(ScanJob.id == job_id)
    )
    job = (await db.execute(stmt)).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    return _to_scan_job_read(job)


@router.get("/{job_id}/logs")
async def get_scan_job_logs(
    job_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Return captured log lines for a scan job."""
    job = (
        await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")

    logs = list((job.summary or {}).get("logs", []))
    return {
        "job_id": str(job.id),
        "status": job.status.value,
        "logs": logs,
    }


@router.post("", response_model=List[ScanJobRead], status_code=status.HTTP_201_CREATED)
async def trigger_scans(
    payload: ScanTriggerRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> List[ScanJobRead]:
    """Trigger on-demand scans for an asset across selected or enabled scanners (US-2)."""
    asset = (
        await db.execute(select(Asset).where(Asset.id == payload.asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    scanners_to_run = (
        payload.scanners
        if payload.scanners
        else list(asset.enabled_scanners or ["nuclei"])
    )
    if not scanners_to_run:
        scanners_to_run = ["nuclei"]

    created_jobs: List[ScanJob] = []
    for scanner_name in scanners_to_run:
        job = ScanJob(
            asset_id=asset.id,
            scanner=scanner_name.strip().lower(),
            status=ScanJobStatus.queued,
            summary={"logs": []},
        )
        db.add(job)
        await db.flush()
        created_jobs.append(job)

        await record_audit_log(
            db,
            actor_id=current_user.id,
            action="scan_job.triggered",
            resource_type="scan_job",
            resource_id=job.id,
            metadata={
                "asset_id": str(asset.id),
                "asset_name": asset.name,
                "scanner": job.scanner,
                "target": asset.target,
            },
        )

    await db.commit()

    async def _run_single_job(
        jid: uuid.UUID,
        actor_uuid: uuid.UUID,
        opts: Optional[Dict[str, Any]],
    ) -> None:
        async with AsyncSessionLocal() as bg_db:
            await ScanOrchestrator.execute_scan_job(
                bg_db,
                jid,
                actor_id=actor_uuid,
                options=opts,
            )

    async def _run_jobs_in_background(
        job_ids: List[uuid.UUID],
        actor_uuid: uuid.UUID,
        opts: Optional[Dict[str, Any]],
    ) -> None:
        await asyncio.gather(
            *(_run_single_job(jid, actor_uuid, opts) for jid in job_ids),
            return_exceptions=True,
        )

    results: List[ScanJobRead] = []
    if payload.run_async:
        job_ids = [j.id for j in created_jobs]
        asyncio.create_task(
            _run_jobs_in_background(job_ids, current_user.id, payload.options)
        )
        for job in created_jobs:
            job.asset = asset
            results.append(_to_scan_job_read(job))
        return results

    for job in created_jobs:
        if payload.run_inline:
            job = await ScanOrchestrator.execute_scan_job(
                db,
                job.id,
                actor_id=current_user.id,
                options=payload.options,
            )
        job.asset = asset
        results.append(_to_scan_job_read(job))

    return results


@ws_router.websocket("/ws/scans/{job_id}")
@ws_router.websocket("/api/v1/ws/scans/{job_id}")
async def scan_logs_websocket(websocket: WebSocket, job_id: uuid.UUID) -> None:
    """
    Stream live scan job logs over WebSockets (`/ws/scans/{job_id}`, T3.7).
    Replays existing job logs immediately and streams live pub/sub events until completion.
    """
    await websocket.accept()
    local_q = ScanLogBroadcaster.subscribe_local(job_id)

    try:
        async with AsyncSessionLocal() as db:
            job = (
                await db.execute(select(ScanJob).where(ScanJob.id == job_id))
            ).scalar_one_or_none()
            if job is None:
                await websocket.send_json(
                    {"job_id": str(job_id), "event": "error", "message": "Scan job not found"}
                )
                await websocket.close()
                return

            existing_logs: List[str] = list((job.summary or {}).get("logs", []))
            for line in existing_logs:
                await websocket.send_json(
                    {
                        "job_id": str(job_id),
                        "event": "log",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "message": line,
                    }
                )

            if job.status in (
                ScanJobStatus.completed,
                ScanJobStatus.failed,
                ScanJobStatus.blocked_by_scope,
            ):
                await websocket.send_json(
                    {
                        "job_id": str(job_id),
                        "event": "done",
                        "status": job.status.value,
                        "message": f"Scan job finished with status: {job.status.value}",
                    }
                )
                await websocket.close()
                return

        # Stream live updates from queue until 'done' or client disconnect
        while True:
            try:
                raw_msg = await asyncio.wait_for(local_q.get(), timeout=30.0)
                data = json.loads(raw_msg)
                await websocket.send_json(data)
                if data.get("event") == "done":
                    await websocket.close()
                    break
            except asyncio.TimeoutError:
                await websocket.send_json(
                    {"job_id": str(job_id), "event": "heartbeat", "message": "ping"}
                )
    except WebSocketDisconnect:
        pass
    finally:
        ScanLogBroadcaster.unsubscribe_local(job_id, local_q)
