from __future__ import annotations

import asyncio
import json
import logging
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.scope_guard import ScopeBlockedError, ScopeGuard
from app.db.models import Asset, AssetType, ScanJob, ScanJobStatus

# Ensure `worker/` directory is importable from `api/` both locally and in Docker
_REPO_ROOT = Path(__file__).resolve().parents[3]
_WORKER_DIR = _REPO_ROOT / "worker"
for candidate in (_WORKER_DIR, Path("/app/worker")):
    if candidate.exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from adapters import DiscoveredAssetRecord, get_scanner_adapter  # noqa: E402
from normalizer import reconcile_scan_findings  # noqa: E402

logger = logging.getLogger("ctem.scan_orchestrator")

# In-memory pub/sub fallback queues for environments where Redis is not running (e.g. unit tests)
_LOCAL_LOG_SUBSCRIBERS: Dict[str, List[asyncio.Queue[str]]] = {}
_TICKET_CLOSER_HOOK: Optional[Callable[[AsyncSession, Any], Coroutine[Any, Any, None]]] = None


def register_ticket_closer_hook(
    hook: Callable[[AsyncSession, Any], Coroutine[Any, Any, None]]
) -> None:
    """Allow Phase 4 TicketService to register its auto-close callback with the scan normalizer."""
    global _TICKET_CLOSER_HOOK
    _TICKET_CLOSER_HOOK = hook


class ScanLogBroadcaster:
    """Publishes and subscribes to live scan logs via Redis pub/sub (`scan_logs:{job_id}`) with local fallback."""

    @staticmethod
    def channel_name(job_id: uuid.UUID | str) -> str:
        return f"scan_logs:{job_id}"

    @classmethod
    async def publish(cls, job_id: uuid.UUID | str, message: str, *, event: str = "log") -> None:
        key = str(job_id)
        payload = json.dumps(
            {
                "job_id": key,
                "event": event,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "message": message,
            }
        )

        # 1. Notify local in-process WebSocket subscribers immediately
        for q in list(_LOCAL_LOG_SUBSCRIBERS.get(key, [])):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

        # 2. Publish to Redis pub/sub channel when Redis is reachable
        if settings.REDIS_URL:
            try:
                import redis.asyncio as aioredis

                client = aioredis.from_url(
                    settings.REDIS_URL, encoding="utf-8", decode_responses=True
                )
                try:
                    await asyncio.wait_for(
                        client.publish(cls.channel_name(key), payload), timeout=1.5
                    )
                finally:
                    await client.aclose()
            except Exception:
                pass

    @classmethod
    def subscribe_local(cls, job_id: uuid.UUID | str) -> asyncio.Queue[str]:
        key = str(job_id)
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=500)
        _LOCAL_LOG_SUBSCRIBERS.setdefault(key, []).append(q)
        return q

    @classmethod
    def unsubscribe_local(cls, job_id: uuid.UUID | str, q: asyncio.Queue[str]) -> None:
        key = str(job_id)
        subs = _LOCAL_LOG_SUBSCRIBERS.get(key, [])
        if q in subs:
            subs.remove(q)
        if not subs and key in _LOCAL_LOG_SUBSCRIBERS:
            _LOCAL_LOG_SUBSCRIBERS.pop(key, None)


class ScanOrchestrator:
    """Coordinates ScopeGuard checks, scanner adapter execution, EASM asset registration, and finding normalization."""

    @staticmethod
    async def _register_discovered_assets(
        db: AsyncSession,
        parent_asset: Asset,
        discovered: List[DiscoveredAssetRecord],
        actor_id: Optional[uuid.UUID] = None,
        log_fn: Optional[Callable[[str], Coroutine[Any, Any, None]]] = None,
    ) -> int:
        """Register live child assets discovered by Subfinder + httpx if they pass ScopeGuard (T3.3)."""
        registered = 0
        for rec in discovered:
            scope_res = await ScopeGuard.check(
                db,
                rec.target,
                asset_type=rec.asset_type,
                actor_id=actor_id,
                asset_id=parent_asset.id,
                log_audit=True,
            )
            if not scope_res.allowed:
                if log_fn:
                    await log_fn(
                        f"[ScopeGuard] Skipped discovered endpoint '{rec.target}': {scope_res.reason}"
                    )
                continue

            # Check if an asset with the same target or name already exists
            existing = (
                await db.execute(
                    select(Asset).where(
                        (Asset.target == rec.target) | (Asset.name == rec.name)
                    )
                )
            ).scalar_one_or_none()

            if existing is None:
                child_type = (
                    AssetType(rec.asset_type)
                    if rec.asset_type in AssetType._value2member_map_
                    else AssetType.web_url
                )
                default_scanners = ["nuclei", "zap", "nmap", "testssl"]
                child_asset = Asset(
                    name=rec.name,
                    asset_type=child_type,
                    target=rec.target,
                    ports=rec.ports,
                    business_context=list(parent_asset.business_context or ["internet-facing"]),
                    enabled_scanners=default_scanners,
                )
                db.add(child_asset)
                await db.flush()
                registered += 1

                await record_audit_log(
                    db,
                    actor_id=actor_id,
                    action="asset.easm_auto_registered",
                    resource_type="asset",
                    resource_id=child_asset.id,
                    metadata={
                        "parent_asset_id": str(parent_asset.id),
                        "name": child_asset.name,
                        "target": child_asset.target,
                        "ports": child_asset.ports,
                    },
                )
                if log_fn:
                    await log_fn(
                        f"[EASM] Auto-registered discovered live endpoint '{child_asset.target}' as asset '{child_asset.name}'"
                    )
        return registered

    @classmethod
    async def execute_scan_job(
        cls,
        db: AsyncSession,
        job_id: uuid.UUID,
        *,
        actor_id: Optional[uuid.UUID] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScanJob:
        """Run a single `ScanJob` end-to-end: ScopeGuard -> Adapter -> Normalizer -> Redis Pub/Sub."""
        job = (
            await db.execute(select(ScanJob).where(ScanJob.id == job_id))
        ).scalar_one_or_none()
        if job is None:
            raise ValueError(f"ScanJob {job_id} not found")

        asset = (
            await db.execute(select(Asset).where(Asset.id == job.asset_id))
        ).scalar_one_or_none()
        if asset is None:
            job.status = ScanJobStatus.failed
            job.error_message = "Associated asset no longer exists"
            job.finished_at = datetime.now(timezone.utc)
            await db.commit()
            return job

        logs: List[str] = list((job.summary or {}).get("logs", []))

        async def append_log(line: str) -> None:
            timestamped = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {line}"
            logs.append(timestamped)
            await ScanLogBroadcaster.publish(job.id, timestamped, event="log")

        await append_log(
            f"Starting '{job.scanner}' scan job {job.id} for asset '{asset.name}' ({asset.target})"
        )

        # 1. Centralized Scope Guard Verification (Constitution §3 / FR-1)
        try:
            scope_res = await ScopeGuard.verify(
                db,
                asset.target,
                asset_type=asset.asset_type,
                actor_id=actor_id,
                asset_id=asset.id,
            )
            await append_log(f"[ScopeGuard] Target authorized: {scope_res.reason}")
        except ScopeBlockedError as exc:
            await append_log(f"[ScopeGuard] BLOCKED: {exc.reason}")
            job.status = ScanJobStatus.blocked_by_scope
            job.error_message = exc.reason
            job.started_at = datetime.now(timezone.utc)
            job.finished_at = datetime.now(timezone.utc)
            job.summary = {
                "new": 0,
                "updated": 0,
                "reopened": 0,
                "fixed": 0,
                "logs": logs,
            }
            await record_audit_log(
                db,
                actor_id=actor_id,
                action="scan_job.blocked_by_scope",
                resource_type="scan_job",
                resource_id=job.id,
                metadata={
                    "asset_id": str(asset.id),
                    "scanner": job.scanner,
                    "target": asset.target,
                    "reason": exc.reason,
                },
            )
            await db.commit()
            await db.refresh(job)
            await ScanLogBroadcaster.publish(
                job.id, "Scan blocked by Scope Guard", event="done"
            )
            return job

        # 2. Mark ScanJob running
        job.status = ScanJobStatus.running
        job.started_at = datetime.now(timezone.utc)
        job.summary = {"logs": logs}
        await db.commit()

        # 3. Execute Scanner Adapter
        try:
            adapter = get_scanner_adapter(job.scanner)
            adapter_result = await adapter.run(
                asset.target,
                asset_type=asset.asset_type.value,
                ports=asset.ports,
                log=append_log,
                options=options,
            )
            if adapter_result.external_task_id:
                job.external_task_id = adapter_result.external_task_id

            # 4. If EASM Subfinder+httpx discovered child endpoints, auto-register them
            discovered_count = 0
            if adapter_result.discovered_assets:
                discovered_count = await cls._register_discovered_assets(
                    db,
                    parent_asset=asset,
                    discovered=adapter_result.discovered_assets,
                    actor_id=actor_id,
                    log_fn=append_log,
                )

            # 5. Reconcile normalized findings via `worker/normalizer.py` (T3.1)
            mark_missing = True
            if options and "mark_missing_fixed" in options:
                mark_missing = bool(options["mark_missing_fixed"])

            reconcile_counts = await reconcile_scan_findings(
                db,
                asset=asset,
                scanner=job.scanner,
                normalized_findings=adapter_result.findings,
                actor_id=actor_id,
                mark_missing_fixed=mark_missing,
                ticket_closer=_TICKET_CLOSER_HOOK,
            )

            await append_log(
                f"[Normalizer] Reconciled findings for '{job.scanner}': "
                f"new={reconcile_counts['new']}, updated={reconcile_counts['updated']}, "
                f"reopened={reconcile_counts['reopened']}, fixed={reconcile_counts['fixed']}"
            )

            job.status = ScanJobStatus.completed
            job.finished_at = datetime.now(timezone.utc)
            job.summary = {
                **reconcile_counts,
                "discovered_assets": discovered_count,
                "logs": logs,
            }

            await record_audit_log(
                db,
                actor_id=actor_id,
                action="scan_job.completed",
                resource_type="scan_job",
                resource_id=job.id,
                metadata={
                    "asset_id": str(asset.id),
                    "asset_name": asset.name,
                    "scanner": job.scanner,
                    "counts": reconcile_counts,
                    "discovered_assets": discovered_count,
                },
            )
            await db.commit()
            await db.refresh(job)
            await ScanLogBroadcaster.publish(
                job.id, "Scan job completed successfully", event="done"
            )
            return job

        except Exception as exc:
            logger.exception("ScanJob %s failed: %s", job.id, exc)
            await append_log(f"[ERROR] Scan failed: {exc}")
            job.status = ScanJobStatus.failed
            job.error_message = str(exc)
            job.finished_at = datetime.now(timezone.utc)
            job.summary = {"logs": logs}
            await record_audit_log(
                db,
                actor_id=actor_id,
                action="scan_job.failed",
                resource_type="scan_job",
                resource_id=job.id,
                metadata={
                    "asset_id": str(asset.id),
                    "scanner": job.scanner,
                    "error": str(exc),
                },
            )
            await db.commit()
            await db.refresh(job)
            await ScanLogBroadcaster.publish(job.id, f"Scan failed: {exc}", event="done")
            return job
