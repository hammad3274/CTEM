from __future__ import annotations

import csv
import gzip
import io
import logging
import uuid
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.db.models import Finding, IntelCache
from app.services.risk_engine import RiskScoringService

logger = logging.getLogger("ctem.intel_sync")

# Built-in offline fallback baseline so slow/air-gapped environments still have rich KEV & EPSS data
BASELINE_INTEL_RECORDS: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-44228",
        "epss_score": 0.9756,
        "epss_percentile": 0.9999,
        "in_kev": True,
        "kev_due_date": date(2021, 12, 24),
    },
    {
        "cve_id": "CVE-2023-44487",
        "epss_score": 0.9432,
        "epss_percentile": 0.9985,
        "in_kev": True,
        "kev_due_date": date(2023, 10, 31),
    },
    {
        "cve_id": "CVE-2024-3094",
        "epss_score": 0.8910,
        "epss_percentile": 0.9940,
        "in_kev": False,
        "kev_due_date": None,
    },
    {
        "cve_id": "CVE-2023-34362",
        "epss_score": 0.9712,
        "epss_percentile": 0.9995,
        "in_kev": True,
        "kev_due_date": date(2023, 6, 23),
    },
    {
        "cve_id": "CVE-2024-6387",
        "epss_score": 0.7845,
        "epss_percentile": 0.9850,
        "in_kev": True,
        "kev_due_date": date(2024, 7, 30),
    },
    {
        "cve_id": "CVE-2023-22515",
        "epss_score": 0.9688,
        "epss_percentile": 0.9992,
        "in_kev": True,
        "kev_due_date": date(2023, 10, 17),
    },
]


class IntelSyncService:
    """Fetches and caches FIRST EPSS & CISA KEV threat intelligence with offline resilience."""

    @staticmethod
    async def upsert_records(
        db: AsyncSession,
        records: Sequence[Dict[str, Any]],
    ) -> int:
        """Idempotently upsert CVE threat intelligence entries into `intel_cache`."""
        if not records:
            return 0

        now = datetime.now(timezone.utc)
        cve_ids = [str(r["cve_id"]).strip().upper() for r in records if r.get("cve_id")]
        existing_rows = (
            await db.execute(select(IntelCache).where(IntelCache.cve_id.in_(cve_ids)))
        ).scalars().all()
        existing_map: Dict[str, IntelCache] = {row.cve_id: row for row in existing_rows}

        count = 0
        for rec in records:
            cve_id = str(rec.get("cve_id", "")).strip().upper()
            if not cve_id:
                continue

            due_date = rec.get("kev_due_date")
            if isinstance(due_date, str) and due_date:
                try:
                    due_date = date.fromisoformat(due_date[:10])
                except ValueError:
                    due_date = None

            entry = existing_map.get(cve_id)
            if entry is None:
                entry = IntelCache(
                    cve_id=cve_id,
                    epss_score=float(rec.get("epss_score", 0.0)),
                    epss_percentile=float(rec.get("epss_percentile", 0.0)),
                    in_kev=bool(rec.get("in_kev", False)),
                    kev_due_date=due_date,
                    updated_at=now,
                )
                db.add(entry)
                existing_map[cve_id] = entry
            else:
                if "epss_score" in rec and rec["epss_score"] is not None:
                    entry.epss_score = float(rec["epss_score"])
                if "epss_percentile" in rec and rec["epss_percentile"] is not None:
                    entry.epss_percentile = float(rec["epss_percentile"])
                if "in_kev" in rec and rec["in_kev"] is not None:
                    entry.in_kev = bool(rec["in_kev"])
                if due_date is not None:
                    entry.kev_due_date = due_date
                entry.updated_at = now
            count += 1

        await db.flush()
        return count

    @classmethod
    async def ensure_baseline_seeded(cls, db: AsyncSession) -> int:
        """Ensure `intel_cache` has at least the baseline CVE records for immediate scoring."""
        total = (await db.execute(select(func.count()).select_from(IntelCache))).scalar_one()
        if total == 0:
            return await cls.upsert_records(db, BASELINE_INTEL_RECORDS)
        return 0

    @staticmethod
    def parse_kev_json(payload: Dict[str, Any]) -> Dict[str, Optional[date]]:
        """Parse CISA KEV JSON feed into a mapping of `cve_id -> dueDate`."""
        vulns = payload.get("vulnerabilities", [])
        kev_map: Dict[str, Optional[date]] = {}
        for item in vulns:
            cve_id = str(item.get("cveID", "")).strip().upper()
            if not cve_id:
                continue
            due_str = item.get("dueDate")
            due_dt: Optional[date] = None
            if isinstance(due_str, str) and due_str:
                try:
                    due_dt = date.fromisoformat(due_str[:10])
                except ValueError:
                    due_dt = None
            kev_map[cve_id] = due_dt
        return kev_map

    @staticmethod
    def parse_epss_csv(raw_bytes: bytes, target_cves: Optional[set[str]] = None) -> Dict[str, tuple[float, float]]:
        """Parse FIRST EPSS CSV or GZIP CSV into `cve_id -> (epss_score, percentile)`."""
        try:
            if raw_bytes[:2] == b"\x1f\x8b":
                text_data = gzip.decompress(raw_bytes).decode("utf-8", errors="replace")
            else:
                text_data = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            return {}

        lines = [
            line for line in text_data.splitlines() if line and not line.startswith("#")
        ]
        if not lines:
            return {}

        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        epss_map: Dict[str, tuple[float, float]] = {}
        for row in reader:
            cve_id = str(row.get("cve", "")).strip().upper()
            if not cve_id:
                continue
            if target_cves is not None and cve_id not in target_cves:
                continue
            try:
                score = float(row.get("epss", 0.0) or 0.0)
                percentile = float(row.get("percentile", 0.0) or 0.0)
                epss_map[cve_id] = (score, percentile)
            except ValueError:
                continue
        return epss_map

    @classmethod
    async def sync_feeds(
        cls,
        db: AsyncSession,
        *,
        actor_id: Optional[uuid.UUID] = None,
        timeout_seconds: float = 15.0,
    ) -> Dict[str, Any]:
        """Fetch CISA KEV + FIRST EPSS feeds with graceful fallback to local cache on network error."""
        await cls.ensure_baseline_seeded(db)

        # Collect CVEs currently referenced by findings so we always prioritize caching them
        findings_cves: set[str] = set()
        finding_rows = (await db.execute(select(Finding.cves))).scalars().all()
        for cve_list in finding_rows:
            if isinstance(cve_list, list):
                for c in cve_list:
                    if c:
                        findings_cves.add(str(c).strip().upper())

        kev_synced = 0
        epss_synced = 0
        errors: List[str] = []
        mode = "online"

        kev_map: Dict[str, Optional[date]] = {}
        epss_map: Dict[str, tuple[float, float]] = {}

        async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=True) as client:
            # 1. Fetch CISA KEV feed
            try:
                kev_resp = await client.get(settings.KEV_FEED_URL)
                kev_resp.raise_for_status()
                kev_map = cls.parse_kev_json(kev_resp.json())
                kev_synced = len(kev_map)
            except Exception as exc:
                mode = "cached_fallback"
                errors.append(f"KEV feed unreachable ({exc.__class__.__name__})")
                logger.warning("CISA KEV feed sync fell back to local cache: %s", exc)

            # 2. Fetch FIRST EPSS feed (target known KEV CVEs + active finding CVEs to stay fast & light)
            try:
                target_cves = set(kev_map.keys()) | findings_cves
                epss_resp = await client.get(settings.EPSS_FEED_URL)
                epss_resp.raise_for_status()
                epss_map = cls.parse_epss_csv(
                    epss_resp.content,
                    target_cves=target_cves if target_cves else None,
                )
                epss_synced = len(epss_map)
            except Exception as exc:
                mode = "cached_fallback"
                errors.append(f"EPSS feed unreachable ({exc.__class__.__name__})")
                logger.warning("FIRST EPSS feed sync fell back to local cache: %s", exc)

        # Merge fetched KEV and EPSS records into `intel_cache`
        combined_cves = set(kev_map.keys()) | set(epss_map.keys())
        records_to_upsert: List[Dict[str, Any]] = []
        for cve_id in combined_cves:
            rec: Dict[str, Any] = {"cve_id": cve_id}
            if cve_id in kev_map:
                rec["in_kev"] = True
                rec["kev_due_date"] = kev_map[cve_id]
            if cve_id in epss_map:
                rec["epss_score"] = epss_map[cve_id][0]
                rec["epss_percentile"] = epss_map[cve_id][1]
            records_to_upsert.append(rec)

        upserted = await cls.upsert_records(db, records_to_upsert)
        recalculated = await RiskScoringService.recalculate_all_findings(db)

        total_cached = (
            await db.execute(select(func.count()).select_from(IntelCache))
        ).scalar_one()

        summary = {
            "status": "ok",
            "mode": mode,
            "kev_fetched": kev_synced,
            "epss_fetched": epss_synced,
            "records_upserted": upserted,
            "total_cached_cves": total_cached,
            "findings_recalculated": recalculated,
            "warnings": errors,
        }

        await record_audit_log(
            db,
            actor_id=actor_id,
            action="intel_cache.synced",
            resource_type="intel_cache",
            metadata=summary,
        )
        await db.commit()
        return summary
