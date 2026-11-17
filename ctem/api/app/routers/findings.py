from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import record_audit_log
from app.core.security import require_analyst, require_viewer
from app.db.models import (
    Asset,
    Finding,
    FindingPriority,
    FindingSeverity,
    FindingStatus,
    IntelCache,
    User,
    ValidationStatus,
)
from app.db.session import get_db
from app.schemas.findings import (
    ExposureGroupRead,
    FindingCreate,
    FindingRead,
    IntelCacheRead,
    IntelCacheUpsert,
    RiskBreakdownSchema,
)
from app.services.intel_sync import IntelSyncService
from app.services.risk_engine import RiskScoringService

router = APIRouter(prefix="/findings", tags=["Findings, Prioritization & Threat Intel"])

SEVERITY_RANK: Dict[FindingSeverity, int] = {
    FindingSeverity.Critical: 5,
    FindingSeverity.High: 4,
    FindingSeverity.Medium: 3,
    FindingSeverity.Low: 2,
    FindingSeverity.Info: 1,
}


def _to_finding_read(finding: Finding) -> FindingRead:
    asset = finding.asset
    breakdown = RiskScoringService.calculate(
        cvss_score=finding.cvss_score,
        severity=finding.severity,
        epss_score=finding.epss_score,
        is_kev=finding.is_kev,
        business_context=asset.business_context if asset else [],
        qod=finding.qod,
    )
    return FindingRead(
        id=finding.id,
        asset_id=finding.asset_id,
        asset_name=asset.name if asset else None,
        asset_target=asset.target if asset else None,
        business_context=list(asset.business_context) if asset and asset.business_context else [],
        scanner=finding.scanner,
        fingerprint=finding.fingerprint,
        title=finding.title,
        description=finding.description,
        remediation=finding.remediation,
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cves=list(finding.cves or []),
        qod=finding.qod,
        epss_score=finding.epss_score,
        is_kev=finding.is_kev,
        risk_score=finding.risk_score,
        priority=finding.priority,
        status=finding.status,
        validation_status=finding.validation_status,
        location=finding.location,
        raw_evidence=dict(finding.raw_evidence or {}),
        risk_breakdown=RiskBreakdownSchema(
            base_cvss=breakdown.base_cvss,
            epss_factor=breakdown.epss_factor,
            business_multiplier=breakdown.business_multiplier,
            kev_boost=breakdown.kev_boost,
            qod_weight=breakdown.qod_weight,
            risk_score=finding.risk_score,
            priority=finding.priority,
        ),
        first_seen=finding.first_seen,
        last_seen=finding.last_seen,
    )


def _build_filtered_query(
    *,
    asset_id: Optional[uuid.UUID] = None,
    scanner: Optional[str] = None,
    priority: Optional[FindingPriority] = None,
    severity: Optional[FindingSeverity] = None,
    finding_status: Optional[FindingStatus] = None,
    validation_status: Optional[ValidationStatus] = None,
    is_kev: Optional[bool] = None,
    include_false_positives: bool = False,
):
    stmt = (
        select(Finding)
        .options(selectinload(Finding.asset))
        .order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
    )
    if asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if scanner:
        stmt = stmt.where(Finding.scanner == scanner.strip().lower())
    if priority is not None:
        stmt = stmt.where(Finding.priority == priority)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if finding_status is not None:
        stmt = stmt.where(Finding.status == finding_status)
    if validation_status is not None:
        stmt = stmt.where(Finding.validation_status == validation_status)
    elif not include_false_positives:
        stmt = stmt.where(Finding.validation_status != ValidationStatus.false_positive)
    if is_kev is not None:
        stmt = stmt.where(Finding.is_kev.is_(is_kev))
    return stmt


@router.get("", response_model=List[FindingRead])
async def list_findings(
    asset_id: Optional[uuid.UUID] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    priority: Optional[FindingPriority] = Query(default=None),
    severity: Optional[FindingSeverity] = Query(default=None),
    finding_status: Optional[FindingStatus] = Query(default=None, alias="status"),
    validation_status: Optional[ValidationStatus] = Query(default=None),
    is_kev: Optional[bool] = Query(default=None),
    include_false_positives: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[FindingRead]:
    """Return prioritized findings in a flat list sorted by Risk Score descending."""
    stmt = _build_filtered_query(
        asset_id=asset_id,
        scanner=scanner,
        priority=priority,
        severity=severity,
        finding_status=finding_status,
        validation_status=validation_status,
        is_kev=is_kev,
        include_false_positives=include_false_positives,
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [_to_finding_read(f) for f in rows]


@router.get("/grouped", response_model=List[ExposureGroupRead])
async def list_grouped_findings(
    asset_id: Optional[uuid.UUID] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    priority: Optional[FindingPriority] = Query(default=None),
    severity: Optional[FindingSeverity] = Query(default=None),
    finding_status: Optional[FindingStatus] = Query(
        default=FindingStatus.active, alias="status"
    ),
    include_false_positives: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[ExposureGroupRead]:
    """Return findings grouped by unique CVE or exposure signature and ranked by Risk Score (US-4 / T2.4)."""
    stmt = _build_filtered_query(
        asset_id=asset_id,
        scanner=scanner,
        priority=priority,
        severity=severity,
        finding_status=finding_status,
        include_false_positives=include_false_positives,
    )
    rows = (await db.execute(stmt)).scalars().all()

    groups: Dict[str, List[FindingRead]] = {}
    for finding in rows:
        f_read = _to_finding_read(finding)
        if f_read.cves:
            group_key = f_read.cves[0].upper()
        else:
            group_key = f"{f_read.scanner}:{f_read.title}"
        groups.setdefault(group_key, []).append(f_read)

    result: List[ExposureGroupRead] = []
    for group_key, items in groups.items():
        # Items are already ordered by risk_score desc; first item is the highest-risk representative
        top = max(items, key=lambda x: x.risk_score)
        all_cves: List[str] = []
        scanners_set: List[str] = []
        asset_ids = set()

        for item in items:
            asset_ids.add(item.asset_id)
            if item.scanner not in scanners_set:
                scanners_set.append(item.scanner)
            for c in item.cves:
                cu = c.upper()
                if cu not in all_cves:
                    all_cves.append(cu)

        highest_sev = max(items, key=lambda x: SEVERITY_RANK.get(x.severity, 1)).severity

        result.append(
            ExposureGroupRead(
                group_key=group_key,
                title=top.title,
                cves=all_cves,
                severity=highest_sev,
                priority=top.priority,
                max_risk_score=top.risk_score,
                max_cvss_score=max(i.cvss_score for i in items),
                max_epss_score=max(i.epss_score for i in items),
                is_kev=any(i.is_kev for i in items),
                affected_asset_count=len(asset_ids),
                finding_count=len(items),
                scanners=scanners_set,
                risk_breakdown=top.risk_breakdown
                or RiskBreakdownSchema(
                    base_cvss=top.cvss_score,
                    epss_factor=top.epss_score,
                    business_multiplier=1.0,
                    kev_boost=2.0 if top.is_kev else 1.0,
                    qod_weight=1.0,
                    risk_score=top.risk_score,
                    priority=top.priority,
                ),
                findings=items,
            )
        )

    result.sort(key=lambda g: g.max_risk_score, reverse=True)
    return result


@router.get("/intel/cache", response_model=List[IntelCacheRead])
async def list_intel_cache(
    kev_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[IntelCacheRead]:
    """Inspect locally cached FIRST EPSS and CISA KEV records (`intel_cache`)."""
    await IntelSyncService.ensure_baseline_seeded(db)
    await db.commit()

    stmt = select(IntelCache).order_by(IntelCache.epss_score.desc()).limit(limit)
    if kev_only:
        stmt = stmt.where(IntelCache.in_kev.is_(True))
    rows = (await db.execute(stmt)).scalars().all()
    return [IntelCacheRead.model_validate(r) for r in rows]


@router.post("/intel/cache", response_model=List[IntelCacheRead])
async def upsert_intel_cache(
    payload: List[IntelCacheUpsert],
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> List[IntelCacheRead]:
    """Upsert CVE entries into local `intel_cache` and automatically recalculate finding risk scores."""
    records = [item.model_dump() for item in payload]
    await IntelSyncService.upsert_records(db, records)
    recalc_count = await RiskScoringService.recalculate_all_findings(db)

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="intel_cache.manual_upsert",
        resource_type="intel_cache",
        metadata={
            "cves_upserted": [r["cve_id"].upper() for r in records],
            "findings_recalculated": recalc_count,
        },
    )
    await db.commit()

    cve_ids = [r["cve_id"].strip().upper() for r in records]
    rows = (
        await db.execute(select(IntelCache).where(IntelCache.cve_id.in_(cve_ids)))
    ).scalars().all()
    return [IntelCacheRead.model_validate(r) for r in rows]


@router.post("/intel/sync")
async def sync_threat_intel(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """Trigger FIRST EPSS and CISA KEV threat-intelligence feed synchronization with offline fallback."""
    return await IntelSyncService.sync_feeds(db, actor_id=current_user.id)


@router.post("/recalculate")
async def recalculate_all_risk_scores(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """Recalculate Risk Scores and Priority buckets for all findings."""
    await IntelSyncService.ensure_baseline_seeded(db)
    count = await RiskScoringService.recalculate_all_findings(db)
    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="findings.risk_recalculated",
        resource_type="finding",
        metadata={"findings_recalculated": count},
    )
    await db.commit()
    return {"status": "ok", "findings_recalculated": count}


@router.get("/{finding_id}", response_model=FindingRead)
async def get_finding(
    finding_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> FindingRead:
    """Get full details and Risk Score breakdown for a single finding."""
    stmt = (
        select(Finding)
        .options(selectinload(Finding.asset))
        .where(Finding.id == finding_id)
    )
    finding = (await db.execute(stmt)).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return _to_finding_read(finding)


@router.post("", response_model=FindingRead, status_code=status.HTTP_201_CREATED)
async def upsert_finding(
    payload: FindingCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> FindingRead:
    """Idempotently ingest or update a finding on `(asset_id, scanner, fingerprint)` with Risk Scoring."""
    asset = (
        await db.execute(select(Asset).where(Asset.id == payload.asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    await IntelSyncService.ensure_baseline_seeded(db)

    scanner_norm = payload.scanner.strip().lower()
    fingerprint = (
        payload.fingerprint.strip()
        if payload.fingerprint
        else hashlib.sha256(
            f"{scanner_norm}:{payload.title.strip()}:{payload.location.strip()}".encode(
                "utf-8"
            )
        ).hexdigest()
    )

    existing = (
        await db.execute(
            select(Finding)
            .options(selectinload(Finding.asset))
            .where(
                Finding.asset_id == asset.id,
                Finding.scanner == scanner_norm,
                Finding.fingerprint == fingerprint,
            )
        )
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    normalized_cves = [c.strip().upper() for c in payload.cves if c and c.strip()]

    if existing is None:
        finding = Finding(
            asset_id=asset.id,
            scanner=scanner_norm,
            fingerprint=fingerprint,
            title=payload.title.strip(),
            description=payload.description,
            remediation=payload.remediation,
            severity=payload.severity,
            cvss_score=payload.cvss_score or 0.0,
            cves=normalized_cves,
            qod=payload.qod,
            location=payload.location,
            raw_evidence=payload.raw_evidence,
            status=FindingStatus.active,
            validation_status=ValidationStatus.unreviewed,
            first_seen=now,
            last_seen=now,
        )
        db.add(finding)
        await RiskScoringService.apply_to_finding(db, finding, asset=asset)
        await db.flush()
        finding.asset = asset
    else:
        existing.title = payload.title.strip()
        existing.description = payload.description
        existing.remediation = payload.remediation
        existing.severity = payload.severity
        if payload.cvss_score is not None:
            existing.cvss_score = payload.cvss_score
        existing.cves = normalized_cves
        existing.qod = payload.qod
        existing.location = payload.location
        existing.raw_evidence = payload.raw_evidence
        existing.last_seen = now

        # Reopen previously fixed findings (Regression edge case in spec.md §5)
        if existing.status == FindingStatus.fixed:
            existing.status = FindingStatus.reopened
            await record_audit_log(
                db,
                actor_id=current_user.id,
                action="finding.reopened_regression",
                resource_type="finding",
                resource_id=existing.id,
                metadata={"asset_id": str(asset.id), "title": existing.title},
            )

        # Preserve existing validation_status (e.g. false_positive / validated) across rescans
        await RiskScoringService.apply_to_finding(db, existing, asset=asset)
        finding = existing

    await db.commit()
    await db.refresh(finding)
    finding.asset = asset
    return _to_finding_read(finding)
