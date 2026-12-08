from __future__ import annotations

import base64
import hashlib
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.security import require_analyst, require_viewer
from app.db.models import (
    Asset,
    Finding,
    FindingPriority,
    FindingSeverity,
    FindingStatus,
    IntelCache,
    Ticket,
    TicketProvider,
    User,
    Validation,
    ValidationDecision,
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
from app.schemas.tickets import (
    TicketRead,
    ValidationCreateRequest,
    ValidationOutcomeResponse,
    ValidationRead,
)
from app.services.intel_sync import IntelSyncService
from app.services.risk_engine import RiskScoringService
from app.services.ticket_service import TicketService

router = APIRouter(prefix="/findings", tags=["Findings, Prioritization & Threat Intel"])

SEVERITY_RANK: Dict[FindingSeverity, int] = {
    FindingSeverity.Critical: 5,
    FindingSeverity.High: 4,
    FindingSeverity.Medium: 3,
    FindingSeverity.Low: 2,
    FindingSeverity.Info: 1,
}


def _resolve_evidence_dir() -> Path:
    """Resolve a writable evidence storage directory across Docker and host environments."""
    configured = Path(settings.EVIDENCE_UPLOAD_DIR)
    try:
        configured.mkdir(parents=True, exist_ok=True)
        return configured
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "ctem_evidence"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _save_evidence_bytes(
    finding_id: uuid.UUID,
    original_filename: str,
    raw_bytes: bytes,
) -> str:
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", os.path.basename(original_filename or "proof.bin"))
    target_dir = _resolve_evidence_dir() / str(finding_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    file_path = target_dir / f"{uuid.uuid4().hex[:8]}_{safe_name}"
    file_path.write_bytes(raw_bytes)
    return str(file_path.as_posix())


def _to_ticket_read(ticket: Ticket, finding: Optional[Finding] = None) -> TicketRead:
    asset = finding.asset if finding else None
    return TicketRead(
        id=ticket.id,
        finding_id=ticket.finding_id,
        finding_title=finding.title if finding else None,
        asset_id=finding.asset_id if finding else None,
        asset_name=asset.name if asset else None,
        severity=finding.severity if finding else None,
        priority=finding.priority if finding else None,
        risk_score=finding.risk_score if finding else None,
        provider=ticket.provider,
        external_id=ticket.external_id,
        external_url=ticket.external_url,
        status=ticket.status,
        created_at=ticket.created_at,
        closed_at=ticket.closed_at,
    )


def _to_validation_read(val: Validation) -> ValidationRead:
    reviewer = val.__dict__.get("reviewer")
    return ValidationRead(
        id=val.id,
        finding_id=val.finding_id,
        reviewer_id=val.reviewer_id,
        reviewer_email=reviewer.email if reviewer else None,
        decision=val.decision,
        note=val.note,
        evidence_path=val.evidence_path,
        created_at=val.created_at,
    )


def _to_finding_read(finding: Finding) -> FindingRead:
    asset = finding.__dict__.get("asset")
    breakdown = RiskScoringService.calculate(
        cvss_score=finding.cvss_score,
        severity=finding.severity,
        epss_score=finding.epss_score,
        is_kev=finding.is_kev,
        business_context=asset.business_context if asset else [],
        qod=finding.qod,
    )

    loaded_tickets: List[Ticket] = list(finding.__dict__.get("tickets") or [])
    latest_ticket: Optional[TicketRead] = None
    if loaded_tickets:
        sorted_tickets = sorted(loaded_tickets, key=lambda t: t.created_at, reverse=True)
        latest_ticket = _to_ticket_read(sorted_tickets[0], finding)

    loaded_validations: List[Validation] = list(finding.__dict__.get("validations") or [])
    sorted_vals = sorted(loaded_validations, key=lambda v: v.created_at, reverse=True)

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
        latest_ticket=latest_ticket,
        validations=[_to_validation_read(v) for v in sorted_vals],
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
        .options(
            selectinload(Finding.asset),
            selectinload(Finding.tickets),
            selectinload(Finding.validations).selectinload(Validation.reviewer),
        )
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
    """Get full details, Risk Score breakdown, validation history, and linked ticket for a single finding."""
    stmt = (
        select(Finding)
        .options(
            selectinload(Finding.asset),
            selectinload(Finding.tickets),
            selectinload(Finding.validations).selectinload(Validation.reviewer),
        )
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
            .options(
                selectinload(Finding.asset),
                selectinload(Finding.tickets),
                selectinload(Finding.validations).selectinload(Validation.reviewer),
            )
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

        await RiskScoringService.apply_to_finding(db, existing, asset=asset)
        finding = existing

    await db.commit()
    stmt = (
        select(Finding)
        .options(
            selectinload(Finding.asset),
            selectinload(Finding.tickets),
            selectinload(Finding.validations).selectinload(Validation.reviewer),
        )
        .where(Finding.id == finding.id)
    )
    refreshed = (await db.execute(stmt)).scalar_one()
    return _to_finding_read(refreshed)


@router.get("/{finding_id}/validations", response_model=List[ValidationRead])
async def list_finding_validations(
    finding_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[ValidationRead]:
    """List validation decision history and proof notes for a finding."""
    stmt = (
        select(Validation)
        .options(selectinload(Validation.reviewer))
        .where(Validation.finding_id == finding_id)
        .order_by(Validation.created_at.desc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [_to_validation_read(v) for v in rows]


@router.get("/{finding_id}/validations/{validation_id}/evidence")
async def download_validation_evidence(
    finding_id: uuid.UUID,
    validation_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> FileResponse:
    """Download or view the proof file attached to a validation decision."""
    val = (
        await db.execute(
            select(Validation).where(
                Validation.id == validation_id,
                Validation.finding_id == finding_id,
            )
        )
    ).scalar_one_or_none()
    if val is None or not val.evidence_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Validation evidence file not found"
        )
    p = Path(val.evidence_path)
    if not p.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file missing on disk"
        )
    return FileResponse(path=str(p), filename=p.name)


@router.post("/{finding_id}/validate", response_model=ValidationOutcomeResponse)
async def validate_finding(
    finding_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> ValidationOutcomeResponse:
    """
    Validate or suppress a finding (`validated`, `false_positive`, `accepted_risk`) with proof upload (T4.1 & T4.2).
    - Supports both `application/json` and `multipart/form-data` (file upload under `evidence` or `file`).
    - When `decision == 'validated'`, automatically creates (or reuses) a GitHub Issue / Jira ticket.
    - When `decision in ('false_positive', 'accepted_risk')`, suppresses the finding and closes any open ticket.
    """
    stmt = (
        select(Finding)
        .options(selectinload(Finding.asset), selectinload(Finding.tickets))
        .where(Finding.id == finding_id)
    )
    finding = (await db.execute(stmt)).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    content_type = (request.headers.get("content-type") or "").lower()
    evidence_path: Optional[str] = None
    provider_override: Optional[TicketProvider | str] = None

    if "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
        form = await request.form()
        raw_decision = str(form.get("decision") or "").strip().lower()
        if raw_decision not in ValidationDecision._value2member_map_:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="decision must be one of: validated, false_positive, accepted_risk",
            )
        decision = ValidationDecision(raw_decision)
        note = str(form.get("note") or "").strip()
        if form.get("provider"):
            provider_override = str(form.get("provider")).strip().lower()

        upload_obj = form.get("evidence") or form.get("file")
        if upload_obj is not None and hasattr(upload_obj, "read"):
            raw_bytes = await upload_obj.read()
            filename = getattr(upload_obj, "filename", None) or "evidence.txt"
            if raw_bytes:
                evidence_path = _save_evidence_bytes(finding.id, filename, raw_bytes)
    else:
        try:
            body_json = await request.json()
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JSON payload",
            ) from exc
        parsed = ValidationCreateRequest.model_validate(body_json)
        decision = parsed.decision
        note = parsed.note.strip()
        provider_override = parsed.provider

        if parsed.evidence_content_base64:
            try:
                raw_bytes = base64.b64decode(parsed.evidence_content_base64)
            except Exception:
                raw_bytes = parsed.evidence_content_base64.encode("utf-8")
            evidence_path = _save_evidence_bytes(
                finding.id,
                parsed.evidence_filename or "proof.txt",
                raw_bytes,
            )

    # 1. Update finding.validation_status
    finding.validation_status = ValidationStatus(decision.value)

    # 2. Record Validation row
    validation = Validation(
        finding_id=finding.id,
        reviewer_id=current_user.id,
        decision=decision,
        note=note,
        evidence_path=evidence_path,
    )
    db.add(validation)
    await db.flush()
    validation.reviewer = current_user

    # 3. Closed-loop Ticket Action (T4.2 / US-6)
    created_or_open_ticket: Optional[Ticket] = None
    closed_tickets: List[Ticket] = []

    if decision == ValidationDecision.validated:
        created_or_open_ticket = await TicketService.ensure_ticket_for_validated_finding(
            db,
            finding,
            validation=validation,
            provider_override=provider_override,
            actor_id=current_user.id,
        )
    else:
        closed_tickets = await TicketService.close_open_tickets_for_finding(
            db,
            finding,
            actor_id=current_user.id,
            reason=f"Finding marked as '{decision.value}' by {current_user.email}.",
        )

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action=f"finding.validation.{decision.value}",
        resource_type="finding",
        resource_id=finding.id,
        metadata={
            "decision": decision.value,
            "note": note,
            "evidence_path": evidence_path,
            "ticket_id": str(created_or_open_ticket.id) if created_or_open_ticket else None,
            "ticket_external_id": (
                created_or_open_ticket.external_id if created_or_open_ticket else None
            ),
        },
    )
    await db.commit()
    await db.refresh(validation)
    if created_or_open_ticket is not None:
        await db.refresh(created_or_open_ticket)

    return ValidationOutcomeResponse(
        finding_id=finding.id,
        validation_status=finding.validation_status.value,
        validation=_to_validation_read(validation),
        ticket=(
            _to_ticket_read(created_or_open_ticket, finding)
            if created_or_open_ticket
            else None
        ),
        closed_tickets=[_to_ticket_read(t, finding) for t in closed_tickets],
    )
