from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.db.models import (
    Asset,
    Finding,
    FindingPriority,
    FindingSeverity,
    IntelCache,
)

SEVERITY_CVSS_FALLBACK: Dict[FindingSeverity, float] = {
    FindingSeverity.Critical: 9.5,
    FindingSeverity.High: 8.0,
    FindingSeverity.Medium: 5.5,
    FindingSeverity.Low: 3.0,
    FindingSeverity.Info: 0.5,
}

BUSINESS_CONTEXT_MULTIPLIERS: Dict[str, float] = {
    "internet-facing": 2.0,
    "pii": 1.8,
    "internal-prod": 1.2,
    "internal-dev": 0.5,
}


@dataclass
class RiskBreakdown:
    base_cvss: float
    epss_factor: float
    business_multiplier: float
    kev_boost: float
    qod_weight: float
    risk_score: float
    priority: FindingPriority


class RiskScoringService:
    """Threat-informed exposure risk scoring engine (Plan §4)."""

    @staticmethod
    def resolve_base_cvss(
        cvss_score: Optional[float],
        severity: FindingSeverity | str = FindingSeverity.Info,
    ) -> float:
        if cvss_score is not None and cvss_score > 0.0:
            return min(10.0, max(0.0, float(cvss_score)))
        sev_enum = (
            severity
            if isinstance(severity, FindingSeverity)
            else FindingSeverity(str(severity))
            if str(severity) in FindingSeverity._value2member_map_
            else FindingSeverity.Info
        )
        return SEVERITY_CVSS_FALLBACK.get(sev_enum, 0.5)

    @staticmethod
    def resolve_business_multiplier(business_context: Optional[Iterable[str]]) -> float:
        if not business_context:
            return 1.0
        matched: List[float] = []
        for tag in business_context:
            norm_tag = str(tag).strip().lower()
            if norm_tag in BUSINESS_CONTEXT_MULTIPLIERS:
                matched.append(BUSINESS_CONTEXT_MULTIPLIERS[norm_tag])
        return max(matched) if matched else 1.0

    @staticmethod
    def resolve_qod_weight(qod: Optional[int]) -> float:
        clamped_qod = 100 if qod is None else max(0, min(100, int(qod)))
        return round(0.5 + 0.5 * (clamped_qod / 100.0), 4)

    @classmethod
    def calculate(
        cls,
        *,
        cvss_score: Optional[float],
        severity: FindingSeverity | str = FindingSeverity.Info,
        epss_score: Optional[float] = None,
        is_kev: bool = False,
        business_context: Optional[Iterable[str]] = None,
        qod: Optional[int] = 100,
    ) -> RiskBreakdown:
        """Compute the explainable Risk Score (0-100) and Priority Bucket (P1-P4)."""
        base_cvss = cls.resolve_base_cvss(cvss_score, severity)
        epss_floor = float(settings.DEFAULT_EPSS_FLOOR)
        raw_epss = float(epss_score) if epss_score is not None else 0.0
        epss_factor = max(raw_epss, epss_floor)
        business_multiplier = cls.resolve_business_multiplier(business_context)
        kev_boost = 2.0 if is_kev else 1.0
        qod_weight = cls.resolve_qod_weight(qod)

        raw_score = (
            base_cvss
            * epss_factor
            * business_multiplier
            * kev_boost
            * qod_weight
            * 2.5
        )
        risk_score = round(min(100.0, max(0.0, raw_score)), 2)

        if is_kev or risk_score >= 40.0:
            priority = FindingPriority.P1
        elif risk_score >= 20.0:
            priority = FindingPriority.P2
        elif risk_score >= 8.0:
            priority = FindingPriority.P3
        else:
            priority = FindingPriority.P4

        return RiskBreakdown(
            base_cvss=round(base_cvss, 2),
            epss_factor=round(epss_factor, 4),
            business_multiplier=round(business_multiplier, 2),
            kev_boost=round(kev_boost, 2),
            qod_weight=qod_weight,
            risk_score=risk_score,
            priority=priority,
        )

    @classmethod
    async def lookup_intel_for_cves(
        cls,
        db: AsyncSession,
        cves: Sequence[str],
    ) -> tuple[float, bool]:
        """Resolve highest EPSS score and KEV status across a finding's CVEs from local intel_cache."""
        normalized_cves = [c.strip().upper() for c in cves if c and c.strip()]
        if not normalized_cves:
            return float(settings.DEFAULT_EPSS_FLOOR), False

        stmt = select(IntelCache).where(IntelCache.cve_id.in_(normalized_cves))
        rows = (await db.execute(stmt)).scalars().all()
        if not rows:
            return float(settings.DEFAULT_EPSS_FLOOR), False

        max_epss = max((float(r.epss_score) for r in rows), default=0.0)
        any_kev = any(bool(r.in_kev) for r in rows)
        return max(max_epss, float(settings.DEFAULT_EPSS_FLOOR)), any_kev

    @classmethod
    async def apply_to_finding(
        cls,
        db: AsyncSession,
        finding: Finding,
        asset: Optional[Asset] = None,
        refresh_intel_from_cache: bool = True,
    ) -> RiskBreakdown:
        """Update a Finding's cached intel, risk_score, and priority in-place."""
        if asset is None and finding.asset_id is not None:
            asset = (
                await db.execute(select(Asset).where(Asset.id == finding.asset_id))
            ).scalar_one_or_none()

        if refresh_intel_from_cache and finding.cves:
            epss_val, is_kev_val = await cls.lookup_intel_for_cves(db, finding.cves)
            finding.epss_score = epss_val
            finding.is_kev = is_kev_val
        elif finding.epss_score is None or finding.epss_score <= 0.0:
            finding.epss_score = float(settings.DEFAULT_EPSS_FLOOR)

        breakdown = cls.calculate(
            cvss_score=finding.cvss_score,
            severity=finding.severity,
            epss_score=finding.epss_score,
            is_kev=finding.is_kev,
            business_context=asset.business_context if asset else [],
            qod=finding.qod,
        )
        finding.cvss_score = breakdown.base_cvss
        finding.risk_score = breakdown.risk_score
        finding.priority = breakdown.priority
        return breakdown

    @classmethod
    async def recalculate_for_asset(
        cls,
        db: AsyncSession,
        asset_id: uuid.UUID,
    ) -> int:
        """Recalculate risk scores for all findings belonging to an asset (FR-4)."""
        asset = (
            await db.execute(select(Asset).where(Asset.id == asset_id))
        ).scalar_one_or_none()
        if asset is None:
            return 0

        findings = (
            await db.execute(select(Finding).where(Finding.asset_id == asset_id))
        ).scalars().all()

        for finding in findings:
            await cls.apply_to_finding(
                db, finding, asset=asset, refresh_intel_from_cache=True
            )
        await db.flush()
        return len(findings)

    @classmethod
    async def recalculate_all_findings(cls, db: AsyncSession) -> int:
        """Recalculate risk scores across all findings in the database."""
        stmt = select(Finding).options(selectinload(Finding.asset))
        findings = (await db.execute(stmt)).scalars().all()
        for finding in findings:
            await cls.apply_to_finding(
                db,
                finding,
                asset=finding.asset,
                refresh_intel_from_cache=True,
            )
        await db.flush()
        return len(findings)
