from __future__ import annotations

import uuid
from typing import Dict, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import require_viewer
from app.db.models import (
    Asset,
    Finding,
    FindingPriority,
    FindingStatus,
    Ticket,
    TicketStatus,
    User,
    ValidationStatus,
)
from app.db.session import get_db
from app.schemas.dashboard import DashboardSummaryRead

router = APIRouter(prefix="/dashboard", tags=["Executive Dashboard"])


@router.get("/summary", response_model=DashboardSummaryRead)
async def get_dashboard_summary(
    asset_id: Optional[uuid.UUID] = Query(
        default=None,
        description="Optional asset UUID to scope KPIs and executive report to a single asset",
    ),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> DashboardSummaryRead:
    """Compute Executive Dashboard KPIs (Portfolio-wide or scoped to a single asset)."""
    if asset_id is not None:
        total_assets = (
            await db.execute(
                select(func.count()).select_from(Asset).where(Asset.id == asset_id)
            )
        ).scalar_one()
        all_findings = (
            await db.execute(select(Finding).where(Finding.asset_id == asset_id))
        ).scalars().all()
        finding_ids = [f.id for f in all_findings]
        if finding_ids:
            tickets = (
                await db.execute(
                    select(Ticket).where(Ticket.finding_id.in_(finding_ids))
                )
            ).scalars().all()
        else:
            tickets = []
    else:
        total_assets = (
            await db.execute(select(func.count()).select_from(Asset))
        ).scalar_one()
        all_findings = (await db.execute(select(Finding))).scalars().all()
        tickets = (await db.execute(select(Ticket))).scalars().all()

    active_findings = [
        f
        for f in all_findings
        if f.status in (FindingStatus.active, FindingStatus.reopened)
        and f.validation_status != ValidationStatus.false_positive
    ]

    p1_count = sum(1 for f in active_findings if f.priority == FindingPriority.P1)
    p2_count = sum(1 for f in active_findings if f.priority == FindingPriority.P2)
    p3_count = sum(1 for f in active_findings if f.priority == FindingPriority.P3)
    p4_count = sum(1 for f in active_findings if f.priority == FindingPriority.P4)
    kev_count = sum(1 for f in active_findings if f.is_kev)

    validated_count = sum(
        1 for f in all_findings if f.validation_status == ValidationStatus.validated
    )
    fp_count = sum(
        1 for f in all_findings if f.validation_status == ValidationStatus.false_positive
    )
    reviewed_count = sum(
        1 for f in all_findings if f.validation_status != ValidationStatus.unreviewed
    )
    validation_rate = (
        round((reviewed_count / len(all_findings)) * 100.0, 1)
        if all_findings
        else 0.0
    )

    fixed_findings = [f for f in all_findings if f.status == FindingStatus.fixed]
    by_severity: Dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
    }
    by_scanner: Dict[str, int] = {}
    for f in active_findings:
        sev_key = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        by_severity[sev_key] = by_severity.get(sev_key, 0) + 1
        by_scanner[f.scanner] = by_scanner.get(f.scanner, 0) + 1

    open_tickets = sum(1 for t in tickets if t.status == TicketStatus.open)
    closed_tickets = [
        t for t in tickets if t.status == TicketStatus.closed and t.closed_at and t.created_at
    ]
    if closed_tickets:
        total_hours = sum(
            max(0.0, (t.closed_at - t.created_at).total_seconds() / 3600.0)
            for t in closed_tickets
        )
        mttr_hours = round(total_hours / len(closed_tickets), 2)
    else:
        mttr_hours = 0.0

    return DashboardSummaryRead(
        total_assets=total_assets,
        active_exposures=len(active_findings),
        p1_queue_count=p1_count,
        p2_queue_count=p2_count,
        p3_queue_count=p3_count,
        p4_queue_count=p4_count,
        kev_exposure_count=kev_count,
        validated_count=validated_count,
        false_positive_count=fp_count,
        validation_rate_percent=validation_rate,
        fixed_count=len(fixed_findings),
        open_tickets_count=open_tickets,
        closed_tickets_count=len(closed_tickets),
        mttr_hours=mttr_hours,
        by_severity=by_severity,
        by_scanner=by_scanner,
    )
