from __future__ import annotations

from typing import Dict

from pydantic import BaseModel


class DashboardSummaryRead(BaseModel):
    total_assets: int
    active_exposures: int
    p1_queue_count: int
    p2_queue_count: int
    p3_queue_count: int
    p4_queue_count: int
    kev_exposure_count: int
    validated_count: int
    false_positive_count: int
    validation_rate_percent: float
    fixed_count: int
    open_tickets_count: int
    closed_tickets_count: int
    mttr_hours: float
    by_severity: Dict[str, int]
    by_scanner: Dict[str, int]
