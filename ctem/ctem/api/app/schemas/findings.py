from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import (
    FindingPriority,
    FindingSeverity,
    FindingStatus,
    ValidationStatus,
)
from app.schemas.tickets import TicketRead, ValidationRead


class RiskBreakdownSchema(BaseModel):
    base_cvss: float
    epss_factor: float
    business_multiplier: float
    kev_boost: float
    qod_weight: float
    risk_score: float
    priority: FindingPriority


class FindingCreate(BaseModel):
    asset_id: uuid.UUID
    scanner: str = Field(..., min_length=1, max_length=64)
    fingerprint: Optional[str] = Field(default=None, max_length=64)
    title: str = Field(..., min_length=1)
    description: str = ""
    remediation: str = ""
    severity: FindingSeverity = FindingSeverity.Info
    cvss_score: Optional[float] = None
    cves: List[str] = Field(default_factory=list)
    qod: int = Field(default=100, ge=0, le=100)
    location: str = ""
    raw_evidence: Dict[str, Any] = Field(default_factory=dict)


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: Optional[str] = None
    asset_target: Optional[str] = None
    business_context: List[str] = Field(default_factory=list)
    scanner: str
    fingerprint: str
    title: str
    description: str
    remediation: str
    severity: FindingSeverity
    cvss_score: float
    cves: List[str]
    qod: int
    epss_score: float
    is_kev: bool
    risk_score: float
    priority: FindingPriority
    status: FindingStatus
    validation_status: ValidationStatus
    location: str
    raw_evidence: Dict[str, Any]
    risk_breakdown: Optional[RiskBreakdownSchema] = None
    latest_ticket: Optional[TicketRead] = None
    validations: List[ValidationRead] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime


class ExposureGroupRead(BaseModel):
    """CVE/exposure-grouped Risk Queue item (US-4 / T2.4 / T5.4)."""

    group_key: str
    title: str
    cves: List[str]
    severity: FindingSeverity
    priority: FindingPriority
    max_risk_score: float
    max_cvss_score: float
    max_epss_score: float
    is_kev: bool
    affected_asset_count: int
    finding_count: int
    scanners: List[str]
    risk_breakdown: RiskBreakdownSchema
    findings: List[FindingRead]


class IntelCacheUpsert(BaseModel):
    cve_id: str = Field(..., min_length=4, max_length=24)
    epss_score: float = Field(default=0.0, ge=0.0, le=1.0)
    epss_percentile: float = Field(default=0.0, ge=0.0, le=1.0)
    in_kev: bool = False
    kev_due_date: Optional[date] = None


class IntelCacheRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    epss_score: float
    epss_percentile: float
    in_kev: bool
    kev_due_date: Optional[date] = None
    updated_at: datetime
