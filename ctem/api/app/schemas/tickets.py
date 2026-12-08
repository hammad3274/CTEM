from __future__ import annotations

import uuid
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import (
    FindingPriority,
    FindingSeverity,
    TicketProvider,
    TicketStatus,
    ValidationDecision,
)


class TicketRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_id: uuid.UUID
    finding_title: Optional[str] = None
    asset_id: Optional[uuid.UUID] = None
    asset_name: Optional[str] = None
    severity: Optional[FindingSeverity] = None
    priority: Optional[FindingPriority] = None
    risk_score: Optional[float] = None
    provider: TicketProvider
    external_id: str
    external_url: str
    status: TicketStatus
    created_at: datetime
    closed_at: Optional[datetime] = None


class TicketCreateRequest(BaseModel):
    finding_id: uuid.UUID
    provider: Optional[TicketProvider] = None
    note: str = ""


class TicketStatusUpdateRequest(BaseModel):
    status: TicketStatus
    comment: Optional[str] = None


class ValidationCreateRequest(BaseModel):
    decision: ValidationDecision
    note: str = Field(default="", description="Analyst validation proof notes or reproduction steps")
    provider: Optional[TicketProvider] = Field(
        default=None,
        description="Optional ticket provider override (github or jira) when decision is 'validated'",
    )
    evidence_filename: Optional[str] = None
    evidence_content_base64: Optional[str] = None


class ValidationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_id: uuid.UUID
    reviewer_id: Optional[uuid.UUID] = None
    reviewer_email: Optional[str] = None
    decision: ValidationDecision
    note: str
    evidence_path: Optional[str] = None
    created_at: datetime


class ValidationOutcomeResponse(BaseModel):
    finding_id: uuid.UUID
    validation_status: str
    validation: ValidationRead
    ticket: Optional[TicketRead] = None
    closed_tickets: List[TicketRead] = Field(default_factory=list)
