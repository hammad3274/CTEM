from __future__ import annotations

import enum
import uuid
from datetime import date, datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

# Use native PostgreSQL JSONB when running against Postgres, with seamless JSON fallback for SQLite tests
JSONBType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# =============================================================================
# Domain Enumerations (matching .specify/specs/001-ctem-platform/data-model.md)
# =============================================================================


class AssetType(str, enum.Enum):
    web_url = "web_url"
    host_ip = "host_ip"
    cidr = "cidr"
    domain = "domain"
    container_image = "container_image"
    git_repo = "git_repo"


class ScanJobStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    blocked_by_scope = "blocked_by_scope"


class FindingSeverity(str, enum.Enum):
    Critical = "Critical"
    High = "High"
    Medium = "Medium"
    Low = "Low"
    Info = "Info"


class FindingPriority(str, enum.Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class FindingStatus(str, enum.Enum):
    active = "active"
    fixed = "fixed"
    reopened = "reopened"


class ValidationStatus(str, enum.Enum):
    unreviewed = "unreviewed"
    validated = "validated"
    false_positive = "false_positive"
    accepted_risk = "accepted_risk"


class ValidationDecision(str, enum.Enum):
    validated = "validated"
    false_positive = "false_positive"
    accepted_risk = "accepted_risk"


class TicketProvider(str, enum.Enum):
    github = "github"
    jira = "jira"


class TicketStatus(str, enum.Enum):
    open = "open"
    closed = "closed"


class UserRole(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


# =============================================================================
# Core Tables
# =============================================================================


class Asset(Base):
    """1. assets — Immutable UUID-anchored scannable targets."""

    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    asset_type: Mapped[AssetType] = mapped_column(
        Enum(AssetType, name="asset_type_enum"), nullable=False
    )
    target: Mapped[str] = mapped_column(Text, nullable=False)
    ports: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    business_context: Mapped[List[str]] = mapped_column(JSONBType, nullable=False, default=list)
    enabled_scanners: Mapped[List[str]] = mapped_column(JSONBType, nullable=False, default=list)
    schedule_cron: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    scan_jobs: Mapped[List["ScanJob"]] = relationship(
        "ScanJob", back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="asset", cascade="all, delete-orphan"
    )


class ScopeAllowlist(Base):
    """2. scope_allowlist — Rules of Engagement authorization for non-RFC1918 targets."""

    __tablename__ = "scope_allowlist"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    pattern: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    approved_by: Mapped[str] = mapped_column(String(255), nullable=False)
    authorization_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class ScanJob(Base):
    """3. scan_jobs — Execution tracking for every scanner run against an asset."""

    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scanner: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[ScanJobStatus] = mapped_column(
        Enum(ScanJobStatus, name="scan_job_status_enum"),
        nullable=False,
        default=ScanJobStatus.queued,
    )
    external_task_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    asset: Mapped["Asset"] = relationship("Asset", back_populates="scan_jobs")


class Finding(Base):
    """4. findings — Normalized, deduplicated exposures across all scanners."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "scanner", "fingerprint", name="uq_findings_asset_scanner_fingerprint"
        ),
        Index("ix_findings_priority_risk", "priority", "risk_score"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scanner: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[FindingSeverity] = mapped_column(
        Enum(FindingSeverity, name="finding_severity_enum"),
        nullable=False,
        default=FindingSeverity.Info,
    )
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cves: Mapped[List[str]] = mapped_column(JSONBType, nullable=False, default=list)
    qod: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    epss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.02)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    priority: Mapped[FindingPriority] = mapped_column(
        Enum(FindingPriority, name="finding_priority_enum"),
        nullable=False,
        default=FindingPriority.P4,
    )
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, name="finding_status_enum"),
        nullable=False,
        default=FindingStatus.active,
        index=True,
    )
    validation_status: Mapped[ValidationStatus] = mapped_column(
        Enum(ValidationStatus, name="validation_status_enum"),
        nullable=False,
        default=ValidationStatus.unreviewed,
        index=True,
    )
    location: Mapped[str] = mapped_column(Text, nullable=False, default="")
    raw_evidence: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    asset: Mapped["Asset"] = relationship("Asset", back_populates="findings")
    validations: Mapped[List["Validation"]] = relationship(
        "Validation", back_populates="finding", cascade="all, delete-orphan"
    )
    tickets: Mapped[List["Ticket"]] = relationship(
        "Ticket", back_populates="finding", cascade="all, delete-orphan"
    )


class IntelCache(Base):
    """5. intel_cache — Local cache of FIRST EPSS and CISA KEV feeds."""

    __tablename__ = "intel_cache"

    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    epss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    in_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    kev_due_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class Validation(Base):
    """6. validations — Audit-ready proof for human validation decisions."""

    __tablename__ = "validations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reviewer_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision: Mapped[ValidationDecision] = mapped_column(
        Enum(ValidationDecision, name="validation_decision_enum"), nullable=False
    )
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    finding: Mapped["Finding"] = relationship("Finding", back_populates="validations")
    reviewer: Mapped[Optional["User"]] = relationship("User")


class Ticket(Base):
    """7. tickets — Closed-loop remediation tracking (GitHub Issues & Jira)."""

    __tablename__ = "tickets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[TicketProvider] = mapped_column(
        Enum(TicketProvider, name="ticket_provider_enum"), nullable=False
    )
    external_id: Mapped[str] = mapped_column(String(128), nullable=False)
    external_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[TicketStatus] = mapped_column(
        Enum(TicketStatus, name="ticket_status_enum"), nullable=False, default=TicketStatus.open
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="tickets")


class User(Base):
    """8a. users — Platform authentication and RBAC roles (admin, analyst, viewer)."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role_enum"), nullable=False, default=UserRole.viewer
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class AuditLog(Base):
    """8b. audit_logs — Immutable structured audit trail of all platform actions."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    audit_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONBType, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    actor: Mapped[Optional["User"]] = relationship("User")
