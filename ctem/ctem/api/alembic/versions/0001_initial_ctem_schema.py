"""Initial CTEM Platform v2 Schema

Revision ID: 0001_initial_ctem_schema
Revises: 
Create Date: 2026-11-17 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_ctem_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    # 1. users
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column(
            "role",
            sa.Enum("admin", "analyst", "viewer", name="user_role_enum"),
            nullable=False,
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_users_email"), "users", ["email"], unique=True)

    # 2. audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("metadata", JSONBType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_audit_logs_actor_id"), "audit_logs", ["actor_id"], unique=False)
    op.create_index(op.f("ix_audit_logs_action"), "audit_logs", ["action"], unique=False)
    op.create_index(
        op.f("ix_audit_logs_resource_type"), "audit_logs", ["resource_type"], unique=False
    )
    op.create_index(op.f("ix_audit_logs_created_at"), "audit_logs", ["created_at"], unique=False)

    # 3. assets
    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "asset_type",
            sa.Enum(
                "web_url",
                "host_ip",
                "cidr",
                "domain",
                "container_image",
                "git_repo",
                name="asset_type_enum",
            ),
            nullable=False,
        ),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("ports", sa.String(length=255), nullable=True),
        sa.Column("business_context", JSONBType, nullable=False),
        sa.Column("enabled_scanners", JSONBType, nullable=False),
        sa.Column("schedule_cron", sa.String(length=100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_assets_name"), "assets", ["name"], unique=True)

    # 4. scope_allowlist
    op.create_table(
        "scope_allowlist",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pattern", sa.String(length=255), nullable=False),
        sa.Column("approved_by", sa.String(length=255), nullable=False),
        sa.Column("authorization_ref", sa.String(length=255), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_scope_allowlist_pattern"), "scope_allowlist", ["pattern"], unique=False
    )

    # 5. scan_jobs
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scanner", sa.String(length=64), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "queued",
                "running",
                "completed",
                "failed",
                "blocked_by_scope",
                name="scan_job_status_enum",
            ),
            nullable=False,
        ),
        sa.Column("external_task_id", sa.String(length=255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary", JSONBType, nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_scan_jobs_asset_id"), "scan_jobs", ["asset_id"], unique=False)
    op.create_index(op.f("ix_scan_jobs_scanner"), "scan_jobs", ["scanner"], unique=False)

    # 6. findings
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scanner", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("Critical", "High", "Medium", "Low", "Info", name="finding_severity_enum"),
            nullable=False,
        ),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("cves", JSONBType, nullable=False),
        sa.Column("qod", sa.Integer(), nullable=False),
        sa.Column("epss_score", sa.Float(), nullable=False),
        sa.Column("is_kev", sa.Boolean(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column(
            "priority",
            sa.Enum("P1", "P2", "P3", "P4", name="finding_priority_enum"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum("active", "fixed", "reopened", name="finding_status_enum"),
            nullable=False,
        ),
        sa.Column(
            "validation_status",
            sa.Enum(
                "unreviewed",
                "validated",
                "false_positive",
                "accepted_risk",
                name="validation_status_enum",
            ),
            nullable=False,
        ),
        sa.Column("location", sa.Text(), nullable=False),
        sa.Column("raw_evidence", JSONBType, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "asset_id", "scanner", "fingerprint", name="uq_findings_asset_scanner_fingerprint"
        ),
    )
    op.create_index(op.f("ix_findings_asset_id"), "findings", ["asset_id"], unique=False)
    op.create_index(op.f("ix_findings_scanner"), "findings", ["scanner"], unique=False)
    op.create_index(op.f("ix_findings_fingerprint"), "findings", ["fingerprint"], unique=False)
    op.create_index(op.f("ix_findings_risk_score"), "findings", ["risk_score"], unique=False)
    op.create_index(op.f("ix_findings_status"), "findings", ["status"], unique=False)
    op.create_index(
        op.f("ix_findings_validation_status"), "findings", ["validation_status"], unique=False
    )
    op.create_index(
        "ix_findings_priority_risk", "findings", ["priority", "risk_score"], unique=False
    )

    # 7. intel_cache
    op.create_table(
        "intel_cache",
        sa.Column("cve_id", sa.String(length=24), nullable=False),
        sa.Column("epss_score", sa.Float(), nullable=False),
        sa.Column("epss_percentile", sa.Float(), nullable=False),
        sa.Column("in_kev", sa.Boolean(), nullable=False),
        sa.Column("kev_due_date", sa.Date(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index(op.f("ix_intel_cache_in_kev"), "intel_cache", ["in_kev"], unique=False)

    # 8. validations
    op.create_table(
        "validations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "decision",
            sa.Enum(
                "validated",
                "false_positive",
                "accepted_risk",
                name="validation_decision_enum",
            ),
            nullable=False,
        ),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("evidence_path", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_validations_finding_id"), "validations", ["finding_id"], unique=False)

    # 9. tickets
    op.create_table(
        "tickets",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "provider",
            sa.Enum("github", "jira", name="ticket_provider_enum"),
            nullable=False,
        ),
        sa.Column("external_id", sa.String(length=128), nullable=False),
        sa.Column("external_url", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.Enum("open", "closed", name="ticket_status_enum"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_tickets_finding_id"), "tickets", ["finding_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_tickets_finding_id"), table_name="tickets")
    op.drop_table("tickets")

    op.drop_index(op.f("ix_validations_finding_id"), table_name="validations")
    op.drop_table("validations")

    op.drop_index(op.f("ix_intel_cache_in_kev"), table_name="intel_cache")
    op.drop_table("intel_cache")

    op.drop_index("ix_findings_priority_risk", table_name="findings")
    op.drop_index(op.f("ix_findings_validation_status"), table_name="findings")
    op.drop_index(op.f("ix_findings_status"), table_name="findings")
    op.drop_index(op.f("ix_findings_risk_score"), table_name="findings")
    op.drop_index(op.f("ix_findings_fingerprint"), table_name="findings")
    op.drop_index(op.f("ix_findings_scanner"), table_name="findings")
    op.drop_index(op.f("ix_findings_asset_id"), table_name="findings")
    op.drop_table("findings")

    op.drop_index(op.f("ix_scan_jobs_scanner"), table_name="scan_jobs")
    op.drop_index(op.f("ix_scan_jobs_asset_id"), table_name="scan_jobs")
    op.drop_table("scan_jobs")

    op.drop_index(op.f("ix_scope_allowlist_pattern"), table_name="scope_allowlist")
    op.drop_table("scope_allowlist")

    op.drop_index(op.f("ix_assets_name"), table_name="assets")
    op.drop_table("assets")

    op.drop_index(op.f("ix_audit_logs_created_at"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_resource_type"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_action"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_actor_id"), table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index(op.f("ix_users_email"), table_name="users")
    op.drop_table("users")
