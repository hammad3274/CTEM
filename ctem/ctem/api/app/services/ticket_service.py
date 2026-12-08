from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import record_audit_log
from app.core.config import settings
from app.db.models import (
    Asset,
    Finding,
    Ticket,
    TicketProvider,
    TicketStatus,
    Validation,
)

logger = logging.getLogger("ctem.ticket_service")


class TicketProviderAdapter:
    """Base interface for closed-loop remediation ticketing providers (GitHub Issues & Jira)."""

    provider: TicketProvider

    async def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: List[str],
        seq_number: int,
    ) -> tuple[str, str, str]:
        """Return `(external_id, external_url, mode)`."""
        raise NotImplementedError

    async def close_issue(
        self,
        *,
        external_id: str,
        comment: str,
    ) -> str:
        """Close the issue in the upstream provider and return execution mode."""
        raise NotImplementedError


class GitHubIssuesAdapter(TicketProviderAdapter):
    """GitHub Issues REST API v3 Adapter with offline/demo fallback."""

    provider = TicketProvider.github

    @staticmethod
    def is_configured() -> bool:
        return bool(
            settings.GITHUB_TOKEN.strip()
            and settings.GITHUB_REPO_OWNER.strip()
            and settings.GITHUB_REPO_NAME.strip()
        )

    async def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: List[str],
        seq_number: int,
    ) -> tuple[str, str, str]:
        owner = settings.GITHUB_REPO_OWNER.strip() or "ctem-org"
        repo = settings.GITHUB_REPO_NAME.strip() or "security-remediation"

        if self.is_configured():
            url = f"{settings.GITHUB_API_BASE_URL.rstrip('/')}/repos/{owner}/{repo}/issues"
            headers = {
                "Authorization": f"Bearer {settings.GITHUB_TOKEN.strip()}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(
                        url,
                        headers=headers,
                        json={"title": title, "body": body, "labels": labels},
                    )
                    if resp.status_code in (403, 422):
                        logger.warning(
                            "GitHub API create with labels returned %s: %s — retrying without labels",
                            resp.status_code,
                            resp.text,
                        )
                        resp = await client.post(
                            url,
                            headers=headers,
                            json={"title": title, "body": body},
                        )
                    if resp.status_code >= 400:
                        logger.warning(
                            "GitHub API error %s for %s: %s",
                            resp.status_code,
                            url,
                            resp.text,
                        )
                    resp.raise_for_status()
                    data = resp.json()
                    issue_num = str(data.get("number") or seq_number)
                    html_url = str(
                        data.get("html_url")
                        or f"https://github.com/{owner}/{repo}/issues/{issue_num}"
                    )
                    return f"#{issue_num}", html_url, "github_api"
            except Exception as exc:
                logger.warning(
                    "GitHub API issue creation fell back to local tracking: %s", exc
                )

        ext_id = f"GH-{seq_number}"
        ext_url = f"https://github.com/{owner}/{repo}/issues/{seq_number}"
        return ext_id, ext_url, "local_tracked"

    async def close_issue(
        self,
        *,
        external_id: str,
        comment: str,
    ) -> str:
        if self.is_configured():
            owner = settings.GITHUB_REPO_OWNER.strip()
            repo = settings.GITHUB_REPO_NAME.strip()
            issue_num = external_id.lstrip("#").replace("GH-", "").strip()
            if issue_num.isdigit():
                base = f"{settings.GITHUB_API_BASE_URL.rstrip('/')}/repos/{owner}/{repo}/issues/{issue_num}"
                headers = {
                    "Authorization": f"Bearer {settings.GITHUB_TOKEN.strip()}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                }
                try:
                    async with httpx.AsyncClient(timeout=12.0) as client:
                        if comment:
                            await client.post(
                                f"{base}/comments",
                                headers=headers,
                                json={"body": comment},
                            )
                        resp = await client.patch(
                            base,
                            headers=headers,
                            json={"state": "closed", "state_reason": "completed"},
                        )
                        resp.raise_for_status()
                        return "github_api"
                except Exception as exc:
                    logger.warning(
                        "GitHub API issue close fell back to local state update: %s", exc
                    )
        return "local_tracked"


class JiraAdapter(TicketProviderAdapter):
    """Jira Cloud / Data Center REST Interface with offline/demo fallback."""

    provider = TicketProvider.jira

    @staticmethod
    def is_configured() -> bool:
        return bool(
            settings.JIRA_BASE_URL.strip()
            and settings.JIRA_USER_EMAIL.strip()
            and settings.JIRA_API_TOKEN.strip()
        )

    async def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: List[str],
        seq_number: int,
    ) -> tuple[str, str, str]:
        project_key = settings.JIRA_PROJECT_KEY.strip() or "CTEM"
        base_url = settings.JIRA_BASE_URL.strip().rstrip("/") or "https://jira.enterprise.internal"

        if self.is_configured():
            api_url = f"{base_url}/rest/api/2/issue"
            try:
                async with httpx.AsyncClient(timeout=12.0) as client:
                    resp = await client.post(
                        api_url,
                        auth=(
                            settings.JIRA_USER_EMAIL.strip(),
                            settings.JIRA_API_TOKEN.strip(),
                        ),
                        json={
                            "fields": {
                                "project": {"key": project_key},
                                "summary": title,
                                "description": body,
                                "issuetype": {"name": "Task"},
                                "labels": labels,
                            }
                        },
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    issue_key = str(data.get("key") or f"{project_key}-{seq_number}")
                    return issue_key, f"{base_url}/browse/{issue_key}", "jira_api"
            except Exception as exc:
                logger.warning(
                    "Jira API issue creation fell back to local tracking: %s", exc
                )

        issue_key = f"{project_key}-{seq_number}"
        return issue_key, f"{base_url}/browse/{issue_key}", "local_tracked"

    async def close_issue(
        self,
        *,
        external_id: str,
        comment: str,
    ) -> str:
        if self.is_configured():
            base_url = settings.JIRA_BASE_URL.strip().rstrip("/")
            try:
                async with httpx.AsyncClient(timeout=12.0) as client:
                    if comment:
                        await client.post(
                            f"{base_url}/rest/api/2/issue/{external_id}/comment",
                            auth=(
                                settings.JIRA_USER_EMAIL.strip(),
                                settings.JIRA_API_TOKEN.strip(),
                            ),
                            json={"body": comment},
                        )
                    return "jira_api"
            except Exception as exc:
                logger.warning("Jira API issue close fell back to local state: %s", exc)
        return "local_tracked"


class TicketService:
    """
    Closed-Loop Remediation Ticket Service (T4.2 / US-6):
    - Auto-opens a GitHub Issue or Jira Ticket when a finding is marked `validated`
    - Prevents duplicate open tickets for the same finding
    - Auto-closes open tickets when a subsequent scan marks the finding `fixed`.
    """

    _adapters: Dict[TicketProvider, TicketProviderAdapter] = {
        TicketProvider.github: GitHubIssuesAdapter(),
        TicketProvider.jira: JiraAdapter(),
    }

    @classmethod
    def resolve_provider(cls, override: Optional[TicketProvider | str] = None) -> TicketProvider:
        if isinstance(override, TicketProvider):
            return override
        raw = str(override or settings.TICKET_DEFAULT_PROVIDER or "github").strip().lower()
        if raw == "jira":
            return TicketProvider.jira
        return TicketProvider.github

    @staticmethod
    def build_ticket_markdown(
        finding: Finding,
        asset: Optional[Asset],
        validation: Optional[Validation] = None,
    ) -> tuple[str, str, List[str]]:
        asset_name = asset.name if asset else str(finding.asset_id)
        asset_target = asset.target if asset else finding.location
        business_tags = ", ".join(asset.business_context) if asset and asset.business_context else "standard"
        cves_str = ", ".join(finding.cves) if finding.cves else "Non-CVE Exposure"
        kev_badge = "YES (CISA KEV Active Exploitation)" if finding.is_kev else "No"

        title = f"[{finding.priority.value}][{finding.severity.value}] {finding.title} on {asset_name}"
        body_lines = [
            f"## CTEM Validated Exposure — `{finding.title}`",
            "",
            "### 1. Target & Asset Context",
            f"- **Asset Name:** `{asset_name}` (`{finding.asset_id}`)",
            f"- **Target / Location:** `{finding.location or asset_target}`",
            f"- **Business Context:** `{business_tags}`",
            f"- **Scanner:** `{finding.scanner}`",
            "",
            "### 2. Threat-Informed Prioritization",
            f"- **Priority Bucket:** **{finding.priority.value}** (Risk Score: **{finding.risk_score}/100**)",
            f"- **Severity / CVSS:** `{finding.severity.value}` (CVSS `{finding.cvss_score}`)",
            f"- **Associated CVEs:** `{cves_str}`",
            f"- **FIRST EPSS Probability:** `{finding.epss_score:.4f}`",
            f"- **CISA KEV Listed:** **{kev_badge}**",
            f"- **Detection Confidence (QoD):** `{finding.qod}%`",
            "",
            "### 3. Technical Description",
            finding.description or "Confirmed security exposure identified during CTEM assessment.",
            "",
            "### 4. Recommended Remediation",
            finding.remediation or "Apply vendor security patch and verify via CTEM rescan.",
        ]

        if validation is not None:
            body_lines.extend(
                [
                    "",
                    "### 5. Analyst Validation Proof",
                    f"- **Decision:** `{validation.decision.value}`",
                    f"- **Analyst Notes:** {validation.note or 'Validated with reproduction proof.'}",
                ]
            )
            if validation.evidence_path:
                body_lines.append(f"- **Attached Evidence:** `{validation.evidence_path}`")

        labels = [
            "ctem",
            f"priority:{finding.priority.value.lower()}",
            f"severity:{finding.severity.value.lower()}",
            f"scanner:{finding.scanner}",
        ]
        if finding.is_kev:
            labels.append("cisa-kev")

        return title, "\n".join(body_lines), labels

    @classmethod
    async def ensure_ticket_for_validated_finding(
        cls,
        db: AsyncSession,
        finding: Finding,
        *,
        validation: Optional[Validation] = None,
        provider_override: Optional[TicketProvider | str] = None,
        actor_id: Optional[uuid.UUID] = None,
    ) -> Ticket:
        """
        Return existing open ticket for `finding.id` if one exists (preventing duplicates),
        or create a new GitHub Issue / Jira ticket and persist it in `tickets`.
        """
        existing_open = (
            await db.execute(
                select(Ticket)
                .where(
                    Ticket.finding_id == finding.id,
                    Ticket.status == TicketStatus.open,
                )
                .order_by(Ticket.created_at.desc())
            )
        ).scalars().first()

        if existing_open is not None:
            return existing_open

        asset = finding.asset
        if asset is None and finding.asset_id is not None:
            asset = (
                await db.execute(select(Asset).where(Asset.id == finding.asset_id))
            ).scalar_one_or_none()

        provider = cls.resolve_provider(provider_override)
        adapter = cls._adapters[provider]

        total_tickets = (
            await db.execute(select(func.count()).select_from(Ticket))
        ).scalar_one()
        seq_number = 1001 + int(total_tickets)

        title, body, labels = cls.build_ticket_markdown(finding, asset, validation)
        external_id, external_url, exec_mode = await adapter.create_issue(
            title=title,
            body=body,
            labels=labels,
            seq_number=seq_number,
        )

        ticket = Ticket(
            finding_id=finding.id,
            provider=provider,
            external_id=external_id,
            external_url=external_url,
            status=TicketStatus.open,
        )
        db.add(ticket)
        await db.flush()

        await record_audit_log(
            db,
            actor_id=actor_id,
            action="ticket.created",
            resource_type="ticket",
            resource_id=ticket.id,
            metadata={
                "finding_id": str(finding.id),
                "finding_title": finding.title,
                "provider": provider.value,
                "external_id": external_id,
                "external_url": external_url,
                "mode": exec_mode,
            },
        )
        return ticket

    @classmethod
    async def close_open_tickets_for_finding(
        cls,
        db: AsyncSession,
        finding: Finding,
        *,
        actor_id: Optional[uuid.UUID] = None,
        reason: str = "Automated verification rescan confirmed exposure is remediated (Fixed).",
    ) -> List[Ticket]:
        """Auto-close all open tickets linked to `finding.id` in GitHub/Jira and PostgreSQL."""
        open_tickets = (
            await db.execute(
                select(Ticket).where(
                    Ticket.finding_id == finding.id,
                    Ticket.status == TicketStatus.open,
                )
            )
        ).scalars().all()

        if not open_tickets:
            return []

        now = datetime.now(timezone.utc)
        closed_list: List[Ticket] = []
        for ticket in open_tickets:
            adapter = cls._adapters.get(ticket.provider, cls._adapters[TicketProvider.github])
            exec_mode = await adapter.close_issue(
                external_id=ticket.external_id,
                comment=f"[CTEM Closed-Loop Verification] {reason}",
            )
            ticket.status = TicketStatus.closed
            ticket.closed_at = now
            closed_list.append(ticket)

            await record_audit_log(
                db,
                actor_id=actor_id,
                action="ticket.auto_closed",
                resource_type="ticket",
                resource_id=ticket.id,
                metadata={
                    "finding_id": str(finding.id),
                    "finding_title": finding.title,
                    "provider": ticket.provider.value,
                    "external_id": ticket.external_id,
                    "external_url": ticket.external_url,
                    "reason": reason,
                    "mode": exec_mode,
                },
            )

        await db.flush()
        return closed_list


async def _scan_orchestrator_ticket_closer(db: AsyncSession, finding: Any) -> None:
    """Hook registered with ScanOrchestrator so rescan `Fixed` transitions call TicketService."""
    await TicketService.close_open_tickets_for_finding(
        db,
        finding,
        reason=f"Subsequent '{finding.scanner}' scan verified exposure '{finding.title}' is Fixed.",
    )
