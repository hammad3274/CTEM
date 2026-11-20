from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from adapters.base import NormalizedFinding

HOST_PORT_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+)(?::\d+)(/.*)?$")


def canonicalize_location(location: str) -> str:
    """
    Canonicalize a finding location so changing an asset's IP address, hostname,
    or port updates existing findings in-place without creating duplicates (US-3 / T6.2),
    while keeping distinct URI paths, packages, or file:line coordinates separate.
    """
    raw = (location or "").strip()
    if not raw:
        return "/"

    # 1. Full URL (e.g., http://192.168.1.50:8081/login.php?id=1) -> /login.php?id=1
    if "://" in raw:
        parsed = urlparse(raw)
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path

    # 2. Pure IP address or IP:port/proto (e.g. "192.168.1.50:22/tcp" or "10.0.0.5:443")
    slash_parts = raw.split("/", 1)
    host_candidate = slash_parts[0]
    host_only = host_candidate.rsplit(":", 1)[0] if ":" in host_candidate else host_candidate
    try:
        ipaddress.ip_address(host_only.strip("[]"))
        # It's an IP literal; strip the volatile IP and port, keep any trailing path/proto
        if len(slash_parts) > 1 and slash_parts[1]:
            suffix = slash_parts[1]
            if suffix.lower() in ("tcp", "udp"):
                return suffix.lower()
            return "/" + suffix.lstrip("/")
        return "/"
    except ValueError:
        pass

    # 3. Hostname:port with optional path (e.g. "dvwa.internal:8080/setup.php" or "app.local:8443")
    # Distinguish from source file:line (e.g. "src/auth.py:42" or "Dockerfile:12")
    if ":" in raw and not raw.endswith((".py", ".js", ".ts", ".go", ".java", ".rb", ".php")):
        left, right = raw.rsplit(":", 1)
        port_and_rest = right.split("/", 1)
        if port_and_rest[0].isdigit():
            # Check if `left` looks like a file path (contains slash or common code extension)
            if "/" not in left and "\\" not in left and not re.search(
                r"\.(py|js|jsx|ts|tsx|go|java|rb|php|c|cpp|cs|rs|yaml|yml|json|tf|sh|dockerfile)$",
                left,
                re.IGNORECASE,
            ):
                if len(port_and_rest) > 1 and port_and_rest[1]:
                    suffix = port_and_rest[1]
                    if suffix.lower() in ("tcp", "udp"):
                        return suffix.lower()
                    return "/" + suffix.lstrip("/")
                return "/"

    return raw


def canonicalize_port(port: Optional[str]) -> str:
    """
    Normalize port/protocol strings (e.g. '8080/tcp' -> 'tcp', '443' -> 'tcp')
    so changing a service's mapped port number does not duplicate findings on rescan.
    """
    raw = (port or "").strip().lower()
    if not raw:
        return ""
    if "/" in raw:
        _, proto = raw.split("/", 1)
        return proto.strip()
    if raw.isdigit():
        return "tcp"
    return raw


def compute_fingerprint(
    scanner: str,
    template_or_oid: str,
    location: str = "",
    port: Optional[str] = "",
) -> str:
    """
    Compute deterministic SHA-256 deduplication fingerprint (Plan §5 & Implement §2.C):
    `sha256(f"{scanner}:{template_or_oid}:{canonical_location}:{canonical_port}")`
    """
    norm_scanner = (scanner or "").strip().lower()
    norm_template = (template_or_oid or "").strip()
    norm_loc = canonicalize_location(location)
    norm_port = canonicalize_port(port)
    payload = f"{norm_scanner}:{norm_template}:{norm_loc}:{norm_port}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def reconcile_scan_findings(
    db: AsyncSession,
    *,
    asset: Any,
    scanner: str,
    normalized_findings: Sequence[NormalizedFinding],
    actor_id: Optional[uuid.UUID] = None,
    mark_missing_fixed: bool = True,
    ticket_closer: Optional[Callable[[AsyncSession, Any], Awaitable[None]]] = None,
) -> Dict[str, int]:
    """
    Idempotently reconcile normalized scanner findings for `(asset.id, scanner)`:
    - Upserts on `(asset_id, scanner, fingerprint)`
    - Preserves `validation_status` (`false_positive`, `validated`, `accepted_risk`)
    - Reopens `fixed` findings that reappear (`status = 'reopened'`) and logs regression
    - Marks previously active findings missing from this scan as `fixed` and closes open tickets
    """
    from app.core.audit import record_audit_log
    from app.db.models import (
        Finding,
        FindingSeverity,
        FindingStatus,
        Ticket,
        TicketStatus,
        ValidationStatus,
    )
    from app.services.intel_sync import IntelSyncService
    from app.services.risk_engine import RiskScoringService

    await IntelSyncService.ensure_baseline_seeded(db)

    norm_scanner = scanner.strip().lower()
    now = datetime.now(timezone.utc)

    existing_rows = (
        await db.execute(
            select(Finding).where(
                Finding.asset_id == asset.id,
                Finding.scanner == norm_scanner,
            )
        )
    ).scalars().all()
    existing_by_fp: Dict[str, Finding] = {f.fingerprint: f for f in existing_rows}

    seen_fingerprints: set[str] = set()
    counts = {
        "new": 0,
        "updated": 0,
        "reopened": 0,
        "fixed": 0,
        "suppressed_fp": 0,
        "total_seen": 0,
    }

    for nf in normalized_findings:
        fp = compute_fingerprint(
            scanner=norm_scanner,
            template_or_oid=nf.template_or_oid or nf.title,
            location=nf.location,
            port=nf.port,
        )
        # Avoid processing identical fingerprints twice within the same scan batch
        if fp in seen_fingerprints:
            continue
        seen_fingerprints.add(fp)
        counts["total_seen"] += 1

        sev_str = nf.severity if nf.severity in FindingSeverity._value2member_map_ else "Info"
        sev_enum = FindingSeverity(sev_str)
        norm_cves = [c.strip().upper() for c in (nf.cves or []) if c and c.strip()]
        qod_val = max(0, min(100, int(nf.qod if nf.qod is not None else 100)))

        existing = existing_by_fp.get(fp)
        if existing is None:
            new_finding = Finding(
                asset_id=asset.id,
                scanner=norm_scanner,
                fingerprint=fp,
                title=nf.title.strip(),
                description=nf.description or "",
                remediation=nf.remediation or "",
                severity=sev_enum,
                cvss_score=float(nf.cvss_score or 0.0),
                cves=norm_cves,
                qod=qod_val,
                location=nf.location or asset.target,
                raw_evidence={
                    **(nf.raw_evidence or {}),
                    "template_or_oid": nf.template_or_oid,
                    "port": nf.port,
                },
                status=FindingStatus.active,
                validation_status=ValidationStatus.unreviewed,
                first_seen=now,
                last_seen=now,
            )
            db.add(new_finding)
            await RiskScoringService.apply_to_finding(db, new_finding, asset=asset)
            existing_by_fp[fp] = new_finding
            counts["new"] += 1
        else:
            existing.title = nf.title.strip()
            existing.description = nf.description or existing.description
            existing.remediation = nf.remediation or existing.remediation
            existing.severity = sev_enum
            if nf.cvss_score is not None and nf.cvss_score > 0:
                existing.cvss_score = float(nf.cvss_score)
            existing.cves = norm_cves
            existing.qod = qod_val
            existing.location = nf.location or asset.target
            existing.raw_evidence = {
                **(nf.raw_evidence or {}),
                "template_or_oid": nf.template_or_oid,
                "port": nf.port,
            }
            existing.last_seen = now

            if existing.status == FindingStatus.fixed:
                existing.status = FindingStatus.reopened
                counts["reopened"] += 1
                await record_audit_log(
                    db,
                    actor_id=actor_id,
                    action="finding.reopened_regression",
                    resource_type="finding",
                    resource_id=existing.id,
                    metadata={
                        "asset_id": str(asset.id),
                        "scanner": norm_scanner,
                        "fingerprint": fp,
                        "title": existing.title,
                    },
                )
            else:
                counts["updated"] += 1

            if existing.validation_status == ValidationStatus.false_positive:
                counts["suppressed_fp"] += 1

            # Recalculate Risk Score while preserving existing.validation_status
            await RiskScoringService.apply_to_finding(db, existing, asset=asset)

    # Mark missing previously-active findings for this (asset_id, scanner) as Fixed
    if mark_missing_fixed:
        for fp, existing in existing_by_fp.items():
            if fp not in seen_fingerprints and existing.status in (
                FindingStatus.active,
                FindingStatus.reopened,
            ):
                existing.status = FindingStatus.fixed
                counts["fixed"] += 1

                await record_audit_log(
                    db,
                    actor_id=actor_id,
                    action="finding.marked_fixed",
                    resource_type="finding",
                    resource_id=existing.id,
                    metadata={
                        "asset_id": str(asset.id),
                        "scanner": norm_scanner,
                        "fingerprint": fp,
                        "title": existing.title,
                    },
                )

                if ticket_closer is not None:
                    await ticket_closer(db, existing)
                else:
                    open_tickets = (
                        await db.execute(
                            select(Ticket).where(
                                Ticket.finding_id == existing.id,
                                Ticket.status == TicketStatus.open,
                            )
                        )
                    ).scalars().all()
                    for t in open_tickets:
                        t.status = TicketStatus.closed
                        t.closed_at = now
                        await record_audit_log(
                            db,
                            actor_id=actor_id,
                            action="ticket.auto_closed_on_fix",
                            resource_type="ticket",
                            resource_id=t.id,
                            metadata={
                                "finding_id": str(existing.id),
                                "external_id": t.external_id,
                                "provider": t.provider.value,
                            },
                        )

    await db.flush()
    return counts
