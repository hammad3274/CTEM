from __future__ import annotations

import fnmatch
import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.db.models import AssetType, ScopeAllowlist


class ScopeBlockedError(Exception):
    """Raised when a scan target is rejected by the centralized Scope Guard."""

    def __init__(self, target: str, reason: str) -> None:
        self.target = target
        self.reason = reason
        super().__init__(f"Scope Guard blocked target '{target}': {reason}")


@dataclass
class ScopeCheckResult:
    allowed: bool
    target: str
    extracted_host: str
    reason: str
    matched_allowlist_id: Optional[uuid.UUID] = None
    matched_pattern: Optional[str] = None


class ScopeGuard:
    """Centralized default-deny scope verification engine (Constitution §3)."""

    @staticmethod
    def extract_host_or_network(target: str, asset_type: Optional[AssetType | str] = None) -> str:
        """Strip URL schemes, paths, and ports to extract the underlying host, IP, or CIDR."""
        raw = target.strip()
        if not raw:
            return ""

        asset_type_val = (
            asset_type.value if isinstance(asset_type, AssetType) else str(asset_type or "")
        )
        if asset_type_val == AssetType.container_image.value:
            return raw

        # If target contains a URL scheme (http://, https://, git://, ssh://)
        if "://" in raw:
            parsed = urlparse(raw)
            if parsed.hostname:
                return parsed.hostname.lower()

        # Check if raw is already a valid IPv4/IPv6 address or CIDR network
        try:
            ipaddress.ip_network(raw, strict=False)
            return raw
        except ValueError:
            pass

        # Strip path if present (e.g. "example.com/api/v1" -> "example.com")
        host_part = raw.split("/", 1)[0]

        # Strip port from host:port (handling IPv4/domain:port vs IPv6 [::1]:port)
        if host_part.startswith("[") and "]" in host_part:
            return host_part[1 : host_part.index("]")].lower()
        if host_part.count(":") == 1:
            host_only, port_part = host_part.rsplit(":", 1)
            if port_part.isdigit():
                return host_only.lower()

        return host_part.lower()

    @classmethod
    def is_private_or_loopback(cls, extracted_host: str) -> tuple[bool, str]:
        """Check whether an IP or CIDR falls entirely within configured loopback or RFC1918 ranges."""
        if not extracted_host:
            return False, "Empty target host"

        try:
            target_net = ipaddress.ip_network(extracted_host, strict=False)
        except ValueError:
            # Not an IP literal or CIDR
            return False, "Target is a hostname/domain rather than an RFC1918/loopback IP"

        for cidr in settings.loopback_cidr_list:
            try:
                loop_net = ipaddress.ip_network(cidr, strict=False)
                if target_net.version == loop_net.version and target_net.subnet_of(loop_net):
                    return True, f"Matches loopback range {cidr}"
            except ValueError:
                continue

        for cidr in settings.rfc1918_cidr_list:
            try:
                priv_net = ipaddress.ip_network(cidr, strict=False)
                if target_net.version == priv_net.version and target_net.subnet_of(priv_net):
                    return True, f"Matches RFC1918 private lab range {cidr}"
            except ValueError:
                continue

        return False, f"IP/CIDR {extracted_host} is outside RFC1918/loopback ranges"

    @staticmethod
    def matches_allowlist_pattern(
        target: str, extracted_host: str, pattern: str
    ) -> bool:
        """Check if a target or its extracted host/IP matches a scope_allowlist pattern."""
        norm_pattern = pattern.strip().lower()
        norm_target = target.strip().lower()
        norm_host = extracted_host.strip().lower()

        if not norm_pattern:
            return False

        # 1. CIDR / IP network containment check
        try:
            allow_net = ipaddress.ip_network(norm_pattern, strict=False)
            target_net = ipaddress.ip_network(norm_host, strict=False)
            if allow_net.version == target_net.version and target_net.subnet_of(allow_net):
                return True
        except ValueError:
            pass

        # 2. Domain wildcard matching: "*.example.com" matches both "example.com" and "sub.example.com"
        if norm_pattern.startswith("*."):
            base_domain = norm_pattern[2:]
            if norm_host == base_domain or norm_host.endswith("." + base_domain):
                return True

        # 3. Exact domain or subdomain match if pattern is a domain name
        if norm_host == norm_pattern:
            return True

        # 4. Glob / fnmatch against either extracted host or full target (for repos/container images)
        if fnmatch.fnmatchcase(norm_host, norm_pattern) or fnmatch.fnmatchcase(
            norm_target, norm_pattern
        ):
            return True

        return False

    @classmethod
    async def check(
        cls,
        db: AsyncSession,
        target: str,
        *,
        asset_type: Optional[AssetType | str] = None,
        actor_id: Optional[uuid.UUID] = None,
        asset_id: Optional[uuid.UUID] = None,
        log_audit: bool = True,
    ) -> ScopeCheckResult:
        """Evaluate target against lab RFC1918 rules and active `scope_allowlist` records."""
        extracted_host = cls.extract_host_or_network(target, asset_type=asset_type)
        if not extracted_host:
            result = ScopeCheckResult(
                allowed=False,
                target=target,
                extracted_host="",
                reason="Target is empty or malformed",
            )
            if log_audit:
                await cls._log_decision(db, result, actor_id=actor_id, asset_id=asset_id)
            return result

        # 1. Check RFC1918 / Loopback private lab allowance
        if settings.ALLOW_PRIVATE_LAB_SCANS:
            is_priv, priv_reason = cls.is_private_or_loopback(extracted_host)
            if is_priv:
                result = ScopeCheckResult(
                    allowed=True,
                    target=target,
                    extracted_host=extracted_host,
                    reason=f"Authorized via private lab mode ({priv_reason})",
                )
                if log_audit:
                    await cls._log_decision(db, result, actor_id=actor_id, asset_id=asset_id)
                return result

        # 2. Query active, non-expired scope_allowlist records
        now = datetime.now(timezone.utc)
        stmt = select(ScopeAllowlist).where(
            ScopeAllowlist.is_active.is_(True),
            or_(ScopeAllowlist.expires_at.is_(None), ScopeAllowlist.expires_at > now),
        )
        rows = (await db.execute(stmt)).scalars().all()

        for entry in rows:
            if cls.matches_allowlist_pattern(target, extracted_host, entry.pattern):
                result = ScopeCheckResult(
                    allowed=True,
                    target=target,
                    extracted_host=extracted_host,
                    reason=(
                        f"Matched scope_allowlist pattern '{entry.pattern}' "
                        f"(approved by {entry.approved_by}, ref: {entry.authorization_ref})"
                    ),
                    matched_allowlist_id=entry.id,
                    matched_pattern=entry.pattern,
                )
                if log_audit:
                    await cls._log_decision(db, result, actor_id=actor_id, asset_id=asset_id)
                return result

        # 3. Default-Deny
        result = ScopeCheckResult(
            allowed=False,
            target=target,
            extracted_host=extracted_host,
            reason=(
                f"Target '{extracted_host}' is outside private RFC1918/loopback ranges "
                "and does not match any active, unexpired record in scope_allowlist"
            ),
        )
        if log_audit:
            await cls._log_decision(db, result, actor_id=actor_id, asset_id=asset_id)
        return result

    @classmethod
    async def verify(
        cls,
        db: AsyncSession,
        target: str,
        *,
        asset_type: Optional[AssetType | str] = None,
        actor_id: Optional[uuid.UUID] = None,
        asset_id: Optional[uuid.UUID] = None,
    ) -> ScopeCheckResult:
        """Verify target or raise ScopeBlockedError if disallowed."""
        result = await cls.check(
            db,
            target,
            asset_type=asset_type,
            actor_id=actor_id,
            asset_id=asset_id,
            log_audit=True,
        )
        if not result.allowed:
            raise ScopeBlockedError(target=target, reason=result.reason)
        return result

    @staticmethod
    async def _log_decision(
        db: AsyncSession,
        result: ScopeCheckResult,
        *,
        actor_id: Optional[uuid.UUID] = None,
        asset_id: Optional[uuid.UUID] = None,
    ) -> None:
        action = "scope_guard.allowed" if result.allowed else "scope_guard.blocked"
        await record_audit_log(
            db,
            actor_id=actor_id,
            action=action,
            resource_type="scope_guard",
            resource_id=asset_id or result.matched_allowlist_id,
            metadata={
                "target": result.target,
                "extracted_host": result.extracted_host,
                "allowed": result.allowed,
                "reason": result.reason,
                "matched_pattern": result.matched_pattern,
            },
        )
