from __future__ import annotations

import abc
import asyncio
import os
import shutil
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional


LogCallback = Callable[[str], Awaitable[None]]


@dataclass
class NormalizedFinding:
    """Unified normalized finding output produced by every scanner adapter (Constitution §6)."""

    scanner: str
    template_or_oid: str
    title: str
    description: str = ""
    remediation: str = ""
    severity: str = "Info"  # Critical, High, Medium, Low, Info
    cvss_score: Optional[float] = None
    cves: List[str] = field(default_factory=list)
    qod: int = 100  # 0-100 confidence / Quality of Detection
    location: str = ""
    port: str = ""
    raw_evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveredAssetRecord:
    """Represents a live child asset discovered during EASM (Subfinder + httpx)."""

    name: str
    asset_type: str  # e.g. "web_url" or "domain"
    target: str
    ports: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AdapterExecutionResult:
    """Result returned by a scanner adapter execution."""

    scanner: str
    findings: List[NormalizedFinding] = field(default_factory=list)
    discovered_assets: List[DiscoveredAssetRecord] = field(default_factory=list)
    external_task_id: Optional[str] = None
    raw_output_summary: Dict[str, Any] = field(default_factory=dict)


class ScannerAdapter(abc.ABC):
    """Abstract base class for all 9 CTEM scanner adapters."""

    scanner_name: str = "base"

    @abc.abstractmethod
    async def run(
        self,
        target: str,
        *,
        asset_type: str = "web_url",
        ports: Optional[str] = None,
        log: Optional[LogCallback] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AdapterExecutionResult:
        """Execute scanner against dynamic target and return normalized findings."""
        raise NotImplementedError

    @staticmethod
    async def emit_log(log: Optional[LogCallback], message: str) -> None:
        if log is not None:
            await log(message)

    @staticmethod
    def binary_available(binary_name: str) -> bool:
        return shutil.which(binary_name) is not None

    @staticmethod
    def allow_simulated_fallback(options: Optional[Dict[str, Any]] = None) -> bool:
        """Only allow simulated sample findings when explicitly requested via options or env var."""
        opts = options or {}
        if "simulate" in opts:
            return bool(opts["simulate"])
        return os.getenv("ALLOW_SIMULATED_FALLBACK", "false").strip().lower() == "true"

    @staticmethod
    async def run_subprocess(
        cmd: List[str],
        *,
        timeout: int = 300,
        log: Optional[LogCallback] = None,
    ) -> tuple[int, str, str]:
        """Run a CLI scanner subprocess asynchronously and stream output lines."""
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            raise TimeoutError(f"Command timed out after {timeout}s: {' '.join(cmd)}")

        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        if log is not None and stderr_text.strip():
            for line in stderr_text.strip().splitlines()[:10]:
                await log(f"[stderr] {line}")
        return proc.returncode or 0, stdout_text, stderr_text

    @staticmethod
    def normalize_severity(raw_severity: Optional[str], cvss: Optional[float] = None) -> str:
        """Normalize arbitrary scanner severity strings or CVSS scores into Critical/High/Medium/Low/Info."""
        if raw_severity:
            s = str(raw_severity).strip().lower()
            if s in ("critical", "crit", "4"):
                return "Critical"
            if s in ("high", "error", "3"):
                return "High"
            if s in ("medium", "moderate", "warning", "warn", "2"):
                return "Medium"
            if s in ("low", "1"):
                return "Low"
            if s in ("info", "informational", "log", "note", "0", "none"):
                return "Info"

        if cvss is not None:
            if cvss >= 9.0:
                return "Critical"
            if cvss >= 7.0:
                return "High"
            if cvss >= 4.0:
                return "Medium"
            if cvss > 0.0:
                return "Low"
        return "Info"
