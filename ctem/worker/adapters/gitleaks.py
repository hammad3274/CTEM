from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)

# High-confidence secret patterns used if gitleaks binary is unavailable
LIVE_SECRET_RULES = [
    ("aws-access-key-id", "AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-pat", "GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("private-key-header", "Private Cryptographic Key", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("stripe-live-key", "Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("google-api-key", "Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("slack-token", "Slack API Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}


def mask_secret(raw_secret: str) -> str:
    """Mask secret values so plaintext credentials are never persisted or returned (Constitution §3)."""
    s = (raw_secret or "").strip()
    if len(s) <= 6:
        return "***REDACTED***"
    return f"{s[:3]}***REDACTED***{s[-2:]}"


class GitleaksAdapter(ScannerAdapter):
    """
    Gitleaks Git History Secret Scanner Adapter (T3.6):
    - Clones `git_repo` targets into a temp folder and executes real `gitleaks detect`
      (or real live file-tree secret regex scan if gitleaks binary is absent)
    - Automatically masks all discovered secrets (`***REDACTED***`, Constitution §3)
    - Cleanly skips non-`git_repo` targets with 0 fake findings.
    """

    scanner_name = "gitleaks"

    @classmethod
    def parse_json_report(cls, json_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not json_text or not json_text.strip():
            return []

        items = json.loads(json_text)
        if not isinstance(items, list):
            return []

        findings: List[NormalizedFinding] = []
        for item in items:
            rule_id = str(item.get("RuleID") or "gitleaks-secret").strip()
            description = str(
                item.get("Description") or f"Leaked credential matching rule '{rule_id}'"
            ).strip()
            file_path = str(item.get("File") or default_target).strip()
            start_line = item.get("StartLine") or 1
            commit_sha = str(item.get("Commit") or "HEAD")[:12]
            masked = mask_secret(str(item.get("Secret") or item.get("Match") or ""))

            location = f"{file_path}:{start_line}"
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=f"{rule_id}:{file_path}",
                    title=f"Leaked Secret in Git History: {description} ({rule_id})",
                    description=(
                        f"Gitleaks detected a credential matching '{rule_id}' in file '{file_path}' "
                        f"at line {start_line} (commit {commit_sha})."
                    ),
                    remediation=(
                        "Immediately revoke and rotate the leaked credential, remove it from Git history "
                        "(e.g. git-filter-repo), and load secrets from environment variables."
                    ),
                    severity="High",
                    cvss_score=8.2,
                    cves=[],
                    qod=100,
                    location=location,
                    port="",
                    raw_evidence={
                        "rule_id": rule_id,
                        "file": file_path,
                        "start_line": start_line,
                        "commit": commit_sha,
                        "masked_secret": masked,
                    },
                )
            )
        return findings

    @classmethod
    def _scan_repo_tree_secrets(cls, repo_dir: Path) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        for root_str, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                fpath = Path(root_str) / fname
                try:
                    if fpath.stat().st_size > 512_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                rel = fpath.relative_to(repo_dir).as_posix()
                for line_no, line in enumerate(text.splitlines(), start=1):
                    for rule_id, desc, regex in LIVE_SECRET_RULES:
                        m = regex.search(line)
                        if m:
                            findings.append(
                                NormalizedFinding(
                                    scanner=cls.scanner_name,
                                    template_or_oid=f"{rule_id}:{rel}",
                                    title=f"Leaked Secret in Repository: {desc} ({rule_id})",
                                    description=f"Detected credential matching '{rule_id}' in '{rel}' at line {line_no}.",
                                    remediation="Revoke and rotate the exposed credential immediately and move secrets to environment variables.",
                                    severity="High",
                                    cvss_score=8.2,
                                    cves=[],
                                    qod=100,
                                    location=f"{rel}:{line_no}",
                                    port="",
                                    raw_evidence={
                                        "rule_id": rule_id,
                                        "file": rel,
                                        "start_line": line_no,
                                        "masked_secret": mask_secret(m.group(1)),
                                    },
                                )
                            )
        return findings

    @classmethod
    def build_sample_json_report(cls) -> str:
        report = [
            {
                "Description": "AWS Access Key ID",
                "StartLine": 14,
                "EndLine": 14,
                "File": "config/deploy.env.bak",
                "Commit": "8f91b3c4d2e1098a76543210fedcba9876543210",
                "RuleID": "aws-access-token",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
            }
        ]
        return json.dumps(report)

    async def run(
        self,
        target: str,
        *,
        asset_type: str = "git_repo",
        ports: Optional[str] = None,
        log: Optional[LogCallback] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AdapterExecutionResult:
        opts = options or {}

        if opts.get("raw_json"):
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        if opts.get("simulate"):
            sample_json = self.build_sample_json_report()
            findings = self.parse_json_report(sample_json, default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        if asset_type != "git_repo":
            await self.emit_log(
                log,
                f"[Gitleaks] Skipped: Gitleaks audits 'git_repo' assets (not '{asset_type}'). Returning 0 findings.",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "count": 0},
            )

        if not self.binary_available("git"):
            await self.emit_log(
                log, "[Gitleaks] 'git' binary not installed in container. Rebuild 'api' to enable live Git secret scans."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "git_missing", "count": 0},
            )

        with tempfile.TemporaryDirectory(prefix="ctem_gitleaks_") as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            report_file = Path(tmpdir) / "gitleaks_report.json"

            await self.emit_log(log, f"[Gitleaks] Cloning Git repository '{target}' for LIVE secret audit...")
            rc, _, err = await self.run_subprocess(
                ["git", "clone", "--depth", "50", target, str(repo_dir)],
                timeout=120,
                log=log,
            )
            if rc != 0 or not repo_dir.exists():
                await self.emit_log(
                    log, f"[Gitleaks] Failed to clone '{target}' (rc={rc}): {err.strip()[:200]}"
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=[],
                    raw_output_summary={"mode": "clone_failed", "count": 0},
                )

            if self.binary_available("gitleaks"):
                cmd = [
                    "gitleaks",
                    "detect",
                    "--source",
                    str(repo_dir),
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report_file),
                    "--no-banner",
                ]
                await self.emit_log(log, "[Gitleaks] Executing LIVE gitleaks history scan...")
                await self.run_subprocess(cmd, timeout=180, log=log)
                if report_file.exists():
                    raw_json = report_file.read_text(encoding="utf-8", errors="replace")
                    findings = self.parse_json_report(raw_json, default_target=target)
                else:
                    findings = []
                await self.emit_log(
                    log, f"[Gitleaks] LIVE gitleaks scan completed with {len(findings)} real finding(s)."
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=findings,
                    raw_output_summary={"mode": "cli_live", "count": len(findings)},
                )

            # Live Python secret-rule fallback over the real cloned repo
            findings = self._scan_repo_tree_secrets(repo_dir)
            await self.emit_log(
                log, f"[Gitleaks] LIVE repository secret scan completed with {len(findings)} real finding(s)."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "live_tree_scan", "count": len(findings)},
            )
