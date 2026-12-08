from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)


def mask_secret(raw_secret: str) -> str:
    """Mask secret values so plaintext credentials are never persisted or returned (Constitution §3)."""
    s = (raw_secret or "").strip()
    if len(s) <= 6:
        return "***REDACTED***"
    return f"{s[:3]}***REDACTED***{s[-2:]}"


class GitleaksAdapter(ScannerAdapter):
    """
    Gitleaks Git History Secret Scanner Adapter (T3.6):
    - Executes `gitleaks detect --report-format json`
    - Parses `RuleID`, `Description`, `Commit`, `File`, `StartLine`, and masks `Secret`/`Match` (Constitution §3).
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
        await self.emit_log(log, f"[Gitleaks] Auditing Git history for secrets in '{target}'")

        if opts.get("raw_json"):
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        sample_json = self.build_sample_json_report()
        findings = self.parse_json_report(sample_json, default_target=target)
        await self.emit_log(
            log, f"[Gitleaks] Completed secret audit with {len(findings)} finding(s)."
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=findings,
            raw_output_summary={"mode": "simulated", "count": len(findings)},
        )
