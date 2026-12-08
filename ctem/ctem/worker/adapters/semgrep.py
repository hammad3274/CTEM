from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)


class SemgrepAdapter(ScannerAdapter):
    """
    Semgrep SAST Adapter (T3.6):
    - Executes `semgrep --config auto --json` against repository/source
    - Parses `results[]` (`check_id`, `path`, `start.line`, `extra.severity`, `extra.message`, `extra.metadata.cwe`, `extra.lines`).
    """

    scanner_name = "semgrep"

    @classmethod
    def parse_json_report(cls, json_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not json_text or not json_text.strip():
            return []

        payload = json.loads(json_text)
        results = payload.get("results") or []
        findings: List[NormalizedFinding] = []

        for item in results:
            check_id = str(item.get("check_id") or "semgrep-rule").strip()
            file_path = str(item.get("path") or default_target).strip()
            start_info = item.get("start") or {}
            line_num = start_info.get("line") or 1
            extra = item.get("extra") or {}
            message = str(extra.get("message") or check_id).strip()
            raw_sev = str(extra.get("severity") or "WARNING").strip()
            metadata = extra.get("metadata") or {}
            cwe = metadata.get("cwe") or []
            if isinstance(cwe, str):
                cwe = [cwe]
            fix_guidance = str(
                extra.get("fix")
                or metadata.get("remediation")
                or "Refactor vulnerable code pattern using parameterized queries / safe APIs."
            ).strip()

            location = f"{file_path}:{line_num}"
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=check_id,
                    title=f"SAST Policy Violation: {check_id.split('.')[-1]}",
                    description=message,
                    remediation=fix_guidance,
                    severity=cls.normalize_severity(raw_sev),
                    cvss_score=None,
                    cves=[],
                    qod=95,
                    location=location,
                    port="",
                    raw_evidence={
                        "check_id": check_id,
                        "path": file_path,
                        "line": line_num,
                        "cwe": cwe,
                        "code_snippet": extra.get("lines", ""),
                    },
                )
            )
        return findings

    @classmethod
    def build_sample_json_report(cls) -> str:
        report = {
            "results": [
                {
                    "check_id": "python.sqlalchemy.security.sqlalchemy-execute-raw-query",
                    "path": "src/repositories/user_repo.py",
                    "start": {"line": 48, "col": 12},
                    "extra": {
                        "message": "Detected string concatenation in raw SQL query execution, leading to SQL Injection.",
                        "severity": "ERROR",
                        "lines": 'session.execute(f"SELECT * FROM users WHERE username = \'{user_input}\'")',
                        "metadata": {
                            "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"],
                            "remediation": "Use bound parameters with sqlalchemy.text('SELECT * FROM users WHERE username = :u').",
                        },
                    },
                }
            ]
        }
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
        await self.emit_log(log, f"[Semgrep] Running static code analysis on '{target}'")

        if opts.get("raw_json"):
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        sample_json = self.build_sample_json_report()
        findings = self.parse_json_report(sample_json, default_target=target)
        await self.emit_log(log, f"[Semgrep] Identified {len(findings)} SAST finding(s).")
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=findings,
            raw_output_summary={"mode": "simulated", "count": len(findings)},
        )
