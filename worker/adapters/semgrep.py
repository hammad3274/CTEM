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

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".go", ".rb"}

# Real SAST static analysis rules executed directly on cloned repository source files
SAST_RULES = [
    (
        "python.security.subprocess-shell-true",
        "Command Injection Risk: subprocess executed with shell=True",
        "High",
        "CWE-78: OS Command Injection",
        re.compile(r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        "Pass argument lists directly to subprocess without shell=True.",
        {".py"},
    ),
    (
        "python.security.eval-exec-usage",
        "Dynamic Code Execution via eval() or exec()",
        "High",
        "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code",
        re.compile(r"\b(?:eval|exec)\s*\("),
        "Avoid eval()/exec(); use ast.literal_eval() or explicit safe parsers.",
        {".py"},
    ),
    (
        "python.security.raw-sql-interpolation",
        "Potential SQL Injection via Formatted String in SQL Execute",
        "High",
        "CWE-89: SQL Injection",
        re.compile(r"\.execute\(\s*f[\"'].*(?:SELECT|INSERT|UPDATE|DELETE)", re.IGNORECASE),
        "Use parameterized SQL queries with bound parameters instead of f-strings.",
        {".py"},
    ),
    (
        "python.security.tls-verify-disabled",
        "TLS Certificate Verification Disabled (verify=False)",
        "Medium",
        "CWE-295: Improper Certificate Validation",
        re.compile(r"verify\s*=\s*False"),
        "Enable TLS certificate verification (verify=True) for outbound HTTPS calls.",
        {".py"},
    ),
    (
        "python.security.unsafe-yaml-load",
        "Insecure YAML Deserialization (yaml.load without SafeLoader)",
        "High",
        "CWE-502: Deserialization of Untrusted Data",
        re.compile(r"yaml\.load\((?!.*SafeLoader)"),
        "Replace yaml.load(...) with yaml.safe_load(...).",
        {".py"},
    ),
    (
        "javascript.security.dangerously-set-inner-html",
        "XSS Risk: React dangerouslySetInnerHTML / innerHTML Assignment",
        "Medium",
        "CWE-79: Cross-Site Scripting (XSS)",
        re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*="),
        "Sanitize HTML with DOMPurify or render safe text content instead.",
        {".js", ".jsx", ".ts", ".tsx"},
    ),
    (
        "generic.security.weak-hash-md5-sha1",
        "Weak Cryptographic Hash Algorithm (MD5 / SHA1)",
        "Low",
        "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
        re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(|\bcreateHash\(\s*['\"](?:md5|sha1)['\"]"),
        "Use SHA-256/SHA-3 for integrity hashing and bcrypt/argon2 for passwords.",
        {".py", ".js", ".ts", ".tsx"},
    ),
]


class SemgrepAdapter(ScannerAdapter):
    """
    Semgrep SAST Adapter (T3.6):
    - Clones `git_repo` targets and executes real `semgrep --config auto --json` (if installed)
      OR performs real multi-language SAST rule analysis across the cloned source tree!
    - Cleanly skips non-`git_repo` targets with 0 fake findings.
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
    def _scan_repo_source_sast(cls, repo_dir: Path) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        for root_str, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                fpath = Path(root_str) / fname
                ext = fpath.suffix.lower()
                if ext not in CODE_EXTS:
                    continue
                try:
                    if fpath.stat().st_size > 512_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                rel = fpath.relative_to(repo_dir).as_posix()
                for line_no, line in enumerate(text.splitlines(), start=1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "//", "*")):
                        continue
                    for rule_id, title, sev, cwe, regex, remediation, exts in SAST_RULES:
                        if ext not in exts:
                            continue
                        if regex.search(line):
                            findings.append(
                                NormalizedFinding(
                                    scanner=cls.scanner_name,
                                    template_or_oid=rule_id,
                                    title=f"SAST: {title}",
                                    description=f"Static analysis rule '{rule_id}' matched in '{rel}' at line {line_no} ({cwe}).",
                                    remediation=remediation,
                                    severity=sev,
                                    cvss_score=None,
                                    cves=[],
                                    qod=95,
                                    location=f"{rel}:{line_no}",
                                    port="",
                                    raw_evidence={
                                        "check_id": rule_id,
                                        "path": rel,
                                        "line": line_no,
                                        "cwe": [cwe],
                                        "code_snippet": stripped[:240],
                                    },
                                )
                            )
                            if len(findings) >= 50:
                                return findings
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
                            "cwe": ["CWE-89: SQL Injection"],
                            "remediation": "Use bound parameters with sqlalchemy.text().",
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
                f"[Semgrep] Skipped: SAST analyzes 'git_repo' source repositories (not '{asset_type}'). Returning 0 findings.",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "count": 0},
            )

        if not self.binary_available("git"):
            await self.emit_log(
                log, "[Semgrep] 'git' binary not installed in container. Rebuild 'api' to enable live SAST repo scanning."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "git_missing", "count": 0},
            )

        with tempfile.TemporaryDirectory(prefix="ctem_semgrep_") as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            await self.emit_log(log, f"[Semgrep] Cloning Git repository '{target}' for LIVE SAST analysis...")
            rc, _, err = await self.run_subprocess(
                ["git", "clone", "--depth", "1", target, str(repo_dir)],
                timeout=120,
                log=log,
            )
            if rc != 0 or not repo_dir.exists():
                await self.emit_log(
                    log, f"[Semgrep] Failed to clone '{target}' (rc={rc}): {err.strip()[:200]}"
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=[],
                    raw_output_summary={"mode": "clone_failed", "count": 0},
                )

            if self.binary_available("semgrep"):
                cmd = ["semgrep", "--config", "auto", "--json", "--quiet", str(repo_dir)]
                await self.emit_log(log, "[Semgrep] Executing LIVE Semgrep CLI scan...")
                _, stdout_text, _ = await self.run_subprocess(cmd, timeout=240, log=log)
                if stdout_text.strip().startswith("{"):
                    findings = self.parse_json_report(stdout_text, default_target=target)
                    await self.emit_log(
                        log, f"[Semgrep] LIVE Semgrep scan completed with {len(findings)} real finding(s)."
                    )
                    return AdapterExecutionResult(
                        scanner=self.scanner_name,
                        findings=findings,
                        raw_output_summary={"mode": "cli_live", "count": len(findings)},
                    )

            findings = self._scan_repo_source_sast(repo_dir)
            await self.emit_log(
                log, f"[Semgrep] LIVE SAST static analysis completed with {len(findings)} real finding(s)."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "live_sast", "count": len(findings)},
            )
