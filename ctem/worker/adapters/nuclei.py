from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)


class NucleiAdapter(ScannerAdapter):
    """
    Nuclei Web & Network Template Scanner Adapter (T3.4):
    - Executes `nuclei -u <target> -jsonl`
    - Parses template-id, info.name, info.severity, info.classification (cve-id, cvss-score),
      matched-at URL/location, and curl-command / extracted-results evidence.
    """

    scanner_name = "nuclei"

    @classmethod
    def parse_jsonl_output(cls, jsonl_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not jsonl_text or not jsonl_text.strip():
            return []

        findings: List[NormalizedFinding] = []
        for raw_line in jsonl_text.strip().splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            template_id = str(
                item.get("template-id") or item.get("templateID") or "nuclei-finding"
            ).strip()
            info = item.get("info") or {}
            title = str(info.get("name") or item.get("name") or template_id).strip()
            description = str(info.get("description") or "").strip()
            remediation = str(
                info.get("remediation")
                or "Apply vendor security patch or harden configuration per Nuclei template guidance."
            ).strip()
            raw_sev = str(info.get("severity") or "info").strip()

            classification = info.get("classification") or {}
            cve_raw = classification.get("cve-id") or classification.get("cve_id") or []
            if isinstance(cve_raw, str):
                cve_raw = [cve_raw]
            cves: List[str] = []
            for c in cve_raw:
                for token in re.findall(r"CVE-\d{4}-\d{4,7}", str(c).upper()):
                    if token not in cves:
                        cves.append(token)
            if not cves:
                for token in re.findall(r"CVE-\d{4}-\d{4,7}", template_id.upper()):
                    if token not in cves:
                        cves.append(token)

            cvss_raw = classification.get("cvss-score") or classification.get("cvss_score")
            try:
                cvss_val = float(cvss_raw) if cvss_raw is not None else None
            except (TypeError, ValueError):
                cvss_val = None

            matched_at = str(
                item.get("matched-at") or item.get("host") or default_target
            ).strip()
            port_str = str(item.get("port") or "")

            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=template_id,
                    title=title,
                    description=description,
                    remediation=remediation,
                    severity=cls.normalize_severity(raw_sev, cvss_val),
                    cvss_score=cvss_val,
                    cves=cves,
                    qod=100,
                    location=matched_at,
                    port=port_str,
                    raw_evidence={
                        "template_id": template_id,
                        "matcher_name": item.get("matcher-name"),
                        "matched_at": matched_at,
                        "curl_command": item.get("curl-command"),
                        "extracted_results": item.get("extracted-results"),
                    },
                )
            )
        return findings

    @classmethod
    def build_sample_jsonl(cls, target: str) -> str:
        base_url = target.rstrip("/") if "://" in target else f"http://{target.rstrip('/')}"
        records = [
            {
                "template-id": "CVE-2021-44228",
                "info": {
                    "name": "Apache Log4j2 Remote Code Execution (Log4Shell)",
                    "severity": "critical",
                    "description": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI related endpoints.",
                    "remediation": "Upgrade Log4j2 to 2.17.1 or later and set log4j2.formatMsgNoLookups=true.",
                    "classification": {
                        "cve-id": ["CVE-2021-44228"],
                        "cvss-score": 10.0,
                    },
                },
                "matched-at": f"{base_url}/api/v1/login",
                "matcher-name": "jndi-lookup-callback",
                "curl-command": f"curl -X POST '{base_url}/api/v1/login' -H 'X-Api-Version: ${{jndi:ldap://scanner/a}}'",
            },
            {
                "template-id": "exposed-env-file",
                "info": {
                    "name": "Exposed .env Configuration File",
                    "severity": "high",
                    "description": "Application environment configuration file (.env) is publicly accessible over HTTP.",
                    "remediation": "Block access to dotfiles (.env, .git) in web server configuration and rotate exposed secrets.",
                    "classification": {
                        "cve-id": [],
                        "cvss-score": 7.5,
                    },
                },
                "matched-at": f"{base_url}/.env",
                "matcher-name": "db-password-pattern",
                "curl-command": f"curl -i '{base_url}/.env'",
            },
        ]
        return "\n".join(json.dumps(r) for r in records)

    async def run(
        self,
        target: str,
        *,
        asset_type: str = "web_url",
        ports: Optional[str] = None,
        log: Optional[LogCallback] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AdapterExecutionResult:
        opts = options or {}
        await self.emit_log(log, f"[Nuclei] Running template scan against '{target}'")

        if opts.get("raw_jsonl"):
            findings = self.parse_jsonl_output(str(opts["raw_jsonl"]), default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "jsonl_import", "count": len(findings)},
            )

        if self.binary_available("nuclei") and not opts.get("simulate"):
            try:
                from pathlib import Path

                nuclei_target = target if "://" in target else f"http://{target}"
                tpl_root = Path("/root/nuclei-templates")
                fast_templates = [
                    "http/misconfiguration/http-missing-security-headers.yaml",
                    "http/technologies/tech-detect.yaml",
                    "http/exposures/configs",
                    "ssl/tls-version.yaml",
                    "ssl/deprecated-tls.yaml",
                    "ssl/expired-ssl.yaml",
                ]
                selected_tpls = [
                    str(tpl_root / rel)
                    for rel in fast_templates
                    if (tpl_root / rel).exists()
                ]

                cmd = [
                    "nuclei",
                    "-u",
                    nuclei_target,
                    "-jsonl",
                    "-silent",
                    "-nc",
                    "-duc",
                    "-timeout",
                    "5",
                    "-retries",
                    "1",
                    "-c",
                    "25",
                ]
                if selected_tpls:
                    for tpl_path in selected_tpls:
                        cmd.extend(["-t", tpl_path])
                else:
                    cmd.extend(["-tags", "headers,ssl,tech"])

                await self.emit_log(log, f"[Nuclei] Executing LIVE scan: {' '.join(cmd)}")
                rc, stdout_text, stderr_text = await self.run_subprocess(
                    cmd, timeout=180, log=log
                )
                findings = self.parse_jsonl_output(stdout_text, default_target=nuclei_target)
                await self.emit_log(
                    log,
                    f"[Nuclei] LIVE scan completed (rc={rc}) with {len(findings)} real finding(s).",
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=findings,
                    raw_output_summary={"mode": "cli_live", "count": len(findings)},
                )
            except Exception as exc:
                await self.emit_log(log, f"[Nuclei] Live scan fallback ({exc})")

        if self.allow_simulated_fallback(opts):
            sample_jsonl = self.build_sample_jsonl(target)
            findings = self.parse_jsonl_output(sample_jsonl, default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        await self.emit_log(
            log, "[Nuclei] Live scan unavailable or timed out (0 fake findings emitted)."
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=[],
            raw_output_summary={"mode": "unavailable", "count": 0},
        )
