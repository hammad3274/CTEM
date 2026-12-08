from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)


class TrivyAdapter(ScannerAdapter):
    """
    Trivy Container Image, Git Repo, IaC & Secret Scanner Adapter (T3.6):
    - Executes real `trivy image` (for `container_image`) or `trivy repo` (for `git_repo`)
    - Cleanly skips incompatible target types (`web_url`, `host_ip`, `domain`, `cidr`) with 0 fake findings.
    """

    scanner_name = "trivy"

    @classmethod
    def parse_json_report(cls, json_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not json_text or not json_text.strip():
            return []

        payload = json.loads(json_text)
        results = payload.get("Results") or []
        findings: List[NormalizedFinding] = []

        for res in results:
            res_target = str(res.get("Target") or default_target).strip()

            # 1. Package Vulnerabilities
            for vuln in res.get("Vulnerabilities") or []:
                vuln_id = str(vuln.get("VulnerabilityID") or "trivy-vuln").strip().upper()
                pkg_name = str(vuln.get("PkgName") or "package").strip()
                installed_ver = str(vuln.get("InstalledVersion") or "").strip()
                fixed_ver = str(vuln.get("FixedVersion") or "").strip()
                title = str(
                    vuln.get("Title") or f"{vuln_id} in {pkg_name} ({installed_ver})"
                ).strip()
                description = str(vuln.get("Description") or "").strip()
                raw_sev = str(vuln.get("Severity") or "MEDIUM").strip()

                cvss_val: Optional[float] = None
                cvss_map = vuln.get("CVSS") or {}
                for source_data in cvss_map.values():
                    if isinstance(source_data, dict) and source_data.get("V3Score") is not None:
                        try:
                            cvss_val = float(source_data["V3Score"])
                            break
                        except (TypeError, ValueError):
                            pass

                cves = [vuln_id] if vuln_id.startswith("CVE-") else []
                remediation = (
                    f"Upgrade package '{pkg_name}' from {installed_ver} to {fixed_ver}."
                    if fixed_ver
                    else f"Update or mitigate vulnerable package '{pkg_name}' ({installed_ver})."
                )
                location = f"{pkg_name}@{installed_ver}" if installed_ver else pkg_name

                findings.append(
                    NormalizedFinding(
                        scanner=cls.scanner_name,
                        template_or_oid=f"{vuln_id}:{pkg_name}",
                        title=title,
                        description=description,
                        remediation=remediation,
                        severity=cls.normalize_severity(raw_sev, cvss_val),
                        cvss_score=cvss_val,
                        cves=cves,
                        qod=100,
                        location=location,
                        port="",
                        raw_evidence={
                            "target": res_target,
                            "vulnerability_id": vuln_id,
                            "package": pkg_name,
                            "installed_version": installed_ver,
                            "fixed_version": fixed_ver,
                        },
                    )
                )

            # 2. Secrets
            for sec in res.get("Secrets") or []:
                rule_id = str(sec.get("RuleID") or "trivy-secret").strip()
                title = str(sec.get("Title") or f"Exposed Secret ({rule_id})").strip()
                raw_sev = str(sec.get("Severity") or "HIGH").strip()
                start_line = sec.get("StartLine") or 1
                location = f"{res_target}:{start_line}"

                findings.append(
                    NormalizedFinding(
                        scanner=cls.scanner_name,
                        template_or_oid=f"secret:{rule_id}",
                        title=title,
                        description=f"Hardcoded secret matching rule '{rule_id}' detected in {location}.",
                        remediation="Revoke and rotate the exposed credential immediately and inject secrets via environment variables or a secret manager.",
                        severity=cls.normalize_severity(raw_sev),
                        cvss_score=None,
                        cves=[],
                        qod=100,
                        location=location,
                        port="",
                        raw_evidence={
                            "target": res_target,
                            "rule_id": rule_id,
                            "category": sec.get("Category"),
                            "start_line": start_line,
                            "match": "***REDACTED***",
                        },
                    )
                )

            # 3. IaC / Container Misconfigurations
            for mis in res.get("Misconfigurations") or []:
                mis_id = str(mis.get("ID") or "trivy-misconfig").strip()
                title = str(mis.get("Title") or mis_id).strip()
                description = str(mis.get("Description") or "").strip()
                resolution = str(
                    mis.get("Resolution") or "Harden container/IaC configuration."
                ).strip()
                raw_sev = str(mis.get("Severity") or "MEDIUM").strip()

                findings.append(
                    NormalizedFinding(
                        scanner=cls.scanner_name,
                        template_or_oid=f"misconfig:{mis_id}",
                        title=title,
                        description=description,
                        remediation=resolution,
                        severity=cls.normalize_severity(raw_sev),
                        cvss_score=None,
                        cves=[],
                        qod=100,
                        location=res_target,
                        port="",
                        raw_evidence={
                            "target": res_target,
                            "id": mis_id,
                            "message": mis.get("Message"),
                        },
                    )
                )

        return findings

    @classmethod
    def build_sample_json_report(cls, target: str) -> str:
        report = {
            "SchemaVersion": 2,
            "ArtifactName": target,
            "Results": [
                {
                    "Target": f"{target} (debian 12)",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-34362",
                            "PkgName": "libcurl4",
                            "InstalledVersion": "7.88.1-10",
                            "FixedVersion": "7.88.1-10+deb12u5",
                            "Severity": "CRITICAL",
                            "Title": "Critical Data Transfer & SQL Injection Exposure in Transfer Library",
                            "Description": "Unauthenticated remote code execution and data exfiltration vulnerability.",
                            "CVSS": {"nvd": {"V3Score": 9.8}},
                        }
                    ],
                },
                {
                    "Target": "Dockerfile",
                    "Class": "config",
                    "Misconfigurations": [
                        {
                            "ID": "DS002",
                            "Title": "Image user should not be 'root'",
                            "Description": "Running containers with 'root' user can lead to container escape privilege escalation.",
                            "Resolution": "Add 'USER nonroot' instruction to Dockerfile.",
                            "Severity": "HIGH",
                        }
                    ],
                },
            ],
        }
        return json.dumps(report)

    async def run(
        self,
        target: str,
        *,
        asset_type: str = "container_image",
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
            sample_json = self.build_sample_json_report(target)
            findings = self.parse_json_report(sample_json, default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        if asset_type not in ("container_image", "git_repo"):
            await self.emit_log(
                log,
                f"[Trivy] Skipped: Trivy scans 'container_image' or 'git_repo' targets (not '{asset_type}'). Returning 0 findings.",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "count": 0},
            )

        if self.binary_available("trivy"):
            subcmd = "repo" if asset_type == "git_repo" else "image"
            cmd = [
                "trivy",
                subcmd,
                "--scanners",
                "vuln,secret,misconfig",
                "-f",
                "json",
                "-q",
                target,
            ]
            try:
                await self.emit_log(log, f"[Trivy] Executing LIVE scan: {' '.join(cmd)}")
                rc, stdout_text, stderr_text = await self.run_subprocess(
                    cmd, timeout=240, log=log
                )
                if stdout_text.strip().startswith("{"):
                    findings = self.parse_json_report(stdout_text, default_target=target)
                    await self.emit_log(
                        log,
                        f"[Trivy] LIVE {subcmd} scan completed (rc={rc}) with {len(findings)} real finding(s).",
                    )
                    return AdapterExecutionResult(
                        scanner=self.scanner_name,
                        findings=findings,
                        raw_output_summary={"mode": "cli_live", "count": len(findings)},
                    )
                await self.emit_log(
                    log, f"[Trivy] Live scan produced no JSON report (rc={rc}): {stderr_text.strip()[:200]}"
                )
            except Exception as exc:
                await self.emit_log(log, f"[Trivy] Live scan error ({exc}). Returning 0 findings.")
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "cli_live_empty", "count": 0},
            )

        if self.allow_simulated_fallback(opts):
            sample_json = self.build_sample_json_report(target)
            findings = self.parse_json_report(sample_json, default_target=target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        await self.emit_log(
            log, "[Trivy] Binary not installed in container. Rebuild 'api' to enable live Trivy scans (0 fake findings emitted)."
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=[],
            raw_output_summary={"mode": "binary_missing", "count": 0},
        )
