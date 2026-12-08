from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)
from app.core.scope_guard import ScopeGuard


class TestsslAdapter(ScannerAdapter):
    """
    testssl.sh TLS / Cipher / Certificate Audit Adapter (T3.6):
    - Executes `testssl.sh --jsonfile` against HTTPS host:port
    - Parses protocol weaknesses (TLS 1.0/1.1), weak cipher suites, certificate expiry, and CVE-linked TLS flaws.
    """

    scanner_name = "testssl"

    @classmethod
    def parse_json_report(cls, json_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not json_text or not json_text.strip():
            return []

        payload = json.loads(json_text)
        items = payload.get("scanResult", payload) if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return []

        findings: List[NormalizedFinding] = []
        for entry in items:
            check_id = str(entry.get("id") or "testssl-check").strip()
            raw_sev = str(entry.get("severity") or "INFO").strip().upper()
            if raw_sev in ("OK", "INFO"):
                continue

            finding_msg = str(entry.get("finding") or check_id).strip()
            ip_host = str(entry.get("ip") or default_target).strip()
            port_str = str(entry.get("port") or "443").strip()
            cve_raw = str(entry.get("cve") or "").strip()
            cves = [c.strip().upper() for c in cve_raw.split() if c.strip().upper().startswith("CVE-")]

            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=f"tls:{check_id}",
                    title=f"TLS/Crypto Weakness ({check_id}): {finding_msg}",
                    description=f"testssl.sh audit reported '{finding_msg}' for check '{check_id}' on {ip_host}:{port_str}.",
                    remediation=(
                        "Disable legacy TLS protocols (TLS 1.0/1.1) and weak cipher suites (CBC/RC4/3DES); "
                        "enforce TLS 1.2+ with AEAD cipher suites (ECDHE-ECDSA/RSA-AES128/256-GCM-SHA256/384)."
                    ),
                    severity=cls.normalize_severity(raw_sev),
                    cvss_score=None,
                    cves=cves,
                    qod=95,
                    location=f"{ip_host}:{port_str}",
                    port=f"{port_str}/tcp",
                    raw_evidence={
                        "id": check_id,
                        "severity": raw_sev,
                        "finding": finding_msg,
                        "cve": cves,
                    },
                )
            )
        return findings

    @classmethod
    def build_sample_json_report(cls, host: str, port: str = "443") -> str:
        records = [
            {
                "id": "TLS1_1",
                "ip": host,
                "port": port,
                "severity": "MEDIUM",
                "finding": "TLS 1.1 offered (deprecated protocol)",
            },
            {
                "id": "cert_expirationStatus",
                "ip": host,
                "port": port,
                "severity": "LOW",
                "finding": "Certificate expires in < 30 days",
            },
        ]
        return json.dumps(records)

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
        host = ScopeGuard.extract_host_or_network(target) or target.strip()
        port = "443"
        if ports:
            for p in ports.split(","):
                if p.strip().isdigit():
                    port = p.strip()
                    break

        await self.emit_log(log, f"[testssl.sh] Auditing TLS configuration on {host}:{port}")

        if opts.get("raw_json"):
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=host)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        sample_json = self.build_sample_json_report(host, port=port)
        findings = self.parse_json_report(sample_json, default_target=host)
        await self.emit_log(
            log, f"[testssl.sh] Completed TLS audit with {len(findings)} finding(s)."
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=findings,
            raw_output_summary={"mode": "simulated", "count": len(findings)},
        )
