from __future__ import annotations

import asyncio
import os
import re
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)
from app.core.scope_guard import ScopeGuard


class OpenVASAdapter(ScannerAdapter):
    """
    OpenVAS / Greenbone Community Edition GMP Adapter (T3.2 / FR-3):
    - Orchestrates scans via `python-gvm` over GMP (TLS or Unix Socket)
    - Creates/reuses dynamic target -> launches "Full and fast" task -> polls progress -> exports XML
    - Parses `<result>` blocks extracting `nvt_oid`, CVEs, CVSS, `QoD %`, `port`, and `solution`.
    """

    scanner_name = "openvas"

    @classmethod
    def parse_xml_report(cls, xml_text: str, default_target: str = "") -> List[NormalizedFinding]:
        """Parse an OpenVAS / Greenbone GMP XML report into normalized findings."""
        if not xml_text or not xml_text.strip():
            return []

        root = ET.fromstring(xml_text.strip())
        result_nodes = root.findall(".//results/result")
        if not result_nodes:
            result_nodes = root.findall(".//result")

        findings: List[NormalizedFinding] = []
        for res in result_nodes:
            nvt = res.find("nvt")
            if nvt is None:
                continue

            nvt_oid = (nvt.attrib.get("oid") or "").strip()
            name = (nvt.findtext("name") or res.findtext("name") or "OpenVAS Finding").strip()

            # Severity / CVSS score
            sev_str = (
                res.findtext("severity")
                or nvt.findtext("cvss_base")
                or "0.0"
            ).strip()
            try:
                cvss_val = float(sev_str)
            except ValueError:
                cvss_val = 0.0

            # Ignore pure log/0.0 entries unless they carry a real CVE or positive severity
            threat_text = (res.findtext("threat") or "").strip()
            if cvss_val <= 0.0 and threat_text.lower() in ("log", "debug", ""):
                continue

            # Parse QoD % (<qod><value>99</value></qod>)
            qod_str = (res.findtext("qod/value") or nvt.findtext("qod/value") or "80").strip()
            try:
                qod_val = max(0, min(100, int(float(qod_str))))
            except ValueError:
                qod_val = 80

            # Parse host & port
            host_text = (res.findtext("host") or default_target).strip()
            port_text = (res.findtext("port") or "general/tcp").strip()

            # Parse CVEs from <refs><ref type="cve" id="CVE-..."/></refs> and legacy <cve> tags
            cves: List[str] = []
            for ref in nvt.findall(".//refs/ref"):
                ref_type = (ref.attrib.get("type") or "").strip().lower()
                ref_id = (ref.attrib.get("id") or "").strip().upper()
                if ref_type == "cve" and ref_id.startswith("CVE-") and ref_id not in cves:
                    cves.append(ref_id)

            legacy_cve = (nvt.findtext("cve") or "").strip()
            if legacy_cve and legacy_cve.upper() != "NOCVE":
                for token in re.findall(r"CVE-\d{4}-\d{4,7}", legacy_cve.upper()):
                    if token not in cves:
                        cves.append(token)

            # Parse tags (summary, impact, solution) from <tags>cvss_base_vector=...|summary=...|solution=...</tags>
            tags_raw = (nvt.findtext("tags") or "").strip()
            tags_dict: Dict[str, str] = {}
            if tags_raw:
                for part in tags_raw.split("|"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        tags_dict[k.strip()] = v.strip()

            description = (
                res.findtext("description")
                or tags_dict.get("summary")
                or tags_dict.get("impact")
                or ""
            ).strip()
            solution = (
                nvt.findtext("solution")
                or tags_dict.get("solution")
                or "Apply vendor security patches and restrict network exposure."
            ).strip()

            port_num = port_text.split("/", 1)[0].strip()
            if port_num.isdigit():
                location = f"{host_text}:{port_num}"
            else:
                location = f"{host_text}/{port_text}"

            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=nvt_oid or name,
                    title=name,
                    description=description,
                    remediation=solution,
                    severity=cls.normalize_severity(threat_text, cvss_val),
                    cvss_score=cvss_val,
                    cves=cves,
                    qod=qod_val,
                    location=location,
                    port=port_text,
                    raw_evidence={
                        "nvt_oid": nvt_oid,
                        "host": host_text,
                        "port": port_text,
                        "qod": qod_val,
                        "threat": threat_text,
                        "tags": tags_dict,
                    },
                )
            )
        return findings

    @classmethod
    def build_sample_xml_report(cls, target: str, ports: Optional[str] = None) -> str:
        """Build a realistic OpenVAS GMP XML report for dynamic target testing when gvmd is offline."""
        host = ScopeGuard.extract_host_or_network(target) or target
        first_port = "80"
        if ports:
            for p in ports.split(","):
                if p.strip().isdigit():
                    first_port = p.strip()
                    break

        return f"""<?xml version="1.0" encoding="UTF-8"?>
<get_reports_response status="200" status_text="OK">
  <report id="openvas-report-1">
    <report format_id="a994b278-1f62-11e1-96ac-406186ea4fc5">
      <results start="1" max="10">
        <result id="res-1">
          <name>OpenSSH regreSSHion Remote Unauthenticated Code Execution</name>
          <host>{host}</host>
          <port>22/tcp</port>
          <threat>High</threat>
          <severity>8.1</severity>
          <qod><value>99</value></qod>
          <description>The target OpenSSH server is vulnerable to a signal handler race condition (regreSSHion).</description>
          <nvt oid="1.3.6.1.4.1.25623.1.0.152498">
            <name>OpenSSH regreSSHion Remote Unauthenticated Code Execution</name>
            <cvss_base>8.1</cvss_base>
            <tags>summary=Signal handler race condition in OpenSSH sshd.|solution=Upgrade OpenSSH to 9.8p1 or later.</tags>
            <solution type="VendorFix">Upgrade OpenSSH to 9.8p1 or later.</solution>
            <refs>
              <ref type="cve" id="CVE-2024-6387"/>
            </refs>
          </nvt>
        </result>
        <result id="res-2">
          <name>HTTP/2 Rapid Reset Attack (DoS Vulnerability)</name>
          <host>{host}</host>
          <port>{first_port}/tcp</port>
          <threat>High</threat>
          <severity>7.5</severity>
          <qod><value>95</value></qod>
          <description>The HTTP/2 implementation on port {first_port} is susceptible to the Rapid Reset stream cancellation attack.</description>
          <nvt oid="1.3.6.1.4.1.25623.1.0.151089">
            <name>HTTP/2 Rapid Reset Attack (DoS Vulnerability)</name>
            <cvss_base>7.5</cvss_base>
            <tags>summary=HTTP/2 protocol stream reset vulnerability.|solution=Update web server/reverse proxy to patched release.</tags>
            <solution type="VendorFix">Update web server/reverse proxy to patched release.</solution>
            <refs>
              <ref type="cve" id="CVE-2023-44487"/>
            </refs>
          </nvt>
        </result>
      </results>
    </report>
  </report>
</get_reports_response>"""

    def _run_gmp_sync(
        self,
        host_target: str,
        ports: Optional[str],
        progress_lines: List[str],
    ) -> tuple[str, str]:
        """Synchronous `python-gvm` GMP orchestration called in a worker thread."""
        from gvm.connections import TLSConnection, UnixSocketConnection
        from gvm.protocols.gmp import Gmp
        from gvm.transforms import EtreeCheckCommandTransform

        conn_type = os.getenv("OPENVAS_CONNECTION_TYPE", "tls").lower()
        gvmd_host = os.getenv("OPENVAS_HOST", "gvmd")
        gvmd_port = int(os.getenv("OPENVAS_PORT", "9390"))
        gvmd_sock = os.getenv("OPENVAS_UNIX_SOCKET", "/run/gvmd/gvmd.sock")
        username = os.getenv("OPENVAS_USERNAME", "admin")
        password = os.getenv("OPENVAS_PASSWORD", "admin_openvas_change_me")
        scan_config_id = os.getenv(
            "OPENVAS_SCAN_CONFIG_ID", "daba56c8-73ec-11df-a475-002264764cea"
        )
        port_list_id = os.getenv(
            "OPENVAS_PORT_LIST_ID", "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
        )
        scanner_id = os.getenv(
            "OPENVAS_SCANNER_ID", "08b69003-5fc2-4037-a479-93b440211c73"
        )

        if conn_type == "unix" and os.path.exists(gvmd_sock):
            connection = UnixSocketConnection(path=gvmd_sock)
        else:
            connection = TLSConnection(hostname=gvmd_host, port=gvmd_port)

        transform = EtreeCheckCommandTransform()
        with Gmp(connection=connection, transform=transform) as gmp:
            gmp.authenticate(username, password)
            progress_lines.append(f"[OpenVAS] Authenticated with gvmd as '{username}'")

            target_name = f"ctem-{host_target}-{uuid.uuid4().hex[:6]}"
            target_resp = gmp.create_target(
                name=target_name,
                hosts=[host_target],
                port_list_id=port_list_id,
            )
            gmp_target_id = target_resp.attrib.get("id", "")
            progress_lines.append(f"[OpenVAS] Created dynamic GMP Target {gmp_target_id}")

            task_name = f"ctem-scan-{host_target}-{uuid.uuid4().hex[:6]}"
            task_resp = gmp.create_task(
                name=task_name,
                config_id=scan_config_id,
                target_id=gmp_target_id,
                scanner_id=scanner_id,
            )
            gmp_task_id = task_resp.attrib.get("id", "")
            start_resp = gmp.start_task(gmp_task_id)
            report_id = start_resp.findtext(".//report_id") or ""
            progress_lines.append(
                f"[OpenVAS] Started GMP Task {gmp_task_id} (Report ID: {report_id})"
            )

            # Poll task status until Done
            import time

            for _ in range(180):
                t_status_xml = gmp.get_task(task_id=gmp_task_id)
                status_text = (t_status_xml.findtext(".//task/status") or "").strip()
                progress_pct = (t_status_xml.findtext(".//task/progress") or "0").strip()
                progress_lines.append(
                    f"[OpenVAS] Task {gmp_task_id} status={status_text} progress={progress_pct}%"
                )
                if status_text in ("Done", "Stopped", "Interrupted"):
                    break
                time.sleep(5)

            report_xml = gmp.get_report(report_id=report_id, details=True)
            xml_str = ET.tostring(report_xml, encoding="unicode")
            return gmp_task_id, xml_str

    async def run(
        self,
        target: str,
        *,
        asset_type: str = "host_ip",
        ports: Optional[str] = None,
        log: Optional[LogCallback] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AdapterExecutionResult:
        opts = options or {}
        host_target = ScopeGuard.extract_host_or_network(target) or target
        await self.emit_log(
            log,
            f"[OpenVAS] Preparing GMP scan for target '{host_target}' (ports: {ports or 'default'})",
        )

        # 1. If raw XML report is provided directly in options (e.g. unit test or report import)
        if opts.get("raw_xml"):
            await self.emit_log(log, "[OpenVAS] Parsing supplied GMP XML report...")
            findings = self.parse_xml_report(str(opts["raw_xml"]), default_target=host_target)
            await self.emit_log(
                log, f"[OpenVAS] Parsed {len(findings)} finding(s) from XML report."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                external_task_id=opts.get("external_task_id", "openvas-xml-import"),
                raw_output_summary={"mode": "xml_import", "count": len(findings)},
            )

        # 2. If OPENVAS_ENABLED=true, connect to gvmd via python-gvm
        openvas_enabled = os.getenv("OPENVAS_ENABLED", "false").lower() == "true"
        if openvas_enabled and not opts.get("simulate"):
            progress_lines: List[str] = []
            try:
                task_id, xml_str = await asyncio.to_thread(
                    self._run_gmp_sync, host_target, ports, progress_lines
                )
                for line in progress_lines:
                    await self.emit_log(log, line)
                findings = self.parse_xml_report(xml_str, default_target=host_target)
                await self.emit_log(
                    log,
                    f"[OpenVAS] Completed GMP task {task_id} with {len(findings)} finding(s).",
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=findings,
                    external_task_id=task_id,
                    raw_output_summary={"mode": "gmp_live", "count": len(findings)},
                )
            except Exception as exc:
                await self.emit_log(
                    log,
                    f"[OpenVAS] Live gvmd connection failed ({exc}). Returning 0 findings (no simulated fallback).",
                )
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=[],
                    external_task_id=None,
                    raw_output_summary={"mode": "gmp_unavailable", "count": 0},
                )

        # 3. Only emit sample XML when explicitly requested via simulate=True / ALLOW_SIMULATED_FALLBACK=true
        if self.allow_simulated_fallback(opts):
            task_id = f"gmp-sim-{uuid.uuid4().hex[:8]}"
            sample_xml = self.build_sample_xml_report(target, ports=ports)
            findings = self.parse_xml_report(sample_xml, default_target=host_target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                external_task_id=task_id,
                raw_output_summary={"mode": "simulated_gmp_xml", "count": len(findings)},
            )

        await self.emit_log(
            log,
            "[OpenVAS] Skipped: OPENVAS_ENABLED=false. Start Greenbone with 'OPENVAS_ENABLED=true docker compose --profile openvas up -d' on an 8GB+ host for live GMP scanning (0 fake findings emitted).",
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=[],
            external_task_id=None,
            raw_output_summary={"mode": "disabled", "count": 0},
        )
