from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)
from app.core.scope_guard import ScopeGuard


def _assess_service_risk(
    service_name: str, product: str, version: str
) -> Tuple[str, float, List[str], str]:
    """
    Map real Nmap `-sV` detected service banners & legacy versions to defensive
    severity, CVSS, known CVE references, and remediation guidance.
    """
    svc = (service_name or "").lower()
    prod = (product or "").lower()
    ver = (version or "").lower()
    banner = f"{prod} {ver}".strip()

    # Known legacy / end-of-life vulnerable banners (e.g., Metasploitable2 & legacy lab services)
    if "vsftpd" in prod and "2.3.4" in ver:
        return (
            "Critical",
            9.8,
            ["CVE-2011-2523"],
            "Immediately remove vsftpd 2.3.4 (known compromised build) and upgrade to a supported SFTP/FTPS server.",
        )
    if "unrealircd" in banner or ("irc" in svc and "unreal" in banner):
        return (
            "Critical",
            9.8,
            ["CVE-2010-2075"],
            "Decommission vulnerable UnrealIRCd build immediately and restrict port 6667/6697.",
        )
    if "distcc" in svc or "distcc" in prod:
        return (
            "Critical",
            9.3,
            ["CVE-2004-2687"],
            "Disable distccd or bind it strictly to trusted internal build networks with firewall allowlists.",
        )
    if "samba" in prod and ver.startswith("3."):
        return (
            "Critical",
            9.0,
            ["CVE-2007-2447"],
            "Upgrade Samba 3.x (EOL) to a supported Samba 4.x release and disable SMBv1.",
        )
    if "apache tomcat" in prod and (ver.startswith("5.") or ver.startswith("6.")):
        return (
            "High",
            8.5,
            ["CVE-2009-3548"],
            "Upgrade Apache Tomcat to a supported release and disable/restrict the Manager application.",
        )
    if "apache httpd" in prod and ver.startswith("2.2"):
        return (
            "High",
            7.5,
            ["CVE-2011-3192"],
            "Upgrade Apache HTTP Server 2.2.x (End-of-Life) to Apache 2.4.x.",
        )
    if "openssh" in prod and (ver.startswith("4.") or ver.startswith("5.") or ver.startswith("6.")):
        return (
            "High",
            7.5,
            ["CVE-2016-0777"],
            "Upgrade legacy OpenSSH to 9.8p1+ and enforce key-based authentication.",
        )
    if "postgresql" in prod and (ver.startswith("8.") or ver.startswith("9.")):
        return (
            "High",
            8.0,
            ["CVE-2019-9193"],
            "Upgrade End-of-Life PostgreSQL and restrict port 5432 to application hosts only.",
        )
    if "mysql" in prod and ver.startswith("5.0"):
        return (
            "High",
            7.8,
            ["CVE-2012-2122"],
            "Upgrade End-of-Life MySQL 5.0 and prevent direct network exposure of port 3306.",
        )
    if "bind" in prod and ver.startswith("9.4"):
        return (
            "High",
            7.5,
            ["CVE-2008-1447"],
            "Upgrade ISC BIND 9.4 (EOL) to a supported release and disable open recursion.",
        )
    if svc in ("telnet", "login", "shell", "exec", "rsh", "rlogin"):
        return (
            "High",
            8.1,
            [],
            f"Disable insecure cleartext remote access service '{svc}' immediately and migrate to SSH.",
        )
    if svc in ("vnc", "x11", "java-rmi", "rmiregistry", "ajp13", "nfs"):
        return (
            "High",
            7.5,
            [],
            f"Restrict network exposure of sensitive service '{svc}' via host firewall and enforce strong authentication.",
        )
    if svc in ("ftp", "redis", "docker", "mysql", "postgresql", "smtp", "netbios-ssn", "microsoft-ds"):
        return (
            "Medium",
            5.3,
            [],
            f"Verify whether service '{svc}' requires network exposure; enforce TLS/authentication and firewall rules.",
        )

    return (
        "Info",
        0.5,
        [],
        f"Review whether service '{svc}' needs network exposure and keep software patched.",
    )


class NmapAdapter(ScannerAdapter):
    """
    Nmap Network & Service Discovery Adapter (T3.4):
    - Executes real `nmap -Pn -sV --open -oX -` against dynamic asset host/IP and port list
    - Parses open ports, service names, product/version banners, and CPEs into normalized findings.
    """

    scanner_name = "nmap"

    @classmethod
    def parse_xml_output(cls, xml_text: str, default_host: str = "") -> List[NormalizedFinding]:
        if not xml_text or not xml_text.strip():
            return []

        root = ET.fromstring(xml_text.strip())
        findings: List[NormalizedFinding] = []

        for host_node in root.findall(".//host"):
            addr_node = host_node.find("address")
            host_addr = (
                addr_node.attrib.get("addr") if addr_node is not None else default_host
            ) or default_host

            for port_node in host_node.findall(".//ports/port"):
                state_node = port_node.find("state")
                if state_node is None or state_node.attrib.get("state") != "open":
                    continue

                port_id = port_node.attrib.get("portid", "")
                protocol = port_node.attrib.get("protocol", "tcp")
                service_node = port_node.find("service")
                service_name = (
                    service_node.attrib.get("name", "unknown")
                    if service_node is not None
                    else "unknown"
                )
                product = (
                    service_node.attrib.get("product", "")
                    if service_node is not None
                    else ""
                )
                version = (
                    service_node.attrib.get("version", "")
                    if service_node is not None
                    else ""
                )
                cpes = [
                    cpe.text.strip()
                    for cpe in (port_node.findall(".//cpe") or [])
                    if cpe.text
                ]

                banner = " ".join(part for part in (product, version) if part).strip()
                banner_suffix = f" ({banner})" if banner else ""

                severity, cvss, cves, remediation = _assess_service_risk(
                    service_name, product, version
                )

                findings.append(
                    NormalizedFinding(
                        scanner=cls.scanner_name,
                        template_or_oid=f"open-service:{service_name}:{port_id}",
                        title=f"Exposed Network Service: {service_name.upper()}{banner_suffix}",
                        description=(
                            f"Nmap service detection identified an open {protocol.upper()} port "
                            f"{port_id} running '{service_name}'{banner_suffix}."
                        ),
                        remediation=remediation,
                        severity=severity,
                        cvss_score=cvss,
                        cves=cves,
                        qod=95,
                        location=f"{host_addr}:{port_id}/{protocol}",
                        port=f"{port_id}/{protocol}",
                        raw_evidence={
                            "host": host_addr,
                            "port": port_id,
                            "protocol": protocol,
                            "service": service_name,
                            "product": product,
                            "version": version,
                            "cpes": cpes,
                        },
                    )
                )
        return findings

    @classmethod
    def build_sample_xml(cls, host: str, ports: Optional[str] = None) -> str:
        port_list = ["22", "80"]
        if ports:
            parsed_ports = [p.strip() for p in ports.split(",") if p.strip().isdigit()]
            if parsed_ports:
                port_list = parsed_ports

        port_entries = []
        for p in port_list:
            svc = "ssh" if p == "22" else "ftp" if p in ("21", "2121") else "http"
            prod = "OpenSSH" if svc == "ssh" else "vsftpd" if svc == "ftp" else "nginx"
            ver = "9.2p1" if svc == "ssh" else "3.0.3" if svc == "ftp" else "1.24.0"
            port_entries.append(
                f'<port protocol="tcp" portid="{p}">'
                f'<state state="open" reason="syn-ack"/>'
                f'<service name="{svc}" product="{prod}" version="{ver}">'
                f"<cpe>cpe:/a:{prod.lower()}:{prod.lower()}:{ver}</cpe>"
                f"</service></port>"
            )

        ports_xml = "\n".join(port_entries)
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - {host}">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="{host}" addrtype="ipv4"/>
    <ports>
      {ports_xml}
    </ports>
  </host>
</nmaprun>"""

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
        host = ScopeGuard.extract_host_or_network(target) or target.strip()
        await self.emit_log(
            log, f"[Nmap] Scanning host '{host}' (ports: {ports or 'top-100'})"
        )

        if opts.get("raw_xml"):
            findings = self.parse_xml_output(str(opts["raw_xml"]), default_host=host)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "xml_import", "count": len(findings)},
            )

        if self.binary_available("nmap") and not opts.get("simulate"):
            cmd = ["nmap", "-Pn", "-sV", "--version-intensity", "5", "--open", "-oX", "-"]
            if ports:
                cmd.extend(["-p", ports])
            else:
                cmd.extend(["--top-ports", "100"])
            cmd.append(host)
            try:
                await self.emit_log(log, f"[Nmap] Executing LIVE scan: {' '.join(cmd)}")
                rc, stdout_text, stderr_text = await self.run_subprocess(
                    cmd, timeout=240, log=log
                )
                if rc == 0 and "<nmaprun" in stdout_text:
                    findings = self.parse_xml_output(stdout_text, default_host=host)
                    await self.emit_log(
                        log,
                        f"[Nmap] LIVE scan finished: discovered {len(findings)} open service(s) on '{host}'.",
                    )
                    if not findings:
                        await self.emit_log(
                            log,
                            f"[Nmap] Note: 0 open ports detected on '{host}'. Verify target VM is powered on and reachable from Docker.",
                        )
                    return AdapterExecutionResult(
                        scanner=self.scanner_name,
                        findings=findings,
                        raw_output_summary={"mode": "cli_live", "count": len(findings)},
                    )
                await self.emit_log(
                    log, f"[Nmap] Live scan exited with rc={rc}: {stderr_text.strip()[:200]}"
                )
            except Exception as exc:
                await self.emit_log(log, f"[Nmap] Live scan error ({exc})")

        if self.allow_simulated_fallback(opts):
            sample_xml = self.build_sample_xml(host, ports=ports)
            findings = self.parse_xml_output(sample_xml, default_host=host)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        await self.emit_log(
            log,
            "[Nmap] Live scan did not complete or nmap binary unavailable (0 fake findings emitted).",
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=[],
            raw_output_summary={"mode": "unavailable", "count": 0},
        )
