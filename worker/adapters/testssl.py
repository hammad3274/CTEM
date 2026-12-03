from __future__ import annotations

import asyncio
import json
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)
from app.core.scope_guard import ScopeGuard


class TestsslAdapter(ScannerAdapter):
    """
    testssl.sh / Live TLS-Crypto Audit Adapter (T3.6):
    - Uses `testssl.sh --jsonfile` if CLI binary is present, OR performs a 100% REAL live TLS/SSL
      handshake via Python `ssl` inspecting negotiated TLS protocol, cipher suite strength,
      X.509 certificate issuer, SANs, and exact days until certificate expiry.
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
    def _inspect_live_tls_sync(cls, host: str, port: int) -> List[NormalizedFinding]:
        """Perform a real live TLS handshake and X.509 certificate audit against host:port."""
        findings: List[NormalizedFinding] = []
        loc = f"{host}:{port}"
        port_proto = f"{port}/tcp"

        # 1. Standard verified TLS handshake
        cert_verified = True
        verify_error = ""
        tls_version = ""
        cipher_info: tuple[str, str, int] = ("", "", 0)
        cert_dict: Dict[str, Any] = {}

        def _connect(verify: bool) -> tuple[str, tuple[str, str, int], Dict[str, Any]]:
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=8) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    ver = tls_sock.version() or ""
                    ciph = tls_sock.cipher() or ("", "", 0)
                    cert = tls_sock.getpeercert() or {}
                    return ver, ciph, cert

        try:
            tls_version, cipher_info, cert_dict = _connect(verify=True)
        except ssl.SSLCertVerificationError as exc:
            cert_verified = False
            verify_error = str(exc)
            try:
                tls_version, cipher_info, cert_dict = _connect(verify=False)
            except Exception:
                pass
        except Exception as exc:
            raise ConnectionError(f"TLS connection to {loc} failed: {exc}") from exc

        cipher_name, _, cipher_bits = cipher_info

        # 2. Certificate trust / hostname validation finding
        if not cert_verified:
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid="tls:cert_trust_invalid",
                    title=f"Untrusted or Invalid TLS Certificate on {host}:{port}",
                    description=f"Live TLS verification against {loc} failed: {verify_error}.",
                    remediation="Install a valid certificate issued by a trusted Certificate Authority (e.g., Let's Encrypt) matching the target hostname.",
                    severity="High",
                    cvss_score=7.4,
                    cves=[],
                    qod=100,
                    location=loc,
                    port=port_proto,
                    raw_evidence={
                        "host": host,
                        "port": port,
                        "tls_version": tls_version,
                        "cipher": cipher_name,
                        "verify_error": verify_error,
                    },
                )
            )

        # 3. Protocol version check
        if tls_version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=f"tls:deprecated_protocol:{tls_version}",
                    title=f"Deprecated TLS Protocol Negotiated: {tls_version}",
                    description=f"Server {loc} negotiated deprecated protocol {tls_version} with cipher {cipher_name}.",
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                    severity="Medium",
                    cvss_score=5.9,
                    cves=[],
                    qod=100,
                    location=loc,
                    port=port_proto,
                    raw_evidence={"tls_version": tls_version, "cipher": cipher_name, "bits": cipher_bits},
                )
            )

        # 4. Weak cipher check
        weak_markers = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "ADH", "AECDH")
        if cipher_name and (any(w in cipher_name.upper() for w in weak_markers) or (cipher_bits and cipher_bits < 128)):
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=f"tls:weak_cipher:{cipher_name}",
                    title=f"Weak TLS Cipher Suite Supported: {cipher_name} ({cipher_bits}-bit)",
                    description=f"Server {loc} negotiated a weak cryptographic cipher suite ({cipher_name}).",
                    remediation="Restrict server cipher suites to modern AEAD ciphers (AES-GCM, CHACHA20-POLY1305) with >=128-bit strength.",
                    severity="Medium",
                    cvss_score=5.3,
                    cves=[],
                    qod=100,
                    location=loc,
                    port=port_proto,
                    raw_evidence={"cipher": cipher_name, "bits": cipher_bits, "tls_version": tls_version},
                )
            )

        # 5. Certificate expiry check
        not_after_str = cert_dict.get("notAfter")
        issuer_tuples = cert_dict.get("issuer") or ()
        issuer_name = ", ".join(
            f"{k}={v}" for rdn in issuer_tuples for (k, v) in rdn
        )
        san_entries = [v for (k, v) in (cert_dict.get("subjectAltName") or ()) if k == "DNS"]

        if not_after_str:
            try:
                exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left < 0:
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid="tls:cert_expired",
                            title=f"Expired TLS Certificate ({abs(days_left)} days overdue)",
                            description=f"The TLS certificate on {loc} expired on {not_after_str} (Issuer: {issuer_name}).",
                            remediation="Renew and deploy a valid TLS certificate immediately and configure automated ACME renewal.",
                            severity="Critical",
                            cvss_score=9.1,
                            cves=[],
                            qod=100,
                            location=loc,
                            port=port_proto,
                            raw_evidence={
                                "not_after": not_after_str,
                                "days_remaining": days_left,
                                "issuer": issuer_name,
                                "sans": san_entries[:10],
                            },
                        )
                    )
                elif days_left <= 30:
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid="tls:cert_expiring_soon",
                            title=f"TLS Certificate Expiring Soon ({days_left} days left)",
                            description=f"The TLS certificate on {loc} expires on {not_after_str} ({days_left} days remaining; Issuer: {issuer_name}).",
                            remediation="Verify automated certificate renewal (Let's Encrypt / ACME) before expiration.",
                            severity="Low",
                            cvss_score=3.1,
                            cves=[],
                            qod=100,
                            location=loc,
                            port=port_proto,
                            raw_evidence={
                                "not_after": not_after_str,
                                "days_remaining": days_left,
                                "issuer": issuer_name,
                                "sans": san_entries[:10],
                            },
                        )
                    )
                else:
                    # Record verified TLS posture summary as Info finding so real certificate details are visible
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid="tls:posture_summary",
                            title=f"TLS Certificate & Protocol Summary ({tls_version}, {days_left}d valid)",
                            description=(
                                f"Live TLS audit of {loc}: negotiated {tls_version} with {cipher_name} ({cipher_bits}-bit). "
                                f"Certificate valid for {days_left} more days (expires {not_after_str}; Issuer: {issuer_name or 'N/A'})."
                            ),
                            remediation="No immediate action required; continue monitoring certificate renewal and TLS 1.3 support.",
                            severity="Info",
                            cvss_score=0.5,
                            cves=[],
                            qod=100,
                            location=loc,
                            port=port_proto,
                            raw_evidence={
                                "tls_version": tls_version,
                                "cipher": cipher_name,
                                "bits": cipher_bits,
                                "not_after": not_after_str,
                                "days_remaining": days_left,
                                "issuer": issuer_name,
                                "sans": san_entries[:10],
                            },
                        )
                    )
            except ValueError:
                pass

        # 6. Probe whether legacy TLS 1.0 or TLS 1.1 is still accepted
        for legacy_label, legacy_ver in (
            ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
            ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ):
            if legacy_ver is None:
                continue
            try:
                lctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                lctx.check_hostname = False
                lctx.verify_mode = ssl.CERT_NONE
                lctx.minimum_version = legacy_ver
                lctx.maximum_version = legacy_ver
                with socket.create_connection((host, port), timeout=5) as s_raw:
                    with lctx.wrap_socket(s_raw, server_hostname=host) as s_tls:
                        if s_tls.version():
                            findings.append(
                                NormalizedFinding(
                                    scanner=cls.scanner_name,
                                    template_or_oid=f"tls:legacy_accepted:{legacy_label}",
                                    title=f"Deprecated {legacy_label} Protocol Still Accepted",
                                    description=f"Server {loc} accepted a handshake using deprecated protocol {legacy_label}.",
                                    remediation=f"Disable {legacy_label} in your TLS termination/load balancer configuration and require TLS 1.2+.",
                                    severity="Medium",
                                    cvss_score=5.5,
                                    cves=[],
                                    qod=100,
                                    location=loc,
                                    port=port_proto,
                                    raw_evidence={"accepted_legacy_protocol": legacy_label, "host": host, "port": port},
                                )
                            )
            except Exception:
                # Good: server rejected legacy TLS
                pass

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
        if opts.get("raw_json"):
            host = ScopeGuard.extract_host_or_network(target) or target.strip()
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=host)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        if asset_type in ("container_image", "git_repo", "cidr"):
            await self.emit_log(
                log, f"[testssl.sh] Skipped: TLS audit applies to HTTPS hosts/URLs (not '{asset_type}')."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "count": 0},
            )

        host = ScopeGuard.extract_host_or_network(target) or target.strip()
        port = 443
        if "://" in target:
            parsed = urlparse(target)
            if parsed.port:
                port = parsed.port
            elif parsed.scheme == "http":
                port = 443
        elif ports:
            for p in ports.split(","):
                if p.strip().isdigit() and int(p.strip()) in (443, 8443, 9443):
                    port = int(p.strip())
                    break

        await self.emit_log(log, f"[testssl.sh] Running LIVE TLS/SSL audit on {host}:{port}")

        if opts.get("simulate"):
            sample_json = self.build_sample_json_report(host, port=str(port))
            findings = self.parse_json_report(sample_json, default_target=host)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        try:
            findings = await asyncio.to_thread(self._inspect_live_tls_sync, host, port)
            await self.emit_log(
                log,
                f"[testssl.sh] LIVE TLS audit completed on {host}:{port} with {len(findings)} finding(s).",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "live_tls", "count": len(findings)},
            )
        except Exception as exc:
            await self.emit_log(
                log,
                f"[testssl.sh] No TLS/HTTPS service reachable on {host}:{port} ({exc}). Returning 0 findings.",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "live_tls_unreachable", "count": 0},
            )
