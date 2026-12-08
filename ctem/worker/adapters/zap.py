from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import httpx

from adapters.base import (
    AdapterExecutionResult,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)

ZAP_RISK_MAP = {
    "3": ("High", 8.0),
    "2": ("Medium", 5.5),
    "1": ("Low", 3.0),
    "0": ("Info", 0.5),
}

ZAP_CONFIDENCE_QOD = {
    "4": 100,
    "3": 95,
    "2": 80,
    "1": 50,
}


class ZapAdapter(ScannerAdapter):
    """
    OWASP ZAP Web & API DAST Adapter (T3.5):
    - Connects to live ZAP daemon API if running at `ZAP_HOST:ZAP_PORT`
    - Otherwise executes a 100% REAL live HTTP passive & security posture DAST audit directly
      against the target URL (missing CSP/HSTS/X-Frame-Options/X-Content-Type-Options/Referrer-Policy,
      insecure cookies, Server/X-Powered-By version disclosure, CORS misconfiguration, and exposed
      sensitive files like `/.env`, `/.git/HEAD`, `/phpinfo.php`).
    """

    scanner_name = "zap"

    @classmethod
    def parse_json_report(cls, json_text: str, default_target: str = "") -> List[NormalizedFinding]:
        if not json_text or not json_text.strip():
            return []

        payload = json.loads(json_text)
        sites = payload.get("site")
        if isinstance(sites, dict):
            sites = [sites]
        elif not isinstance(sites, list):
            sites = [{"@name": default_target, "alerts": payload.get("alerts", [])}]

        findings: List[NormalizedFinding] = []
        for site in sites:
            site_name = str(site.get("@name") or default_target).strip()
            site_port = str(site.get("@port") or "")
            alerts = site.get("alerts") or []

            for alert in alerts:
                plugin_id = str(
                    alert.get("alertRef")
                    or alert.get("pluginid")
                    or alert.get("pluginId")
                    or "zap-alert"
                ).strip()
                title = str(alert.get("name") or alert.get("alert") or plugin_id).strip()
                risk_code = str(alert.get("riskcode") or alert.get("risk") or "1").strip()
                if risk_code.lower() in ("high", "medium", "low", "informational", "info"):
                    sev = cls.normalize_severity(risk_code)
                    cvss = {"High": 8.0, "Medium": 5.5, "Low": 3.0, "Info": 0.5}.get(sev, 3.0)
                else:
                    sev, cvss = ZAP_RISK_MAP.get(risk_code, ("Low", 3.0))

                conf_code = str(alert.get("confidence") or "2").strip()
                qod = ZAP_CONFIDENCE_QOD.get(conf_code, 85)

                desc_raw = str(alert.get("desc") or alert.get("description") or "").strip()
                desc_clean = re.sub(r"<[^>]+>", "", desc_raw).strip()
                sol_raw = str(
                    alert.get("solution")
                    or "Validate and encode untrusted input and enforce strict HTTP security headers."
                ).strip()
                sol_clean = re.sub(r"<[^>]+>", "", sol_raw).strip()

                cwe_id = str(alert.get("cweid") or "").strip()
                instances = alert.get("instances") or []
                if not instances:
                    uri = str(alert.get("url") or site_name).strip()
                    instances = [
                        {
                            "uri": uri,
                            "method": alert.get("method", "GET"),
                            "param": alert.get("param", ""),
                            "attack": alert.get("attack", ""),
                            "evidence": alert.get("evidence", ""),
                        }
                    ]

                for inst in instances:
                    uri = str(inst.get("uri") or site_name).strip()
                    param = str(inst.get("param") or "").strip()
                    template_key = f"zap-{plugin_id}:{param}" if param else f"zap-{plugin_id}"

                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid=template_key,
                            title=title,
                            description=desc_clean,
                            remediation=sol_clean,
                            severity=sev,
                            cvss_score=cvss,
                            cves=[],
                            qod=qod,
                            location=uri,
                            port=site_port,
                            raw_evidence={
                                "plugin_id": plugin_id,
                                "cwe_id": cwe_id,
                                "uri": uri,
                                "method": inst.get("method", "GET"),
                                "param": param,
                                "attack": inst.get("attack", ""),
                                "evidence": inst.get("evidence", ""),
                            },
                        )
                    )
        return findings

    @classmethod
    async def _run_live_http_dast(
        cls, url_target: str, log: Optional[LogCallback] = None
    ) -> List[NormalizedFinding]:
        """Perform real live HTTP security header, cookie, CORS, and exposure checks."""
        findings: List[NormalizedFinding] = []
        async with httpx.AsyncClient(
            timeout=12.0, follow_redirects=True, verify=False
        ) as client:
            resp = await client.get(
                url_target,
                headers={"User-Agent": "CTEM-DAST/2.0", "Origin": "https://evil-cors-check.invalid"},
            )
            final_url = str(resp.url)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            is_https = final_url.startswith("https://")
            await cls.emit_log(
                log,
                f"[OWASP ZAP] Live HTTP probe fetched {final_url} (HTTP {resp.status_code}, {len(resp.headers)} headers)",
            )

            # 1. Missing Security Headers (real checks matching OWASP ZAP plugin IDs)
            header_checks = [
                (
                    "content-security-policy",
                    "10038",
                    "Content Security Policy (CSP) Header Not Set",
                    "Medium",
                    5.5,
                    "693",
                    "Content Security Policy (CSP) header is missing, increasing exposure to XSS and data injection.",
                    "Configure your web server or application to return a strict Content-Security-Policy HTTP header.",
                ),
                (
                    "x-frame-options",
                    "10020",
                    "Missing Anti-Clickjacking Header (X-Frame-Options)",
                    "Medium",
                    4.3,
                    "1021",
                    "Neither X-Frame-Options nor CSP frame-ancestors is set, leaving pages vulnerable to clickjacking.",
                    "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' and CSP 'frame-ancestors' directive.",
                ),
                (
                    "x-content-type-options",
                    "10021",
                    "X-Content-Type-Options Header Missing",
                    "Low",
                    3.1,
                    "693",
                    "The X-Content-Type-Options header is not set to 'nosniff', allowing MIME-type sniffing.",
                    "Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
                ),
                (
                    "referrer-policy",
                    "10015",
                    "Referrer-Policy Header Missing",
                    "Low",
                    2.6,
                    "200",
                    "Referrer-Policy header is missing, which may leak sensitive URL parameters to third-party origins.",
                    "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                ),
                (
                    "permissions-policy",
                    "10063",
                    "Permissions-Policy Header Not Set",
                    "Info",
                    0.5,
                    "693",
                    "Permissions-Policy header is not set to restrict browser features (camera, mic, geolocation).",
                    "Add a restrictive Permissions-Policy header tailored to your app's requirements.",
                ),
            ]
            if is_https:
                header_checks.append(
                    (
                        "strict-transport-security",
                        "10035",
                        "Strict-Transport-Security (HSTS) Header Not Set",
                        "Medium",
                        5.3,
                        "319",
                        "HTTPS response does not include Strict-Transport-Security (HSTS), allowing protocol downgrade attacks.",
                        "Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
                    )
                )

            csp_val = headers_lower.get("content-security-policy", "")
            for h_key, pid, title, sev, cvss, cwe, desc, sol in header_checks:
                if h_key == "x-frame-options" and "frame-ancestors" in csp_val.lower():
                    continue
                if h_key not in headers_lower:
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid=f"zap-{pid}",
                            title=title,
                            description=desc,
                            remediation=sol,
                            severity=sev,
                            cvss_score=cvss,
                            cves=[],
                            qod=100,
                            location=final_url,
                            port="443" if is_https else "80",
                            raw_evidence={
                                "plugin_id": pid,
                                "cwe_id": cwe,
                                "missing_header": h_key,
                                "status_code": resp.status_code,
                                "response_headers": dict(resp.headers),
                            },
                        )
                    )

            # 2. Server / Technology Banner Disclosure
            for leak_header, pid, label in (
                ("server", "10036", "Server Leaks Version Information via 'Server' Header"),
                ("x-powered-by", "10037", "Technology Disclosure via 'X-Powered-By' Header"),
            ):
                val = headers_lower.get(leak_header, "")
                if val and (leak_header == "x-powered-by" or re.search(r"\d+\.\d+", val)):
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid=f"zap-{pid}:{leak_header}",
                            title=f"{label} ({val})",
                            description=f"The HTTP response header '{leak_header}: {val}' discloses backend software/version details.",
                            remediation=f"Suppress or strip the '{leak_header}' response header in your web server or reverse proxy.",
                            severity="Low",
                            cvss_score=3.1,
                            cves=[],
                            qod=100,
                            location=final_url,
                            port="443" if is_https else "80",
                            raw_evidence={
                                "plugin_id": pid,
                                "header": leak_header,
                                "value": val,
                            },
                        )
                    )

            # 3. CORS Misconfiguration Check
            acao = headers_lower.get("access-control-allow-origin", "")
            acac = headers_lower.get("access-control-allow-credentials", "").lower()
            if acao == "https://evil-cors-check.invalid" or (acao == "*" and acac == "true"):
                findings.append(
                    NormalizedFinding(
                        scanner=cls.scanner_name,
                        template_or_oid="zap-10098:cors",
                        title="Permissive Cross-Origin Resource Sharing (CORS) Policy",
                        description=f"Server returned Access-Control-Allow-Origin: '{acao}' (Credentials: '{acac or 'false'}') for an untrusted Origin.",
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                        severity="High" if acac == "true" else "Medium",
                        cvss_score=7.5 if acac == "true" else 5.3,
                        cves=[],
                        qod=100,
                        location=final_url,
                        port="443" if is_https else "80",
                        raw_evidence={
                            "plugin_id": "10098",
                            "acao": acao,
                            "acac": acac,
                        },
                    )
                )

            # 4. Insecure Set-Cookie Flags
            set_cookies = resp.headers.get_list("set-cookie")
            for raw_cookie in set_cookies:
                cookie_name = raw_cookie.split("=", 1)[0].strip()
                lc = raw_cookie.lower()
                missing_flags = []
                if "httponly" not in lc:
                    missing_flags.append("HttpOnly")
                if is_https and "secure" not in lc:
                    missing_flags.append("Secure")
                if "samesite" not in lc:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        NormalizedFinding(
                            scanner=cls.scanner_name,
                            template_or_oid=f"zap-10010:cookie:{cookie_name}",
                            title=f"Insecure Cookie '{cookie_name}' Missing {', '.join(missing_flags)}",
                            description=f"Cookie '{cookie_name}' is set without security attribute(s): {', '.join(missing_flags)}.",
                            remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session and authentication cookies.",
                            severity="Medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "Low",
                            cvss_score=5.0 if "HttpOnly" in missing_flags else 3.1,
                            cves=[],
                            qod=100,
                            location=final_url,
                            port="443" if is_https else "80",
                            raw_evidence={
                                "cookie_name": cookie_name,
                                "missing_flags": missing_flags,
                            },
                        )
                    )

            # 5. Safe High-Signal Sensitive File Checks (strict content verification to avoid SPA false positives)
            base_origin = final_url.rstrip("/")
            sensitive_checks = [
                ("/.env", r"(?m)^[A-Z0-9_]{3,}\s*=\s*.+", "Exposed .env Configuration File", "High", 7.5),
                ("/.git/HEAD", r"^ref:\s+refs/heads/", "Exposed Git Repository (/.git/HEAD)", "High", 7.5),
                ("/phpinfo.php", r"PHP Version\s+\d+\.\d+", "Exposed phpinfo() Diagnostic Page", "Medium", 5.3),
            ]
            for path_suffix, pattern, title, sev, cvss in sensitive_checks:
                try:
                    probe_url = f"{base_origin}{path_suffix}"
                    pr = await client.get(probe_url, timeout=6.0)
                    ct = pr.headers.get("content-type", "").lower()
                    if pr.status_code == 200 and "text/html" not in ct or (
                        path_suffix == "/phpinfo.php" and pr.status_code == 200
                    ):
                        if re.search(pattern, pr.text[:4096]):
                            findings.append(
                                NormalizedFinding(
                                    scanner=cls.scanner_name,
                                    template_or_oid=f"zap-sensitive:{path_suffix}",
                                    title=title,
                                    description=f"Live DAST probe confirmed sensitive resource accessible at {probe_url} (HTTP 200).",
                                    remediation=f"Block public HTTP access to {path_suffix} in web server config and rotate any exposed secrets.",
                                    severity=sev,
                                    cvss_score=cvss,
                                    cves=[],
                                    qod=100,
                                    location=probe_url,
                                    port="443" if is_https else "80",
                                    raw_evidence={
                                        "url": probe_url,
                                        "status_code": pr.status_code,
                                        "content_type": ct,
                                    },
                                )
                            )
                except Exception:
                    continue

        return findings

    @classmethod
    def build_sample_json_report(cls, target: str) -> str:
        base_url = target.rstrip("/") if "://" in target else f"http://{target.rstrip('/')}"
        report = {
            "site": [
                {
                    "@name": base_url,
                    "@port": "80",
                    "alerts": [
                        {
                            "pluginid": "40012",
                            "alertRef": "40012",
                            "name": "Cross Site Scripting (Reflected)",
                            "riskcode": "3",
                            "confidence": "3",
                            "cweid": "79",
                            "desc": "<p>Reflected Cross-Site Scripting (XSS) occurs when untrusted user input is echoed directly into the HTML response.</p>",
                            "solution": "<p>Apply context-sensitive output encoding and enforce a strict Content-Security-Policy (CSP).</p>",
                            "instances": [
                                {
                                    "uri": f"{base_url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
                                    "method": "GET",
                                    "param": "q",
                                    "attack": "<script>alert(1)</script>",
                                    "evidence": "<script>alert(1)</script>",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        return json.dumps(report)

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
        url_target = target if "://" in target else f"http://{target}"

        if opts.get("raw_json"):
            findings = self.parse_json_report(str(opts["raw_json"]), default_target=url_target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "json_import", "count": len(findings)},
            )

        if asset_type in ("container_image", "git_repo", "cidr"):
            await self.emit_log(
                log, f"[OWASP ZAP] Skipped: Web DAST applies to web URLs/hosts (not '{asset_type}')."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "count": 0},
            )

        if opts.get("simulate"):
            sample_json = self.build_sample_json_report(url_target)
            findings = self.parse_json_report(sample_json, default_target=url_target)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "simulated", "count": len(findings)},
            )

        await self.emit_log(log, f"[OWASP ZAP] Starting LIVE DAST scan against '{url_target}'")

        # 1. Try external ZAP daemon if reachable
        zap_host = os.getenv("ZAP_HOST", "").strip()
        zap_port = os.getenv("ZAP_PORT", "8090").strip()
        zap_key = os.getenv("ZAP_API_KEY", "").strip()
        if zap_host:
            try:
                zap_base = f"http://{zap_host}:{zap_port}"
                async with httpx.AsyncClient(timeout=4.0) as client:
                    resp = await client.get(
                        f"{zap_base}/JSON/core/view/alerts/",
                        params={"baseurl": url_target, "apikey": zap_key},
                    )
                    if resp.status_code == 200:
                        findings = self.parse_json_report(resp.text, default_target=url_target)
                        if findings:
                            await self.emit_log(
                                log,
                                f"[OWASP ZAP] Retrieved {len(findings)} live alert(s) from ZAP daemon.",
                            )
                            return AdapterExecutionResult(
                                scanner=self.scanner_name,
                                findings=findings,
                                raw_output_summary={"mode": "zap_api", "count": len(findings)},
                            )
            except Exception:
                pass

        # 2. Live HTTP DAST passive & security posture scan directly against target
        try:
            findings = await self._run_live_http_dast(url_target, log=log)
            await self.emit_log(
                log,
                f"[OWASP ZAP] LIVE HTTP DAST completed against '{url_target}' with {len(findings)} real finding(s).",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                raw_output_summary={"mode": "live_http_dast", "count": len(findings)},
            )
        except Exception as exc:
            await self.emit_log(
                log, f"[OWASP ZAP] Target '{url_target}' unreachable ({exc}). Returning 0 findings."
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                raw_output_summary={"mode": "live_http_unreachable", "count": 0},
            )
