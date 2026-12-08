from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from adapters.base import (
    AdapterExecutionResult,
    DiscoveredAssetRecord,
    LogCallback,
    NormalizedFinding,
    ScannerAdapter,
)
from app.core.scope_guard import ScopeGuard


class SubfinderHttpxAdapter(ScannerAdapter):
    """
    Subfinder + httpx External Attack Surface Management (EASM) Adapter (T3.3 / US-7):
    - Uses `subfinder` + `httpx` CLI binaries if installed, OR performs 100% REAL live passive
      subdomain discovery via public Certificate Transparency logs (`crt.sh`) + live HTTP probing
      via `httpx.AsyncClient`!
    - Cleanly skips bare IP addresses (since IPs do not have subdomains).
    """

    scanner_name = "subfinder"

    @classmethod
    def parse_httpx_jsonl(
        cls, jsonl_text: str, root_domain: str = ""
    ) -> tuple[List[NormalizedFinding], List[DiscoveredAssetRecord]]:
        findings: List[NormalizedFinding] = []
        discovered_assets: List[DiscoveredAssetRecord] = []

        if not jsonl_text or not jsonl_text.strip():
            return findings, discovered_assets

        seen_urls: set[str] = set()
        for raw_line in jsonl_text.strip().splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = (item.get("url") or "").strip()
            host = (item.get("host") or item.get("input") or root_domain).strip()
            if not url and host:
                url = f"https://{host}"
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)

            parsed = urlparse(url)
            hostname = (parsed.hostname or host).lower()
            port_str = str(item.get("port") or parsed.port or (443 if parsed.scheme == "https" else 80))
            status_code = item.get("status_code") or item.get("status-code") or 200
            title = (item.get("title") or "Live Web Endpoint").strip()
            tech = item.get("tech") or item.get("technologies") or []
            if isinstance(tech, str):
                tech = [tech]
            webserver = (item.get("webserver") or "").strip()

            asset_slug = hostname.replace(".", "-")
            discovered_assets.append(
                DiscoveredAssetRecord(
                    name=f"easm-{asset_slug}-{port_str}",
                    asset_type="web_url",
                    target=url,
                    ports=port_str,
                    metadata={
                        "parent_domain": root_domain,
                        "hostname": hostname,
                        "status_code": status_code,
                        "title": title,
                        "tech": tech,
                        "webserver": webserver,
                    },
                )
            )

            tech_summary = ", ".join(str(t) for t in tech) if tech else "None detected"
            findings.append(
                NormalizedFinding(
                    scanner=cls.scanner_name,
                    template_or_oid=f"easm-live-endpoint:{hostname}",
                    title=f"Discovered Live Subdomain Endpoint: {hostname} ({status_code})",
                    description=(
                        f"EASM discovery identified a live HTTP/S service at {url} "
                        f"(Title: '{title}', Server: '{webserver or 'unknown'}', Tech: {tech_summary})."
                    ),
                    remediation=(
                        "Verify that this external endpoint is intended to be publicly exposed, "
                        "enforces TLS & authentication, and is covered by active DAST/Nuclei scans."
                    ),
                    severity="Info",
                    cvss_score=0.5,
                    cves=[],
                    qod=100,
                    location=url,
                    port=f"{port_str}/tcp",
                    raw_evidence=item,
                )
            )

        return findings, discovered_assets

    @classmethod
    async def _discover_live_crtsh(
        cls, root_domain: str, log: Optional[LogCallback] = None
    ) -> str:
        """Query public Certificate Transparency logs (crt.sh) and probe live HTTP endpoints."""
        discovered_hosts: set[str] = {root_domain}
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True, verify=False) as client:
            try:
                await cls.emit_log(
                    log, f"[Subfinder+httpx] Querying Certificate Transparency (crt.sh) for '*.{root_domain}'"
                )
                r = await client.get(
                    "https://crt.sh/",
                    params={"q": f"%.{root_domain}", "output": "json"},
                    headers={"User-Agent": "CTEM-EASM/2.0"},
                )
                if r.status_code == 200:
                    data = r.json()
                    for entry in data[:100]:
                        name_val = str(entry.get("name_value") or "")
                        for line in name_val.splitlines():
                            cand = line.strip().lower().lstrip("*.")
                            if (
                                cand
                                and (cand == root_domain or cand.endswith(f".{root_domain}"))
                                and re.match(r"^[a-z0-9.-]+$", cand)
                            ):
                                discovered_hosts.add(cand)
            except Exception as exc:
                await cls.emit_log(
                    log, f"[Subfinder+httpx] crt.sh lookup note ({exc}); probing root domain '{root_domain}'."
                )

            live_lines: List[str] = []
            for host in sorted(discovered_hosts)[:15]:
                for scheme in ("https", "http"):
                    probe_url = f"{scheme}://{host}"
                    try:
                        resp = await client.get(probe_url, timeout=6.0)
                        title_match = re.search(
                            r"<title[^>]*>(.*?)</title>",
                            resp.text[:4096],
                            re.IGNORECASE | re.DOTALL,
                        )
                        page_title = (
                            re.sub(r"\s+", " ", title_match.group(1)).strip()[:120]
                            if title_match
                            else "Live Web Endpoint"
                        )
                        server_hdr = resp.headers.get("server", "")
                        powered_hdr = resp.headers.get("x-powered-by", "")
                        tech_list = [t for t in (server_hdr, powered_hdr) if t]
                        live_lines.append(
                            json.dumps(
                                {
                                    "url": str(resp.url).rstrip("/"),
                                    "input": host,
                                    "status_code": resp.status_code,
                                    "title": page_title,
                                    "webserver": server_hdr,
                                    "tech": tech_list,
                                    "port": 443 if str(resp.url).startswith("https://") else 80,
                                }
                            )
                        )
                        break
                    except Exception:
                        continue
            return "\n".join(live_lines)

    @classmethod
    def build_sample_jsonl(cls, root_domain: str) -> str:
        clean_domain = ScopeGuard.extract_host_or_network(root_domain) or root_domain.strip()
        records = [
            {
                "url": f"https://api.{clean_domain}",
                "input": f"api.{clean_domain}",
                "status_code": 200,
                "title": "Core API Gateway",
                "webserver": "nginx/1.24.0",
                "tech": ["Nginx", "FastAPI", "OpenAPI"],
                "port": 443,
            },
            {
                "url": f"https://staging-portal.{clean_domain}",
                "input": f"staging-portal.{clean_domain}",
                "status_code": 200,
                "title": "Staging Admin Portal",
                "webserver": "envoy",
                "tech": ["React", "Envoy"],
                "port": 443,
            },
        ]
        return "\n".join(json.dumps(r) for r in records)

    async def run(
        self,
        target: str,
        *,
        asset_type: str = "domain",
        ports: Optional[str] = None,
        log: Optional[LogCallback] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AdapterExecutionResult:
        opts = options or {}
        root_domain = ScopeGuard.extract_host_or_network(target) or target.strip()

        if opts.get("raw_jsonl"):
            findings, discovered = self.parse_httpx_jsonl(
                str(opts["raw_jsonl"]), root_domain=root_domain
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                discovered_assets=discovered,
                raw_output_summary={"mode": "jsonl_import", "discovered_assets": len(discovered)},
            )

        if opts.get("simulate"):
            sample_jsonl = self.build_sample_jsonl(root_domain)
            findings, discovered = self.parse_httpx_jsonl(sample_jsonl, root_domain=root_domain)
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                discovered_assets=discovered,
                raw_output_summary={"mode": "simulated", "discovered_assets": len(discovered)},
            )

        # Skip IP addresses / CIDRs / container images / git repos
        try:
            ipaddress.ip_network(root_domain, strict=False)
            await self.emit_log(
                log,
                f"[Subfinder+httpx] Skipped: '{root_domain}' is an IP address (subdomain discovery requires a domain name).",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                discovered_assets=[],
                raw_output_summary={"mode": "skipped_ip_target", "discovered_assets": 0},
            )
        except ValueError:
            pass

        if asset_type in ("container_image", "git_repo"):
            await self.emit_log(
                log,
                f"[Subfinder+httpx] Skipped: EASM subdomain discovery applies to domains/URLs (not '{asset_type}').",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=[],
                discovered_assets=[],
                raw_output_summary={"mode": "skipped_incompatible_asset_type", "discovered_assets": 0},
            )

        await self.emit_log(
            log, f"[Subfinder+httpx] Starting LIVE EASM discovery for '{root_domain}'"
        )

        if self.binary_available("subfinder") and self.binary_available("httpx"):
            try:
                _, sub_out, _ = await self.run_subprocess(
                    ["subfinder", "-d", root_domain, "-silent"], timeout=120, log=log
                )
                subdomains = [s.strip() for s in sub_out.splitlines() if s.strip()] or [root_domain]
                proc = await self.run_subprocess(
                    ["httpx", "-silent", "-jsonl", "-title", "-tech-detect", "-status-code", "-u", ",".join(subdomains[:50])],
                    timeout=180,
                    log=log,
                )
                findings, discovered = self.parse_httpx_jsonl(proc[1], root_domain=root_domain)
                return AdapterExecutionResult(
                    scanner=self.scanner_name,
                    findings=findings,
                    discovered_assets=discovered,
                    raw_output_summary={"mode": "cli_live", "discovered_assets": len(discovered)},
                )
            except Exception as exc:
                await self.emit_log(log, f"[Subfinder+httpx] CLI note ({exc}); switching to live CT-log discovery.")

        live_jsonl = await self._discover_live_crtsh(root_domain, log=log)
        findings, discovered = self.parse_httpx_jsonl(live_jsonl, root_domain=root_domain)
        await self.emit_log(
            log,
            f"[Subfinder+httpx] LIVE EASM scan completed: {len(discovered)} real live endpoint(s) discovered for '{root_domain}'.",
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=findings,
            discovered_assets=discovered,
            raw_output_summary={"mode": "live_crtsh_http", "discovered_assets": len(discovered)},
        )
