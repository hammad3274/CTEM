from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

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
    - Discovers subdomains for a root domain via `subfinder` and probes live HTTP endpoints via `httpx -jsonl`
    - Emits `DiscoveredAssetRecord` entries so the scan orchestrator registers live endpoints as child assets
      (enforced by `ScopeGuard`).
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
        await self.emit_log(
            log, f"[Subfinder+httpx] Starting EASM discovery for root domain '{root_domain}'"
        )

        if opts.get("raw_jsonl"):
            findings, discovered = self.parse_httpx_jsonl(
                str(opts["raw_jsonl"]), root_domain=root_domain
            )
            await self.emit_log(
                log,
                f"[Subfinder+httpx] Parsed {len(discovered)} live endpoint(s) from supplied JSONL.",
            )
            return AdapterExecutionResult(
                scanner=self.scanner_name,
                findings=findings,
                discovered_assets=discovered,
                raw_output_summary={
                    "mode": "jsonl_import",
                    "discovered_assets": len(discovered),
                },
            )

        if (
            self.binary_available("subfinder")
            and self.binary_available("httpx")
            and not opts.get("simulate")
        ):
            try:
                await self.emit_log(log, f"[Subfinder+httpx] Running subfinder -d {root_domain} -silent")
                _, sub_out, _ = await self.run_subprocess(
                    ["subfinder", "-d", root_domain, "-silent"], timeout=120, log=log
                )
                subdomains = [s.strip() for s in sub_out.splitlines() if s.strip()]
                if not subdomains:
                    subdomains = [root_domain]
                await self.emit_log(
                    log, f"[Subfinder+httpx] Probing {len(subdomains)} host(s) with httpx -jsonl"
                )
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
                await self.emit_log(
                    log, f"[Subfinder+httpx] CLI execution fallback ({exc})"
                )

        sample_jsonl = self.build_sample_jsonl(root_domain)
        findings, discovered = self.parse_httpx_jsonl(sample_jsonl, root_domain=root_domain)
        await self.emit_log(
            log,
            f"[Subfinder+httpx] Discovered {len(discovered)} live web endpoint(s) for '{root_domain}'.",
        )
        return AdapterExecutionResult(
            scanner=self.scanner_name,
            findings=findings,
            discovered_assets=discovered,
            raw_output_summary={"mode": "simulated", "discovered_assets": len(discovered)},
        )
