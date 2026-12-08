from __future__ import annotations

from typing import Dict, Type

from adapters.base import (
    AdapterExecutionResult,
    DiscoveredAssetRecord,
    NormalizedFinding,
    ScannerAdapter,
)
from adapters.gitleaks import GitleaksAdapter
from adapters.nmap import NmapAdapter
from adapters.nuclei import NucleiAdapter
from adapters.openvas import OpenVASAdapter
from adapters.semgrep import SemgrepAdapter
from adapters.subfinder_httpx import SubfinderHttpxAdapter
from adapters.testssl import TestsslAdapter
from adapters.trivy import TrivyAdapter
from adapters.zap import ZapAdapter

ADAPTER_REGISTRY: Dict[str, Type[ScannerAdapter]] = {
    "openvas": OpenVASAdapter,
    "subfinder": SubfinderHttpxAdapter,
    "nmap": NmapAdapter,
    "nuclei": NucleiAdapter,
    "zap": ZapAdapter,
    "trivy": TrivyAdapter,
    "semgrep": SemgrepAdapter,
    "gitleaks": GitleaksAdapter,
    "testssl": TestsslAdapter,
}


def get_scanner_adapter(scanner_name: str) -> ScannerAdapter:
    norm = (scanner_name or "").strip().lower()
    adapter_cls = ADAPTER_REGISTRY.get(norm)
    if adapter_cls is None:
        supported = ", ".join(sorted(ADAPTER_REGISTRY.keys()))
        raise ValueError(f"Unsupported scanner '{scanner_name}'. Supported: {supported}")
    return adapter_cls()


__all__ = [
    "ADAPTER_REGISTRY",
    "AdapterExecutionResult",
    "DiscoveredAssetRecord",
    "GitleaksAdapter",
    "NmapAdapter",
    "NormalizedFinding",
    "NucleiAdapter",
    "OpenVASAdapter",
    "ScannerAdapter",
    "SemgrepAdapter",
    "SubfinderHttpxAdapter",
    "TestsslAdapter",
    "TrivyAdapter",
    "ZapAdapter",
    "get_scanner_adapter",
]
