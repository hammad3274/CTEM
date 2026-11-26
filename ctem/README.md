# CTEM Platform (v2) — Portable Continuous Threat Exposure Management

A portable, client-ready **Continuous Threat Exposure Management (CTEM)** platform built from the ground up with its own executive UI, UUID-anchored dynamic asset registry, local threat-intelligence prioritization (**FIRST EPSS + CISA KEV**), human validation workbench, closed-loop ticketing (**GitHub Issues & Jira**), and 9 security scanner integrations (**OpenVAS**, **Nuclei**, **Trivy**, **Nmap**, **Subfinder + httpx**, **OWASP ZAP**, **Semgrep**, **Gitleaks**, and **testssl.sh**).

---

## Repository Layout

```text
ctem/
├── .env.example                    # Parameterized ports, DB/Redis URLs, GMP & GitHub/Jira tokens
├── docker-compose.yml              # Core 4GB stack + optional `--profile openvas` (8GB+)
├── api/                            # FastAPI + Async SQLAlchemy 2.0 + Alembic (managed with `uv`)
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic/                    # Database migrations (`0001_initial_ctem_schema.py`)
│   ├── app/                        # Core ScopeGuard, RiskEngine, IntelSync, TicketService, Routers
│   └── tests/                      # Phase 1–6 automated verification suite
├── worker/                         # Celery Worker & Beat + Unified Normalizer + 9 Scanner Adapters (`uv`)
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── celery_app.py
│   ├── normalizer.py               # IP/port-resilient deduplication & Fixed/Reopened reconciliation
│   └── adapters/                   # openvas, subfinder_httpx, nmap, nuclei, zap, trivy, semgrep, gitleaks, testssl
├── ui/                             # Custom React 18 + TypeScript + Vite + Tailwind CSS Frontend
│   ├── Dockerfile
│   ├── nginx.conf.template
│   └── src/                        # Dashboard, Assets & Scope, Risk Queue, Validation, Tickets & Audit
├── docs/
│   └── architecture-and-pitch.md   # Operations runbook & 5-minute live client pitch walkthrough
└── .specify/                       # Spec-Driven Development governance & artifacts
    ├── memory/constitution.md
    └── specs/001-ctem-platform/    # spec.md, plan.md, data-model.md, tasks.md, implement.md
```

---

## Quick Start

### 1. Run via Docker Compose (4 GB Core Profile)
```bash
cp .env.example .env
docker compose up -d --build
```
- **Custom Web UI:** `http://localhost:3000` (or `${UI_PORT}`)
- **FastAPI & OpenAPI Docs:** `http://localhost:8000/docs` (or `${API_PORT}`)
- **Default Bootstrap Admin:** `admin@ctem.local` / `ChangeMeAdmin123!` (configurable in `.env`)

### 2. Enable Optional OpenVAS / Greenbone Profile (8 GB+ Hosts)
```bash
OPENVAS_ENABLED=true docker compose --profile openvas up -d --build
```

### 3. Local Python Development & Automated Tests (`uv`)
```bash
cd api
uv sync --dev
uv run pytest -v
```
