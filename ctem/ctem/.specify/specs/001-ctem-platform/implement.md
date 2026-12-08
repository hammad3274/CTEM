# Implementation Guide: 001 — Portable CTEM Platform

> **Note:** In standard Spec Kit, `implement` is an execution command rather than a built-in `.md` file. This `implement.md` serves as the **implementation runbook, code blueprint, and progress tracker** bridging `tasks.md` to the actual codebase in `D:\ctem\`.

**References:**
- Constitution: `.specify/memory/constitution.md`
- Spec: `.specify/specs/001-ctem-platform/spec.md`
- Plan: `.specify/specs/001-ctem-platform/plan.md`
- Data Model: `.specify/specs/001-ctem-platform/data-model.md`
- Tasks: `.specify/specs/001-ctem-platform/tasks.md`

---

## 1. Target Codebase Layout (Generated During Implementation)

```text
D:\ctem\
├── .env.example
├── docker-compose.yml
├── api/
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/versions/
│   └── app/
│       ├── main.py                  # FastAPI entrypoint, CORS, WebSocket route
│       ├── core/
│       │   ├── config.py            # Env-var settings (zero hardcoded IPs/ports)
│       │   ├── security.py          # JWT auth + RBAC (admin, analyst, viewer)
│       │   └── scope_guard.py       # RFC1918 + scope_allowlist enforcement
│       ├── db/
│       │   ├── session.py           # Async SQLAlchemy engine
│       │   └── models.py            # ORM models from data-model.md
│       ├── services/
│       │   ├── risk_engine.py       # CVSS * EPSS * Business * KEV * QoD
│       │   ├── intel_sync.py        # Local EPSS + CISA KEV PostgreSQL cache
│       │   └── ticket_service.py    # GitHub Issues / Jira open + auto-close
│       └── routers/
│           ├── auth.py
│           ├── assets.py
│           ├── scope.py
│           ├── scans.py
│           ├── findings.py
│           └── dashboard.py
├── worker/
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── celery_app.py                # Worker + Beat scheduler
│   ├── normalizer.py                # Deduplication & Fixed/Reopened reconciliation
│   └── adapters/
│       ├── base.py                  # Abstract ScannerAdapter
│       ├── openvas.py               # python-gvm GMP target/task/XML parser
│       ├── subfinder_httpx.py       # EASM subdomain + live HTTP discovery
│       ├── nmap.py                  # Port/service discovery
│       ├── nuclei.py                # Web + network templates
│       ├── zap.py                   # OWASP ZAP DAST
│       ├── trivy.py                 # Container, IaC & filesystem secrets
│       ├── semgrep.py               # SAST
│       ├── gitleaks.py              # Git history secrets
│       └── testssl.py               # TLS/cipher/cert audit
└── ui/
    ├── Dockerfile
    ├── package.json
    ├── tailwind.config.js
    └── src/
        ├── pages/
        │   ├── Dashboard.tsx        # Executive KPIs & exposure trends
        │   ├── Assets.tsx           # Dynamic targets, Business Context, live logs
        │   ├── RiskQueue.tsx        # CVE-grouped prioritized queue
        │   ├── Validation.tsx       # Evidence viewer, Validate / False Positive
        │   └── TicketsAudit.tsx     # Linked tickets & audit trail
        └── components/
```

---

## 2. Core Implementation Patterns (Enforced by Constitution)

### A. Portable Docker Compose (`docker-compose.yml`)
- Core services (`postgres`, `redis`, `api`, `worker`, `ui`) start with `docker compose up -d` (fits within 4 GB RAM).
- Heavy OpenVAS/Greenbone services (`pg-gvm`, `redis-gvm`, `ospd-openvas`, `gvmd`, `notus-scanner`, feed containers) live under `profiles: ["openvas"]` so they start only with `docker compose --profile openvas up -d`.
- All ports use `${VAR:-default}` from `.env`.

### B. Scope Guard (`api/app/core/scope_guard.py`)
Every scan job must pass `ScopeGuard.verify(target)` before execution:
1. Strip scheme/port to extract host/IP/CIDR.
2. Allow if IP is loopback (`127.0.0.0/8`) or RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and `ALLOW_PRIVATE_LAB_SCANS=true`.
3. Otherwise query `scope_allowlist` where `is_active=true` and (`expires_at IS NULL OR expires_at > now()`).
4. If no match, raise `ScopeBlockedError`, set `scan_jobs.status = 'blocked_by_scope'`, and write an `audit_logs` entry.

### C. Asset-Anchored Deduplication (`worker/normalizer.py`)
- Fingerprint: `sha256(f"{scanner}:{template_or_oid}:{location}:{port}")`.
- Upsert on `(asset_id, scanner, fingerprint)`:
  - **Existing active/false_positive:** update `last_seen`, `raw_evidence`, `qod`; **preserve** `validation_status`.
  - **Existing fixed:** set `status = 'reopened'`, log regression.
  - **Missing from completed scan:** set `status = 'fixed'` and trigger `TicketService.close_if_open(finding_id)`.

### D. OpenVAS GMP Automation (`worker/adapters/openvas.py`)
1. Connect to `gvmd` via `python-gvm` (`TLSConnection` or `UnixSocketConnection`).
2. Create or reuse a GMP Target for `asset.target` + `asset.ports`.
3. Create & start a GMP Task using the `Full and fast` scan config (`daba56c8-73ec-11df-a475-002264764cea`).
4. Poll task status until `Done` (reporting progress % to Redis pub/sub for UI live view).
5. Export XML report (`get_report`), extract `nvt_oid`, `cves`, `cvss`, `qod`, `port`, and `solution`, and pass to `normalizer.py`.

---

## 3. Phase-by-Phase Execution & Verification Gates

| Phase | Tasks (`tasks.md`) | Verification Gate |
|---|---|---|
| **1. Core Infra & DB** | `T1.1`–`T1.4` | `docker compose up -d postgres redis api`, `alembic upgrade head`, `/health` returns `200`, JWT login works. |
| **2. API, Scope & Intel** | `T2.1`–`T2.4` | Unit tests pass for Scope Guard (blocks public IP unless allowlisted), EPSS/KEV sync populates `intel_cache`, Risk Engine matches formula. |
| **3. Scanner Workers** | `T3.1`–`T3.7` | Run scan against test target, findings appear normalized in `findings`; OpenVAS XML parser tested with sample report. |
| **4. Validation & Tickets** | `T4.1`–`T4.3` | Validate finding → GitHub Issue created; mark finding `fixed` on rescan → GitHub Issue auto-closed. |
| **5. Custom UI** | `T5.1`–`T5.6` | UI loads at `http://localhost:${UI_PORT}`, displays Dashboard, Assets, Risk Queue, Validation Workbench, and live scan logs. |
| **6. E2E Portability** | `T6.1`–`T6.3` | Change asset IP/port in UI, rescan, confirm **0 duplicate findings**. |
