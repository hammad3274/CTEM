# Implementation Tasks: 001 — Portable CTEM Platform

**Plan:** `.specify/specs/001-ctem-platform/plan.md`  
**Data Model:** `.specify/specs/001-ctem-platform/data-model.md`

---

## Phase 1: Core Infrastructure & Database
- [x] **T1.1** Create `.env.example` with parameterized ports (`UI_PORT`, `API_PORT`, `POSTGRES_PORT`), DB credentials, Redis URL, OpenVAS GMP settings, and GitHub/Jira tokens.
- [x] **T1.2** Create `docker-compose.yml` defining `postgres`, `redis`, `api`, `worker`, `ui`, and the optional `--profile openvas` Greenbone services with persistent feed volumes.
- [x] **T1.3** Initialize FastAPI project in `api/` with SQLAlchemy async engine, Alembic migrations, and models matching `data-model.md`.
- [x] **T1.4** Implement `users` and `audit_logs` tables plus JWT authentication & RBAC dependencies (`admin`, `analyst`, `viewer`).

## Phase 2: Backend API, Scope Guard & Threat Intel
- [x] **T2.1** Implement centralized `ScopeGuard` service (RFC1918/loopback check + `scope_allowlist` validation + audit logging on block/allow).
- [x] **T2.2** Build CRUD API endpoints for `/api/v1/assets` (with per-asset `business_context` and `enabled_scanners`) and `/api/v1/scope`.
- [x] **T2.3** Build `IntelSyncService` to fetch FIRST EPSS + CISA KEV into `intel_cache` with graceful fallback when offline/rate-limited.
- [x] **T2.4** Implement `RiskScoringService` using the `CVSS × EPSS × BusinessContext × KEV × QoD` formula and expose `/api/v1/findings` with CVE-grouped and flat views.

## Phase 3: Scanner Workers & Normalizers
- [x] **T3.1** Build `worker/normalizer.py` with `(asset_id, scanner, fingerprint)` upsert logic, `Fixed` detection on completed scans, and `false_positive` preservation.
- [x] **T3.2** Implement **OpenVAS adapter** (`python-gvm`): connect via GMP, create/update dynamic target, run "Full and fast" task, poll progress, export XML, parse CVEs + **QoD %**.
- [x] **T3.3** Implement **Subfinder + httpx adapter** for root domains → auto-register discovered live web endpoints as child assets (subject to Scope Guard).
- [x] **T3.4** Implement **Nmap** & **Nuclei** (web + network) adapters reading targets dynamically from PostgreSQL.
- [x] **T3.5** Implement **OWASP ZAP** adapter (Docker/API baseline & OpenAPI scan) to replace Nikto for modern web/API DAST.
- [x] **T3.6** Implement **Trivy** (container/IaC/secrets), **Semgrep** (SAST), **Gitleaks** (Git history secrets), and **testssl.sh** (TLS/crypto) adapters.
- [x] **T3.7** Add Redis pub/sub live scan log streaming over WebSockets (`/ws/scans/{job_id}`).

## Phase 4: Validation & Closed-Loop Ticketing
- [ ] **T4.1** Build `/api/v1/findings/{id}/validate` endpoint supporting `validated`, `false_positive`, and `accepted_risk` with evidence file upload.
- [ ] **T4.2** Build `TicketService` (GitHub Issues adapter + Jira-ready interface): auto-create ticket on `validated`, prevent duplicates, and auto-close ticket when a rescan marks the finding `fixed`.
- [ ] **T4.3** Implement built-in worker scheduler for per-asset cron schedules and daily EPSS/KEV sync.

## Phase 5: Custom Client-Ready Frontend (`ui/`)
- [ ] **T5.1** Scaffold React + TypeScript + Vite + Tailwind CSS app with dark/light theme and sidebar navigation.
- [ ] **T5.2** Build **Executive Dashboard** (KPI cards: Active Exposures, P1 Queue, KEV Count, % Validated, MTTR, and exposure trend chart).
- [ ] **T5.3** Build **Assets & Scope** page (add/edit targets, change IPs/ports dynamically, manage `business_context` tags, trigger scans, view live scan logs).
- [ ] **T5.4** Build **Prioritized Risk Queue** (grouped by CVE/exposure, showing Risk Score breakdown pills: CVSS, EPSS, KEV, Business Multiplier, QoD).
- [ ] **T5.5** Build **Validation Workbench** drawer/page (raw scanner evidence viewer, proof upload, one-click `Validate` / `False Positive`, linked ticket badge).
- [ ] **T5.6** Build **Tickets, Audit Log & Settings** views.

## Phase 6: Verification & Portability Testing
- [ ] **T6.1** Verify core stack (`docker compose up -d`) runs cleanly without OpenVAS on a 4 GB host, and full stack (`--profile openvas`) runs on an 8 GB+ host.
- [ ] **T6.2** Run IP-change test: change an asset's IP/port in the UI, rescan, and assert **0 duplicate findings** are created.
- [ ] **T6.3** Run end-to-end closed-loop test: Discover → Prioritize → Validate → Auto-create GitHub Issue → Remediate & Rescan → Auto-close Issue.
