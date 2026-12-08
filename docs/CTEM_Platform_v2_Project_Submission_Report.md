# CTEM Platform (v2) — Project Completion & Technical Submission Report

| Field | Details |
| :--- | :--- |
| **Project Title** | Portable Continuous Threat Exposure Management (CTEM) Platform (v2) |
| **Submission Date** | December 8, 2026 |
| **Repository** | `https://github.com/hammad3274/CTEM` |
| **Lifecycle Standard** | Gartner 5-Stage CTEM (`Scope → Discover → Prioritize → Validate → Mobilize`) |
| **Core Stack** | FastAPI, Python 3.12 (`uv`), Async SQLAlchemy 2.0, Alembic, PostgreSQL 16, Redis 7, Celery, React 18, TypeScript, Tailwind CSS, Nginx, Docker Compose |
| **Delivery Status** | All 6 Implementation Phases (`T1.1` – `T6.3`) Complete & Operational |

---

## 1. Executive Summary

Traditional vulnerability management programs suffer from static target configurations, duplicate findings when infrastructure IPs or ports change, alert fatigue from raw CVSS sorting, and disconnected remediation workflows.

The **CTEM Platform (v2)** solves these challenges by delivering a **100% portable, containerized, end-to-end Continuous Threat Exposure Management platform** built from the ground up with its own executive console (zero third-party DefectDojo dependency). It unifies **9 real security scanner integrations**, an **immutable UUID-anchored asset registry**, a **default-deny Scope Guard**, an **explainable threat-informed risk scoring engine (CVSS + FIRST EPSS + CISA KEV + Business Context + QoD)**, a **Human Validation Workbench with proof upload**, **continuous per-asset cron scheduling**, and **closed-loop GitHub Issues / Jira ticketing**.

### Key Outcomes Achieved
- **100% Portable Deployment:** Runs on any lightweight 4 GB RAM laptop via `docker compose up -d`, with an optional `--profile openvas` enterprise profile for 8 GB+ hosts.
- **Zero Static Configuration:** All ports, hosts, credentials, and scan targets are dynamically driven by `.env` and PostgreSQL — verified via static audit across 57 source files (`0` hardcoded IPs, paths, or DefectDojo references).
- **IP/Port-Change Resilience:** Asset findings are anchored to `(asset_id, scanner, fingerprint)` rather than IP addresses, ensuring **0 duplicate findings** when an asset's IP or port changes.
- **100% Live Scanner Execution:** All 9 scanner adapters operate in live mode (`ALLOW_SIMULATED_FALLBACK=false`), automatically skipping incompatible asset types instead of generating synthetic findings.
- **Continuous Automated Monitoring:** Built-in minute-aligned background cron scheduler (plus Celery Beat with Redis minute-locking) automatically triggers recurring multi-scanner jobs (e.g., hourly `0 */1 * * *` monitoring on local lab targets).
- **Executive & Technical Reporting:** One-click per-asset or combined **PDF / Print**, standalone **HTML**, and **Excel CSV** exposure reports directly from the dashboard.

---

## 2. Gartner 5-Stage CTEM Lifecycle Coverage

| CTEM Stage | Platform Capability Implemented | Backend / UI Module |
| :--- | :--- | :--- |
| **1. Scope** | Default-deny **Centralized Scope Guard** requiring explicit RoE `scope_allowlist` approval (with approver, reference, and expiry) for all external targets; isolated RFC1918 lab mode; live pre-flight scope tester. | `api/app/core/scope_guard.py`, `/api/v1/scope`, **Assets & Scope Guard** page |
| **2. Discover** | Dynamic UUID-anchored Asset Registry supporting 6 asset types (`web_url`, `host_ip`, `cidr`, `domain`, `container_image`, `git_repo`), 9 real scanner adapters, parallel async execution, WebSocket live log streaming (`/ws/scans/{job_id}`), and per-asset cron scheduling. | `worker/adapters/*`, `worker/normalizer.py`, `api/app/services/scan_orchestrator.py`, `api/app/services/scheduler.py` |
| **3. Prioritize** | Local **FIRST EPSS + CISA KEV** threat-intelligence cache (`intel_cache`) combined with explainable `0–100` risk scoring (`P1–P4`) and CVE-grouped exposure queues. | `api/app/services/intel_sync.py`, `api/app/services/risk_engine.py`, **Prioritized Risk Queue** page |
| **4. Validate** | Human **Validation Workbench** displaying raw scanner evidence, proof-of-concept file upload, and analyst verdicts (`validated`, `false_positive`, `accepted_risk`) with automatic false-positive suppression across future rescans. | `/api/v1/findings/{id}/validate`, **Validation Workbench** page |
| **5. Mobilize** | Closed-loop **TicketService** (GitHub Issues & Jira-ready): auto-opens tracked remediation tickets on validation, prevents duplicate tickets, and **auto-closes tickets** when a verification rescan confirms the exposure is `fixed`. | `api/app/services/ticket_service.py`, **Tickets & Audit Trail** page, **Executive Dashboard** exports |

---

## 3. System Architecture & Portability

```text
                        ┌────────────────────────────────────┐
                        │   Browser (Executive & Analysts)   │
                        │       http://localhost:3000        │
                        └─────────────────┬──────────────────┘
                                          │ HTTP / WebSockets
                        ┌─────────────────▼──────────────────┐
                        │   ctem-ui (React 18 + Tailwind +   │
                        │    Nginx Dynamic DNS Proxy)        │
                        └─────────────────┬──────────────────┘
                                          │ /api/ & /ws/
        ┌─────────────────────────────────▼──────────────────────────────────┐
        │                  ctem-api (FastAPI + Python 3.12 + uv)             │
        │  • JWT Auth & RBAC (admin / analyst / viewer)                      │
        │  • Default-Deny Scope Guard & Audit Logger                         │
        │  • Built-in Minute-Aligned Cron Scheduler (Redis-locked)           │
        │  • Parallel Async Scan Orchestrator & Live WebSocket Broadcaster   │
        │  • Threat-Intel Sync (EPSS + KEV) & Explainable Risk Engine        │
        │  • Closed-Loop Ticket Service (GitHub Issues / Jira)               │
        └───────────┬─────────────────────┬──────────────────────┬───────────┘
                    │                     │                      │
        ┌───────────▼──────────┐ ┌────────▼────────┐  ┌──────────▼───────────┐
        │   ctem-postgres      │ │   ctem-redis    │  │    ctem-worker       │
        │   PostgreSQL 16      │ │   Redis 7       │  │  Celery Worker/Beat  │
        │   (9 Core Tables)    │ │ (Broker, Locks, │  │  + Normalizer        │
        └──────────────────────┘ │  Pub/Sub Logs)  │  └──────────┬───────────┘
                                 └─────────────────┘             │
        ┌────────────────────────────────────────────────────────▼───────────┐
        │         9 Live Security Scanner Adapters (Real-Only Mode)          │
        │  Nmap | Nuclei | testssl/TLS | ZAP/DAST | Subfinder/CT | Trivy     │
        │  Gitleaks | Semgrep | OpenVAS/Greenbone GMP (--profile openvas)    │
        └────────────────────────────────────────────────────────────────────┘
```

### Deployment Resource Profiles
- **Lightweight Core Profile (4 GB RAM default):** Runs `postgres`, `redis`, `api`, `worker`, and `ui` with 8 built-in live scanner adapters via `docker compose up -d`.
- **Full Enterprise Profile (8 GB+ RAM optional):** Activates Greenbone/OpenVAS (`gvmd`, `ospd-openvas`, `notus-scanner`, `pg-gvm`, `redis-gvm`, and persistent NVT/SCAP/CERT feed volumes) via `OPENVAS_ENABLED=true docker compose --profile openvas up -d`.
- **Modern Python Tooling:** Both `api/` and `worker/` exclusively use **`uv`** (`ghcr.io/astral-sh/uv`) and `pyproject.toml` with `[dependency-groups]`.

---

## 4. Database Schema (PostgreSQL 16 — 9 Tables)

Managed via Alembic migrations (`api/alembic/versions/0001_initial_ctem_schema.py`):

| # | Table | Purpose & Key Design Guarantees |
| :-: | :--- | :--- |
| 1 | `assets` | Immutable UUID-anchored targets (`asset_type`, dynamic `target`, `ports`, `business_context` JSONB, `enabled_scanners` JSONB, `schedule_cron`). |
| 2 | `scope_allowlist` | Rules of Engagement authorization records (`pattern`, `approved_by`, `authorization_ref`, `expires_at`, `is_active`). |
| 3 | `scan_jobs` | Full scan execution telemetry (`status`: `queued`, `running`, `completed`, `failed`, `blocked_by_scope`; `started_at`, `finished_at`, `summary` JSONB). |
| 4 | `findings` | Normalized exposures with unique constraint **`(asset_id, scanner, fingerprint)`** preventing duplicates across IP/port changes; tracks `cvss_score`, `epss_score`, `is_kev`, `qod`, `risk_score`, `priority`, `status`, and `validation_status`. |
| 5 | `intel_cache` | Local cache of FIRST EPSS scores/percentiles and CISA KEV flags & due dates (`cve_id` PK) for resilient offline/rate-limited scoring. |
| 6 | `validations` | Audit-ready analyst decisions (`validated`, `false_positive`, `accepted_risk`), reviewer notes, and uploaded proof file paths. |
| 7 | `tickets` | Closed-loop remediation tracking (`provider`: `github`/`jira`, `external_id`, `external_url`, `status`: `open`/`closed`, `closed_at`). |
| 8 | `users` | Authenticated platform accounts with bcrypt password hashes and RBAC roles (`admin`, `analyst`, `viewer`). |
| 9 | `audit_logs` | Immutable structured audit trail recording authentication, scope allow/block events, scan dispatches, validations, and ticket lifecycle actions. |

---

## 5. Integrated Security Scanners (All 9 Adapters — 100% Real Mode)

With `ALLOW_SIMULATED_FALLBACK=false`, every scanner executes live checks against authorized targets and skips incompatible asset types cleanly:

| # | Scanner Adapter | Target Asset Types | Live Execution Engine & Capabilities |
| :-: | :--- | :--- | :--- |
| 1 | **Nmap** | `host_ip`, `cidr`, `web_url`, `domain` | Live `nmap 7.95 -Pn -sV` TCP service/version discovery and exposed high-risk service banner classification (Telnet, FTP, rlogin, SMB, VNC, unauthenticated databases). |
| 2 | **Nuclei** | `web_url`, `host_ip`, `domain` | Live `nuclei v3.3.7` backed by persistent `nuclei_templates` volume (`v10.5.3`) running targeted security-header, tech-detect, exposed config, and SSL templates. |
| 3 | **testssl / TLS** | `web_url`, `domain`, `host_ip` | Live Python TLS/SSL handshake probing protocol version, cipher strength, certificate trust chain, legacy TLS 1.0/1.1 acceptance, and exact days to expiration. |
| 4 | **OWASP ZAP / HTTP DAST** | `web_url`, `domain`, `host_ip` | Live ZAP daemon API (when deployed) or live Python `httpx` HTTP DAST auditing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), server version leakage, permissive CORS, cookie flags, and sensitive paths (`/.env`, `/.git/HEAD`, `/phpinfo.php`). |
| 5 | **Subfinder + httpx** | `domain`, `web_url` | Live CLI or real `crt.sh` Certificate Transparency subdomain enumeration + live HTTP/HTTPS reachability probing (skips bare IPs). |
| 6 | **Trivy** | `container_image`, `git_repo` | Live `trivy v0.77.0` vulnerability, IaC, and secret scanning for container images and repositories. |
| 7 | **Gitleaks** | `git_repo` | Live `git clone` + `gitleaks v8.21.2` repository history secret scanning with masked secret evidence. |
| 8 | **Semgrep / SAST** | `git_repo` | Live `git clone` + multi-language static analysis pattern checks for insecure coding constructs. |
| 9 | **OpenVAS (Greenbone)** | `host_ip`, `cidr`, `web_url`, `domain` | Live `python-gvm` GMP protocol integration (`Full and fast` scan + XML CVE & QoD % parsing) when `OPENVAS_ENABLED=true`. |

### Normalizer & Lifecycle Reconciliation (`worker/normalizer.py`)
- **Deduplication:** Canonical SHA-256 fingerprint scoped to `(asset_id, scanner, fingerprint)` updates `last_seen` in place instead of creating duplicates when target IPs or ports change.
- **Auto-Fix & Reopen:** On a completed scan, previously active findings no longer reported by that scanner automatically transition to `fixed` (triggering ticket auto-close). If a fixed finding returns on a later scan, it transitions to `reopened`.
- **False-Positive Memory:** Findings marked `false_positive` remain permanently suppressed on future rescans.

---

## 6. Explainable Threat-Informed Risk Scoring Engine

Instead of relying solely on static CVSS scores, `api/app/services/risk_engine.py` calculates an explainable `0–100` exposure score:

$$\text{RiskScore} = \min\Big(100,\; \text{BaseCVSS} \times \max(\text{EPSS},\, 0.02) \times \text{BusinessMultiplier} \times \text{KEVBoost} \times \text{QoDWeight} \times 2.5\Big)$$

| Factor | Exact Rule / Values |
| :--- | :--- |
| **Base CVSS** | Reported CVSS (`0.0–10.0`), or severity fallback (`Critical: 9.5`, `High: 8.0`, `Medium: 5.5`, `Low: 3.0`, `Info: 0.5`). |
| **EPSS Factor** | Live FIRST EPSS probability (`0.0–1.0`) from `intel_cache`, floored at `0.02`. |
| **Business Multiplier** | Highest matching asset tag: `internet-facing` (**2.0x**), `pii` (**1.8x**), `internal-prod` (**1.2x**), `internal-dev` (**0.5x**), default **1.0x**. |
| **CISA KEV Boost** | **2.0x** if listed in CISA Known Exploited Vulnerabilities; otherwise **1.0x**. |
| **QoD Weight** | `0.5 + 0.5 × (QoD / 100)` (e.g., `QoD 100% → 1.0`, `QoD 70% → 0.85`). |

### Priority Buckets
- **P1 (Critical Action):** `is_kev == True` **OR** `RiskScore >= 40.0`
- **P2 (High Priority):** `20.0 <= RiskScore < 40.0`
- **P3 (Medium Priority):** `8.0 <= RiskScore < 20.0`
- **P4 (Low / Informational):** `RiskScore < 8.0`

---

## 7. Security Controls, Automation & Executive UI

### Governance & Safety Controls
- **Default-Deny Scope Guard:** Every scan job passes through `ScopeGuard.check_target()` before execution. Any external target not matching an active, unexpired `scope_allowlist` entry is immediately rejected as `blocked_by_scope` and recorded in `audit_logs`.
- **RBAC & Authentication:** JWT bearer authentication (`HS256`), bcrypt password hashing, and role enforcement (`admin`, `analyst`, `viewer`) across all API endpoints.

### Continuous Cron Monitoring & Real-Time Telemetry
- **Built-in Background Cron Loop (`api/app/services/scheduler.py`):** Evaluates every asset's 5-field cron expression (e.g., `0 */1 * * *` hourly or `*/2 * * * *`) at the start of each minute, acquires a Redis minute-lock (`ctem:scheduler:minute:<YYYYMMDDHHMM>`) to prevent duplicate dispatch alongside Celery Beat, and launches all enabled scanners in parallel.
- **Live Scan Streaming:** WebSocket endpoint (`/ws/scans/{job_id}`) streams live scanner output directly into the UI terminal, complemented by 4-second automatic job-list polling.

### Custom Executive Frontend (`ui/`)
1. **Executive Dashboard:** KPI summary cards (Active Exposures, P1 Queue, CISA KEV Count, % Validated, MTTR), exposure trend chart, per-asset scope filter dropdown, and one-click **PDF / Print**, **HTML**, and **Excel CSV** report export.
2. **Assets & Scope Guard:** Asset CRUD, dynamic IP/port & cron editing, Scope Guard tester, RoE allowlist management, **Scan Now** launcher, and live scan log terminal.
3. **Prioritized Risk Queue:** Toggleable **CVE-Grouped** and **Flat** views with full risk-score breakdown pills.
4. **Validation Workbench:** Raw JSON/text scanner evidence inspection, proof-of-concept upload, one-click `Validate`, `False Positive`, or `Accept Risk`, and closed-loop GitHub ticket tracking.
5. **Tickets, Audit Trail & Threat Intel:** Ticket status view, immutable audit log table, user management, and EPSS/KEV cache sync panel.

---

## 8. Key Engineering Challenges Resolved

| Challenge Encountered | Root Cause Identified | Permanent Solution Implemented |
| :--- | :--- | :--- |
| **`502 Bad Gateway` after API restarts** | Nginx statically cached `ctem-api`'s container IP at startup; recreating `api` assigned a new internal IP. | Configured Docker's embedded DNS `resolver 127.0.0.11 valid=10s ipv6=off` with dynamic `$api_upstream` in `ui/nginx.conf.template`. |
| **Scheduled Cron Scans Not Firing** | `celery_app.py` called `asyncio.run()` repeatedly against a global pooled SQLAlchemy async engine (failing after loop #1 closed), and `ctem-api` lacked an internal cron loop. | Disposed the async engine in `finally:` per Celery task, added a built-in minute-aligned background cron loop inside `ctem-api` lifespan, and coordinated both via a Redis minute-lock. |
| **`504 Gateway Time-out` on Live Scans** | Synchronous multi-scanner execution exceeded Nginx's default 60s proxy timeout. | Raised Nginx `proxy_read_timeout` to `600s` and upgraded scan triggering to parallel async background tasks (`run_async: true` + `asyncio.gather`). |
| **Nuclei 240s Timeouts** | Default template scans parsed 10,000+ YAML templates on low-RAM hosts. | Persisted templates in the `nuclei_templates` Docker volume (`v10.5.3`) and targeted high-signal fast template categories. |
| **`uv` Build Bytecode Timeout on 8 GB Laptop** | `UV_COMPILE_BYTECODE=1` spawned 12 parallel Python compilation workers during `docker compose build api`, timing out at 60s. | Set `UV_COMPILE_BYTECODE=0` in `api/Dockerfile` and split scanner binary downloads into independent cached layers. |
| **Login Validation Error on `.local` Admin Email** | Strict Pydantic `EmailStr` rejected internal `.local` domains (`admin@ctem.local`). | Implemented RFC-compatible internal-domain email validation in `api/app/schemas/auth.py` and readable error formatting in `ui/src/api/client.ts`. |

---

## 9. Verification & Spec-Driven Delivery Status

All 6 phases defined in `.specify/specs/001-ctem-platform/tasks.md` are implemented:

| Phase | Scope | Tasks | Automated Test Suite | Status |
| :---: | :--- | :---: | :--- | :---: |
| **Phase 1** | Core Infra, Docker Compose, DB Schema, Auth & RBAC | `T1.1` – `T1.4` | `api/tests/test_phase1.py` | Complete |
| **Phase 2** | Scope Guard, Assets CRUD, EPSS/KEV Sync, Risk Engine | `T2.1` – `T2.4` | `api/tests/test_phase2.py` | Complete |
| **Phase 3** | Normalizer, 9 Real Scanner Adapters, WebSockets | `T3.1` – `T3.7` | `api/tests/test_phase3.py` | Complete |
| **Phase 4** | Validation Workbench, Closed-Loop Ticketing, Scheduler | `T4.1` – `T4.3` | `api/tests/test_phase4.py` | Complete |
| **Phase 5** | Custom React + TypeScript + Tailwind Executive Console | `T5.1` – `T5.6` | Verified live on `localhost:3000` | Complete |
| **Phase 6** | Portability Audit, IP-Change Test, E2E Closed-Loop Test | `T6.1` – `T6.3` | `api/tests/test_phase6_e2e_portability.py` | Complete |

- **Static Constitution Audit:** 57 source files audited across `api/app`, `worker/`, and `ui/src` — **0 violations** (zero hardcoded IPs, zero hardcoded local paths, zero DefectDojo references).
- **Recommended Pre-Submission Verification Command:** Run the automated pytest suite inside the API container to generate a fresh test pass log for review:
  ```powershell
  docker compose exec api pytest -v
  ```

---

## 10. Live Demo & Submission Checklist for Senior Review

1. **Start the Platform:**
   ```powershell
   cd ctem
   docker compose up -d
   ```
   - **Web Console:** `http://localhost:3000` (Default Admin: `admin@ctem.local`)
   - **OpenAPI / Swagger Docs:** `http://localhost:8000/docs`
2. **Demonstrate Live End-to-End CTEM Flow:**
   - **Scope:** Show unapproved external targets being blocked by `ScopeGuard` (`blocked_by_scope` in Audit Trail).
   - **Discover:** Run live parallel scans (`Nmap`, `Nuclei`, `ZAP/HTTP DAST`, `testssl`) against the local authorized `lab-metasploitable2` container and demonstrate automatic cron-scheduled scans (`0 */1 * * *`).
   - **Prioritize:** Show the CVE-grouped Risk Queue with explainable CVSS/EPSS/KEV/Business/QoD pills.
   - **Validate & Mobilize:** Validate a finding with proof upload, show the auto-created GitHub Issue, and demonstrate closed-loop auto-closure on remediation rescan.
3. **Appendix — Live Scan Findings Export:**
   - From **Executive Dashboard**, select either **All Assets** or a specific asset (e.g., `metasploitable2`) in the scope dropdown and attach the exported **PDF Report** and **Excel CSV** alongside this submission report.
