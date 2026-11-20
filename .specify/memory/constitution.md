# Project Constitution: CTEM Platform (v2)

> **Governance Rule:** This constitution defines the non-negotiable architectural, security, portability, and quality principles for the CTEM Platform. Every specification (`spec.md`), technical plan (`plan.md`), and implementation task (`tasks.md`) MUST comply with these rules.

---

## 1. Core Product Identity
- **Own Frontend First:** The system MUST ship with a custom, client-pitchable web UI. Third-party vulnerability managers (such as DefectDojo) MUST NOT be exposed as the user-facing interface.
- **Full CTEM Loop:** Every feature must serve one or more of the 5 CTEM stages: **Scope → Discover → Prioritize → Validate → Mobilize**, operating as a continuous, closed loop.

## 2. Portability & Zero-Static-Config Rule
- **Run on Any System:** The entire platform MUST run on Windows, Linux, or macOS via `docker compose up -d` with zero reliance on host-installed scanners, host Python/Node versions, or OS-specific `crontab` paths.
- **Zero Hardcoded IPs, Ports, or Paths:**
  - No `127.0.0.1`, `localhost`, static ports (`8080`, `8081`, `8082`, `2121`), or user home directories (`/home/...`) may be hardcoded in application logic, scanner scripts, or compose files.
  - All scan targets (IPs, CIDRs, URLs, domains, container images, repositories) MUST be read dynamically from the PostgreSQL **Asset Registry**.
  - All service endpoints and credentials MUST be injected via environment variables with sensible defaults documented in `.env.example`.

## 3. Security & Rules of Engagement (Scope Guard)
- **Default-Deny Scanning:** No scanner worker may execute against a target unless it passes the centralized **Scope Guard**.
- **Authorization Enforcement:**
  - Loopback/RFC1918 private ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) may be scanned in lab mode when enabled.
  - Any public IP, external CIDR, or domain MUST match an explicit record in the `scope_allowlist` table with recorded written-authorization metadata (approver, ticket/reference, expiry).
- **Least Privilege & Secrets Hygiene:** Secrets (API tokens, DB passwords, GitHub/Jira PATs, OpenVAS credentials) MUST never be committed to Git, logged in plaintext, or returned in API responses.

## 4. Standardized Technology Stack
- **Frontend:** React + TypeScript + Vite + Tailwind CSS.
- **Backend API:** Python 3.12+ managed with **`uv`** (`pyproject.toml`), FastAPI, Pydantic v2, SQLAlchemy (async), and Alembic migrations.
- **Database & Cache:** PostgreSQL 16 (primary store) + Redis (task queue and pub/sub for live scan logs).
- **Worker & Scheduler:** Python async/Celery worker container managed with **`uv`** orchestrating Dockerized/CLI scanners and periodic threat-intel syncs.
- **Resource Profiles:** Heavy scanners—specifically **OpenVAS (Greenbone Community Edition)**—MUST be isolated in an optional Docker Compose profile (`--profile openvas`) so the core platform can still run on 4 GB laptops while enabling full OpenVAS scanning on 8 GB+ hosts.

## 5. Data Integrity & Deduplication
- **Asset-Anchored Identity:** Every asset has an immutable UUID (`asset_id`). Changing an asset's IP address, port, or hostname MUST NOT duplicate historical findings.
- **Idempotent Ingestion:** Findings MUST be deduplicated by `(asset_id, scanner, fingerprint)`. Repeated scans update `last_seen`, close findings that disappear (`Fixed`), and preserve user validation states (`Not Exploitable` / `Validated`) across rescans.
- **Local Threat-Intel Caching:** EPSS and CISA KEV feeds MUST be cached locally in PostgreSQL on a schedule so prioritization remains fast and resilient on slow or intermittent networks.

## 6. Code Quality & Observability
- **Unified Normalizer Pattern:** Every scanner adapter MUST implement a common parser interface outputting normalized finding records (severity, CVSS, CVEs, QoD/confidence, location, remediation, raw evidence).
- **Auditability:** All scope changes, scan triggers, validation decisions, and ticket creations MUST emit structured audit log entries.
