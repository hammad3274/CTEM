# Data Model: 001 — CTEM Platform PostgreSQL Schema

**Plan:** `.specify/specs/001-ctem-platform/plan.md`

---

## Entity-Relationship Overview

```text
scope_allowlist ──(validates)──> assets ──< scan_jobs
                                    │
                                    ▼
                                 findings ──< validations
                                    │
                                    ├──< tickets
                                    └──(enriched by)── intel_cache (CVE -> EPSS, KEV)
```

---

## Core Tables

### 1. `assets`
Represents any scannable target with an immutable UUID so IP/port changes never orphan or duplicate findings.
- `id` (UUID, PK)
- `name` (VARCHAR, unique, e.g., `"dvwa-app"`, `"core-api"`)
- `asset_type` (ENUM: `web_url`, `host_ip`, `cidr`, `domain`, `container_image`, `git_repo`)
- `target` (TEXT, e.g., `http://192.168.1.50:8081`, `vulnerables/web-dvwa:latest`)
- `ports` (VARCHAR, optional override e.g., `2121,8081,8082`)
- `business_context` (JSONB array: `["internet-facing", "pii"]`)
- `enabled_scanners` (JSONB array: `["openvas", "nuclei", "nmap", "zap", "testssl"]`)
- `schedule_cron` (VARCHAR, nullable, e.g., `"0 * * * *"`)
- `created_at`, `updated_at` (TIMESTAMPTZ)

### 2. `scope_allowlist`
Enforces Rules of Engagement for non-RFC1918 targets.
- `id` (UUID, PK)
- `pattern` (VARCHAR, CIDR or domain wildcard)
- `approved_by` (VARCHAR)
- `authorization_ref` (VARCHAR, ticket/letter ID)
- `expires_at` (TIMESTAMPTZ, nullable)
- `is_active` (BOOLEAN)

### 3. `scan_jobs`
Tracks every execution of a scanner against an asset.
- `id` (UUID, PK)
- `asset_id` (UUID, FK → `assets.id`)
- `scanner` (VARCHAR: `openvas`, `nuclei`, `trivy`, `nmap`, `zap`, `subfinder`, `semgrep`, `gitleaks`, `testssl`)
- `status` (ENUM: `queued`, `running`, `completed`, `failed`, `blocked_by_scope`)
- `external_task_id` (VARCHAR, nullable — e.g., OpenVAS GMP Task UUID)
- `started_at`, `finished_at` (TIMESTAMPTZ)
- `summary` (JSONB: counts of new/updated/fixed findings)
- `error_message` (TEXT, nullable)

### 4. `findings`
Normalized, deduplicated exposures across all scanners.
- `id` (UUID, PK)
- `asset_id` (UUID, FK → `assets.id`)
- `scanner` (VARCHAR)
- `fingerprint` (VARCHAR(64), SHA-256) — **UNIQUE constraint on `(asset_id, scanner, fingerprint)`**
- `title` (TEXT)
- `description` (TEXT)
- `remediation` (TEXT)
- `severity` (ENUM: `Critical`, `High`, `Medium`, `Low`, `Info`)
- `cvss_score` (FLOAT)
- `cves` (JSONB array of CVE IDs)
- `qod` (INTEGER, 0–100, e.g., from OpenVAS; default 100 for deterministic checks)
- `epss_score` (FLOAT, cached from `intel_cache`)
- `is_kev` (BOOLEAN)
- `risk_score` (FLOAT, 0–100)
- `priority` (ENUM: `P1`, `P2`, `P3`, `P4`)
- `status` (ENUM: `active`, `fixed`, `reopened`)
- `validation_status` (ENUM: `unreviewed`, `validated`, `false_positive`, `accepted_risk`)
- `location` (TEXT, URL / file:line / package / port)
- `raw_evidence` (JSONB)
- `first_seen`, `last_seen` (TIMESTAMPTZ)

### 5. `intel_cache`
Local cache of FIRST EPSS and CISA KEV so scoring works offline/fast.
- `cve_id` (VARCHAR(24), PK)
- `epss_score` (FLOAT)
- `epss_percentile` (FLOAT)
- `in_kev` (BOOLEAN)
- `kev_due_date` (DATE, nullable)
- `updated_at` (TIMESTAMPTZ)

### 6. `validations`
Audit-ready proof for Phase 3 validation decisions.
- `id` (UUID, PK)
- `finding_id` (UUID, FK → `findings.id`)
- `reviewer_id` (UUID, FK → `users.id`)
- `decision` (ENUM: `validated`, `false_positive`, `accepted_risk`)
- `note` (TEXT)
- `evidence_path` (TEXT, nullable)
- `created_at` (TIMESTAMPTZ)

### 7. `tickets`
Closed-loop remediation tracking.
- `id` (UUID, PK)
- `finding_id` (UUID, FK → `findings.id`)
- `provider` (ENUM: `github`, `jira`)
- `external_id` (VARCHAR)
- `external_url` (TEXT)
- `status` (ENUM: `open`, `closed`)
- `created_at`, `closed_at` (TIMESTAMPTZ)

### 8. `users` & `audit_logs`
- `users`: `id`, `email`, `password_hash`, `role` (`admin`, `analyst`, `viewer`), `is_active`
- `audit_logs`: `id`, `actor_id`, `action`, `resource_type`, `resource_id`, `metadata` (JSONB), `created_at`
