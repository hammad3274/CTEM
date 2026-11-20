# Technical Plan: 001 — Portable CTEM Platform Architecture

**Spec:** `.specify/specs/001-ctem-platform/spec.md`  
**Constitution:** `.specify/memory/constitution.md`

---

## 1. System Architecture

```text
+-----------------------------------------------------------------------+
|                    Custom Web UI (React + Vite + Tailwind)            |
|  Dashboard | Assets & Scope | Risk Queue | Validation | Tickets/Audit |
+-----------------------------------+-----------------------------------+
                                    | HTTPS / REST + WebSockets
                                    v
+-----------------------------------------------------------------------+
|                       Backend API (FastAPI)                           |
|  Auth/RBAC | Scope Guard | Risk Engine | Validation | Ticket Service  |
+-------------------+-------------------------------+-------------------+
                    |                               |
                    v                               v
+-------------------------------+   +-----------------------------------+
|        PostgreSQL 16          |   |      Redis + Python Worker        |
|  Assets, Findings, Intel,     |   |  Scheduler (APScheduler/Celery)   |
|  Validations, Tickets, Audit  |   |  Live Scan Log Streaming (WS)     |
+-------------------------------+   +-----------------+-----------------+
                                                      |
        +---------------------------------------------+---------------------------------------------+
        |                                             |                                             |
        v                                             v                                             v
+------------------+                        +-------------------+                        +--------------------+
| Core Scanners    |                        | AppSec & TLS      |                        | OpenVAS Profile    |
| - Subfinder+httpx|                        | - OWASP ZAP       |                        | (--profile openvas)|
| - Nmap           |                        | - Semgrep         |                        | - greenbone/gvmd   |
| - Nuclei         |                        | - Gitleaks        |                        | - ospd-openvas     |
| - Trivy          |                        | - testssl.sh      |                        | - python-gvm (GMP) |
+------------------+                        +-------------------+                        +--------------------+
```

---

## 2. Service & Directory Layout

```text
ctem-platform/
├── docker-compose.yml              # Core services + optional `--profile openvas`
├── .env.example                    # All configurable ports, DB creds, GitHub/Jira tokens
├── ui/                             # React + TypeScript + Vite + Tailwind CSS
├── api/                            # FastAPI app, Alembic migrations, Risk & Ticket services
├── worker/                         # Celery/worker + scanner adapters + EPSS/KEV sync
│   ├── adapters/                   # One adapter per scanner (openvas, nuclei, trivy, zap, etc.)
│   └── normalizer.py               # Common finding schema + fingerprint deduplication
└── docs/                           # Architecture & client pitch materials
```

---

## 3. Scanner Integration Design

| Scanner | Target Type | Execution Mode | Key Output Fields Parsed |
|---|---|---|---|
| **OpenVAS** (`python-gvm`) | IP / CIDR / Host | GMP over TLS/Unix socket (`--profile openvas`) | `nvt_oid`, CVEs, CVSS, **QoD %**, port, solution |
| **Subfinder + httpx** | Root Domain | CLI subprocess in worker | Discovered subdomains, live URLs, status, tech stack |
| **Nmap** | IP / Host / Ports | CLI `-sV -oX` | Open ports, services, banners, CPEs |
| **Nuclei** | URL / Host:Port | CLI `-jsonl` | Template ID, severity, CVE/CWE, matched URL, curl/evidence |
| **OWASP ZAP** | Web / OpenAPI URL | Docker/daemon API or `zap-baseline`/`zap-full-scan` JSON | Alert ref, CWE, URL, param, evidence, solution |
| **Trivy** | Container Image / IaC | CLI `-f json` (`vuln,secret,config`) | Package, installed/fixed version, CVE, CVSS, secret rule |
| **Semgrep** | Git Repo / Source | CLI `--json` | Check ID, file, line, severity, CWE, code snippet |
| **Gitleaks** | Git Repo (history) | CLI `--report-format json` | Secret rule, commit SHA, file, line (masked secret) |
| **testssl.sh** | HTTPS Host:Port | CLI `--jsonfile` | TLS protocol/cipher weaknesses, cert expiry, severity |

---

## 4. Prioritization & Risk Score Formula

Threat-intel feeds (**FIRST EPSS** and **CISA KEV**) are synced daily into PostgreSQL (`intel_cache`).

For each active finding:
1. **Base CVSS:** Native CVSS v3/v4 score, or severity fallback (`Critical=9.5, High=8.0, Medium=5.5, Low=3.0, Info=0.5`).
2. **EPSS Factor:** `max(epss_score, 0.02)` so non-CVE findings (e.g., secrets, ZAP XSS, misconfigs) are not zeroed out.
3. **Business Context Multiplier (Per-Asset):** `internet-facing=2.0`, `pii=1.8`, `internal-prod=1.2`, `internal-dev=0.5` (highest applicable tag on the asset).
4. **KEV Boost:** `2.0` if any associated CVE is in CISA KEV, else `1.0`.
5. **Confidence / QoD Weight:** `0.5 + 0.5 * (qod / 100.0)` (e.g., OpenVAS QoD 99% → `0.995`, version-only guess QoD 30% → `0.65`; default `1.0` for verified active checks).

$$\text{RiskScore} = \min\left(100,\; \text{CVSS} \times \max(\text{EPSS}, 0.02) \times \text{BusinessMultiplier} \times \text{KEVBoost} \times \text{QoDWeight} \times 2.5\right)$$

**Priority Buckets:** `P1` (KEV or Risk ≥ 40), `P2` (Risk ≥ 20), `P3` (Risk ≥ 8), `P4` (< 8).

---

## 5. Deduplication & Closed-Loop Ticketing
- **Fingerprint:** `sha256(f"{scanner}:{template_or_oid}:{location_or_package}:{port}")` combined with `asset_id`.
- **Rescan Reconciliation:**
  - Seen again → update `last_seen`, keep existing `validation_status` (`false_positive` stays suppressed).
  - Missing from a completed scan of the same `(asset_id, scanner)` → mark `Fixed` (`active=false`), and if an open ticket exists, call the Ticket Adapter to **auto-close** the GitHub/Jira issue with a verification comment.
- **Validation Trigger:** Marking a finding `Validated` in the UI synchronously enqueues/creates the ticket and stores `ticket_url` + `ticket_id`.

---

## 6. Portability Guarantees
- All ports exposed by `docker-compose.yml` are bound via `${UI_PORT:-3000}`, `${API_PORT:-8000}`, etc., in `.env`.
- Worker resolves target URLs/IPs purely from PostgreSQL at scan runtime.
- OpenVAS feed volumes persist across container restarts to avoid repeated multi-GB downloads.
