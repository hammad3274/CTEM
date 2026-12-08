# CTEM Platform (v2) — Architecture, Operations & Client Pitch Guide

## 1. Executive Summary
The **CTEM Platform (v2)** operationalizes Gartner's 5-stage **Continuous Threat Exposure Management** lifecycle (**Scope → Discover → Prioritize → Validate → Mobilize**) in a 100% portable, zero-static-config platform with its own custom React + Tailwind executive console.

---

## 2. Deployment & Resource Profiles

### A. Lightweight 4 GB RAM Mode (Core Stack)
Runs PostgreSQL 16, Redis 7, FastAPI (`api`), Celery Worker (`worker` with Nuclei, Nmap, OWASP ZAP, Trivy, Subfinder+httpx, Semgrep, Gitleaks, testssl.sh), and React UI (`ui`):
```bash
cp .env.example .env
docker compose up -d --build
```

### B. Full 8 GB+ Enterprise Mode (With Greenbone / OpenVAS GMP)
Activates the optional `openvas` profile (`gvmd`, `ospd-openvas`, `notus-scanner`, `pg-gvm`, `redis-gvm`, and persistent NVT/SCAP/CERT feed volumes):
```bash
OPENVAS_ENABLED=true docker compose --profile openvas up -d --build
```

---

## 3. Local Development & Testing with `uv`

Both Python services (`api/` and `worker/`) use **`uv`** (`pyproject.toml` with `[dependency-groups]`):

```bash
# Install dependencies and run the full Phase 1–6 verification suite
cd api
uv sync --dev
uv run pytest -v
```

---

## 4. 5-Minute Live Client Pitch Walkthrough

1. **Log In to Custom CTEM Console:**
   - Open `http://localhost:${UI_PORT:-3000}` and sign in with the bootstrap admin account (`BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` from `.env`).
2. **Stage 1 — Scope (Default-Deny Scope Guard):**
   - Navigate to **Assets & Scope Guard**.
   - Use **Test Target Against Scope Guard** to show that an unapproved external domain is blocked (`scope_guard.blocked` in Audit Trail), then add `*.client-demo.org` with approver & RoE reference to authorize it.
3. **Stage 2 — Discover (Multi-Aspect Scanning & IP-Change Resilience):**
   - Register an asset (e.g., `payment-gateway`, `http://192.168.1.50:8000`) with Business Context tags `internet-facing` (`2.0x`) and `pii` (`1.8x`).
   - Click **Scan Now** and watch real-time scanner telemetry stream in the **Live Scan Log Stream** terminal over WebSockets (`/ws/scans/{job_id}`).
   - Click **Edit IP/Port** on the asset, change its IP/port to `http://10.10.99.200:9090`, and click **Scan Now** again — demonstrate that **0 duplicate findings** are created (`Updated` in place via UUID + canonical fingerprint).
4. **Stage 3 — Prioritize (Explainable Threat-Informed Risk Formula):**
   - Open **Prioritized Risk Queue** in **CVE / Exposure Grouped** mode.
   - Highlight the explainable breakdown pills on every exposure:
     $$\text{RiskScore} = \min\left(100,\; \text{CVSS} \times \max(\text{EPSS}, 0.02) \times \text{BusinessMultiplier} \times \text{KEVBoost} \times \text{QoDWeight} \times 2.5\right)$$
5. **Stage 4 & 5 — Validate & Mobilize (Closed-Loop Ticketing):**
   - Click **Validate** on a `P1` / `CISA KEV` exposure to open the **Validation Workbench**.
   - Attach a proof file (`PoC.txt` or screenshot) and click **Validate & Auto-Open GitHub Issue**.
   - Show the linked GitHub Issue badge (`GH-1001 (OPEN)`).
   - Click **Verify Remediation Rescan (Auto-Close Ticket)** to simulate patching the target and running a verification rescan — watch the finding transition to `FIXED` and the GitHub Issue automatically transition to `CLOSED`!
   - Return to **Executive Dashboard** and click **Export PDF / Print Report**, **HTML Report**, or **Excel CSV** to export a client-ready executive summary that opens natively in any browser, PDF viewer, or Microsoft Excel.
