# Feature Specification: 001 — Portable CTEM Platform with Custom UI & Full Scanner Suite

**Status:** Implemented  
**Created:** 2026-11-14  
**Constitution:** `.specify/memory/constitution.md`

---

## 1. Problem Statement & Goal
Traditional vulnerability scanners produce thousands of theoretical CVSS-ranked alerts in generic or un-pitchable interfaces, and lab PoCs break whenever target IPs, ports, or host machines change.

We need a **portable, client-ready CTEM platform** that:
1. Runs on **any system** via Docker Compose with **zero hardcoded IPs, ports, or host paths**.
2. Provides its **own modern web UI** suitable for live client demonstrations and executive reporting.
3. Covers **every attack-surface aspect** using best-in-class open-source scanners (**OpenVAS**, **Nuclei**, **Trivy**, **Nmap**, **Subfinder + httpx**, **OWASP ZAP**, **Semgrep + Gitleaks**, **testssl.sh**).
4. Prioritizes exposures by real-world exploitability (**EPSS + CISA KEV + OpenVAS QoD + per-asset Business Context**), supports human **Validation with evidence**, and automates **closed-loop ticketing** (open on validate, auto-close on remediation).

---

## 2. User Personas
- **Security Engineer / Pentester:** Configures authorized scopes and assets, launches or schedules scans, triages the prioritized queue, validates top exposures with proof, and suppresses false positives.
- **Engineering / DevOps Owner:** Receives actionable tickets (GitHub Issues / Jira) containing remediation steps, EPSS/KEV urgency, and validation proof; sees tickets auto-close after patching and rescanning.
- **CISO / Client Executive:** Views the executive dashboard for exposure trends, KEV exposure, % validated, SLA compliance, and risk reduction over time.

---

## 3. Prioritized User Stories

### P1 — Must-Have Core CTEM Loop
- **US-1 (Dynamic Asset & Scope Management):** As a Security Engineer, I can add/edit assets (IP, CIDR, URL, domain, container image, Git repo) and assign per-asset Business Context (`internet-facing`, `pii`, `internal-prod`, `internal-dev`) in the UI, and authorize external scopes with approval metadata.
- **US-2 (Automated Multi-Aspect Discovery):** As a Security Engineer, I can trigger on-demand or scheduled scans across all configured scanners (including OpenVAS via GMP) against in-scope assets, and watch live scan progress in the UI without touching CLI scripts.
- **US-3 (IP-Change Resilience):** As a Security Engineer, if an asset's IP address or port changes in the Asset Registry, the next scan updates existing findings in place without creating duplicates.
- **US-4 (Threat-Informed Prioritization):** As a Security Engineer, I see findings grouped by unique exposure/CVE and ranked by an explainable Risk Score (`CVSS × EPSS × KEV × BusinessContext × QoD`) using locally cached EPSS and CISA KEV data.
- **US-5 (Validation Workbench):** As a Security Engineer, I can inspect raw evidence for a finding, attach proof files/notes, and mark it `Validated` or `Not Exploitable (False Positive)`. Findings marked `Not Exploitable` remain suppressed on future rescans.
- **US-6 (Closed-Loop Mobilization):** As an Engineering Owner, marking a finding `Validated` immediately creates a GitHub Issue (or Jira ticket) with remediation, EPSS/KEV data, and proof; when a subsequent scan confirms the finding is gone, the ticket is automatically closed.

### P2 — Client-Pitch & EASM Enhancements
- **US-7 (External Attack Surface Discovery):** As a Security Engineer, I can enter a root domain and let `Subfinder + httpx` automatically discover live subdomains/web endpoints and register them as assets.
- **US-8 (Executive Dashboard & Reporting):** As a CISO/Client, I can view KPI cards (Active Exposures, P1 Queue, KEV Count, Validation Rate, MTTR) and export an executive summary report.

### P3 — Governance & Multi-User Readiness
- **US-9 (RBAC & Audit Trail):** As an Admin, I can manage users (`Admin`, `Analyst`, `Viewer`) and inspect an immutable audit log of all scope approvals, scans, validations, and ticket actions.

---

## 4. Functional Requirements
- **FR-1:** Centralized Scope Guard blocks any scan target outside RFC1918/loopback unless an active `scope_allowlist` entry exists.
- **FR-2:** Unified finding ingestion normalizes outputs from OpenVAS (XML), Nuclei (JSONL), Trivy (JSON), Nmap (XML), OWASP ZAP (JSON), Subfinder/httpx (JSONL), Semgrep (JSON), Gitleaks (JSON), and testssl.sh (JSON).
- **FR-3:** OpenVAS scans are orchestrated automatically via `python-gvm` (GMP): create/update target → launch task → poll status → export XML → ingest.
- **FR-4:** Risk Score is recalculated automatically whenever threat-intel feeds refresh or asset Business Context changes.
- **FR-5:** Validation state (`validated`, `false_positive`, `accepted_risk`) persists across `re-scans` via fingerprint matching.

---

## 5. Non-Functional Requirements & Edge Cases
- **Portability:** Single `docker compose up -d` deployment on Windows, macOS, and Linux.
- **Low-RAM Fallback:** Core stack (UI + API + DB + Nuclei/Trivy/Nmap/ZAP/Semgrep/testssl) must run within 4 GB RAM; OpenVAS runs under an optional `--profile openvas`.
- **Slow/Offline Resilience:** EPSS and KEV feeds are cached in PostgreSQL; if external APIs are unreachable during a scan, prioritization uses the last cached feed without failing.
- **Edge Case — Non-CVE Findings:** Findings without a CVE (e.g., Nuclei misconfigs, Gitleaks secrets, ZAP XSS) receive a configurable EPSS floor (default `0.02`) and severity-derived CVSS so they are never zeroed out.
- **Edge Case — Reappeared Finding:** If a previously `Fixed` finding reappears on a later scan, it reopens (`Active`) and logs a regression event.

---

## 6. Success Criteria
1. Moving a target container/VM from one IP/port to another requires updating **only the Asset in the UI** (or seed config), with **0 duplicate findings** created on rescan.
2. Full end-to-end demo (Add Asset → Scan → Prioritize → Validate → Auto-create GitHub Issue → Patch & Rescan → Auto-close Issue) completes cleanly from the custom UI.
3. No DefectDojo UI or static IP/port/path references exist anywhere in the codebase.
