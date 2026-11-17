# CTEM Platform (v2) — Spec-Driven Development Workspace

A portable, client-ready **Continuous Threat Exposure Management (CTEM)** platform built from the ground up with its own executive UI, dynamic asset registry, local threat-intelligence prioritization, and multi-aspect security scanning (including **OpenVAS**, **Nuclei**, **Trivy**, **Nmap**, **Subfinder + httpx**, **OWASP ZAP**, **Semgrep + Gitleaks**, and **testssl.sh**).

This repository is scaffolded using the **Spec Kit (Spec-Driven Development)** framework. All architecture rules, feature specifications, data models, technical plans, and implementation tasks live as Markdown artifacts under `.specify/` before any code is written.

## Spec Kit Structure

```text
.specify/
├── memory/
│   └── constitution.md                  # Global non-negotiable engineering & security rules
├── specs/
│   └── 001-ctem-platform/
│       ├── spec.md                      # Functional requirements, user stories, edge cases
│       ├── plan.md                      # Technical architecture, scanner integrations, risk formula
│       ├── data-model.md                # PostgreSQL schema & deduplication model
│       └── tasks.md                     # Dependency-ordered implementation checklist
└── templates/
    ├── constitution-template.md         # Template for future governance updates
    ├── spec-template.md                 # Template for new feature specs (002-*, etc.)
    ├── plan-template.md                 # Template for new technical plans
    └── tasks-template.md                # Template for new task breakdowns
```

## Recommended Workflow

1. Review `.specify/memory/constitution.md` to confirm architectural and security guardrails.
2. Review `.specify/specs/001-ctem-platform/spec.md` and `plan.md` to validate scope, scanners, and UI flows.
3. Execute `.specify/specs/001-ctem-platform/tasks.md` phase by phase.
