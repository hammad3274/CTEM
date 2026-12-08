from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.security import hash_password
from app.db.base import Base
from app.db.models import User, UserRole
from app.db.session import get_db
from app.main import app
from app.services.intel_sync import IntelSyncService

CTEM_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
async def db_session():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        admin = User(
            email="admin@ctem.local",
            password_hash=hash_password("ChangeMeAdmin123!"),
            role=UserRole.admin,
            is_active=True,
        )
        session.add(admin)
        await IntelSyncService.ensure_baseline_seeded(session)
        await session.commit()
        yield session

    await engine.dispose()


@pytest.fixture()
async def client(db_session: AsyncSession):
    async def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _auth_headers(client: AsyncClient) -> dict[str, str]:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@ctem.local", "password": "ChangeMeAdmin123!"},
    )
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_t6_1_compose_profiles_and_zero_static_config_constitution():
    """
    Verify T6.1 & Constitution §1–§4:
    1. Core stack services (`postgres`, `redis`, `api`, `worker`, `ui`) run by default (4GB friendly).
    2. Heavy OpenVAS services (`gvmd`, `ospd-openvas`, `notus-scanner`, `pg-gvm`, `redis-gvm`, feeds)
       are isolated under `profiles: ["openvas"]` with persistent volumes.
    3. All exposed ports in `docker-compose.yml` use `${VAR:-default}` parameterization.
    4. `api/Dockerfile` and `worker/Dockerfile` use `uv` (`ghcr.io/astral-sh/uv`).
    5. Zero DefectDojo references or hardcoded `127.0.0.1` / `localhost` / `/home/...` in application logic.
    """
    compose_path = CTEM_ROOT / "docker-compose.yml"
    assert compose_path.exists()
    compose_text = compose_path.read_text(encoding="utf-8")

    # Verify core services and openvas profile isolation
    for core_svc in ("postgres:", "redis:", "api:", "worker:", "ui:"):
        assert core_svc in compose_text
    assert 'profiles: ["openvas"]' in compose_text
    assert "${UI_PORT:-3000}:${UI_PORT:-3000}" in compose_text
    assert "${API_PORT:-8000}:${API_PORT:-8000}" in compose_text
    assert "${POSTGRES_PORT:-5432}:5432" in compose_text

    # Verify uv package manager in both Python Dockerfiles
    for df_rel in ("api/Dockerfile", "worker/Dockerfile"):
        df_text = (CTEM_ROOT / df_rel).read_text(encoding="utf-8")
        assert "ghcr.io/astral-sh/uv" in df_text
        assert "uv pip install" in df_text

    # Audit application logic (api/app, worker, ui/src) for banned static literals
    app_dirs = [
        CTEM_ROOT / "api" / "app",
        CTEM_ROOT / "worker",
        CTEM_ROOT / "ui" / "src",
    ]
    banned_patterns = [
        re.compile(r"127\.0\.0\.1"),
        re.compile(r"localhost", re.IGNORECASE),
        re.compile(r"defectdojo", re.IGNORECASE),
        re.compile(r"/home/[a-zA-Z0-9_-]+"),
    ]
    for folder in app_dirs:
        for file_path in folder.rglob("*"):
            if not file_path.is_file() or file_path.suffix not in (
                ".py",
                ".ts",
                ".tsx",
            ):
                continue
            content = file_path.read_text(encoding="utf-8")
            for pat in banned_patterns:
                assert not pat.search(content), (
                    f"Constitution violation: pattern '{pat.pattern}' found in {file_path}"
                )


@pytest.mark.asyncio
async def test_t6_2_ip_and_port_change_zero_duplicate_findings(client: AsyncClient):
    """
    Verify T6.2 & US-3:
    Change an asset's IP address and port in the Asset Registry, rescan across multiple scanners,
    and assert 0 duplicate findings are created while validation states remain intact.
    """
    headers = await _auth_headers(client)

    # 1. Create asset at initial IP & port
    create_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "client-erp-gateway",
            "asset_type": "web_url",
            "target": "http://192.168.100.10:8000",
            "ports": "22,443,8000",
            "business_context": ["internet-facing", "pii"],
            "enabled_scanners": ["openvas", "nuclei", "zap", "testssl"],
        },
    )
    assert create_resp.status_code == 201
    asset_id = create_resp.json()["id"]

    # 2. Run initial multi-scanner discovery
    scan1 = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "run_inline": True},
    )
    assert scan1.status_code == 201
    findings_before = (
        await client.get(
            f"/api/v1/findings?asset_id={asset_id}&include_false_positives=true",
            headers=headers,
        )
    ).json()
    initial_count = len(findings_before)
    assert initial_count == 8  # 2 openvas + 2 nuclei + 2 zap + 2 testssl
    initial_ids = {f["id"] for f in findings_before}

    # Mark one finding as false_positive before moving the IP/port
    fp_target_id = findings_before[0]["id"]
    await client.post(
        f"/api/v1/findings/{fp_target_id}/validate",
        headers=headers,
        json={"decision": "false_positive", "note": "WAF blocks this payload"},
    )

    # 3. Change the asset's IP address and ports in the Registry
    update_resp = await client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={
            "target": "http://10.240.88.199:9443",
            "ports": "22,8443,9443",
        },
    )
    assert update_resp.status_code == 200
    assert update_resp.json()["id"] == asset_id

    # 4. Rescan across all 4 scanners -> assert 0 new findings, all 8 updated in place!
    scan2 = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "run_inline": True},
    )
    assert scan2.status_code == 201
    for job in scan2.json():
        assert job["summary"]["new"] == 0, f"Scanner {job['scanner']} created duplicates!"
        assert job["summary"]["updated"] == 2

    findings_after = (
        await client.get(
            f"/api/v1/findings?asset_id={asset_id}&include_false_positives=true",
            headers=headers,
        )
    ).json()
    assert len(findings_after) == initial_count
    assert {f["id"] for f in findings_after} == initial_ids

    # Confirm false_positive suppression persisted across the IP-change rescan
    fp_after = next(f for f in findings_after if f["id"] == fp_target_id)
    assert fp_after["validation_status"] == "false_positive"


@pytest.mark.asyncio
async def test_t6_3_end_to_end_closed_loop_ctem_lifecycle(client: AsyncClient):
    """
    Verify T6.3 Full Closed-Loop CTEM Lifecycle:
    1. Scope: Authorize external client domain `*.fintech-demo.io` in Scope Guard.
    2. Discover: Register asset `https://pay.fintech-demo.io` and run multi-aspect scan.
    3. Prioritize: Inspect CVE-grouped Risk Queue (`CVSS * EPSS * Business * KEV * QoD`) and Executive Dashboard KPIs.
    4. Validate: Validate top P1/KEV exposure (`CVE-2021-44228`) with proof upload.
    5. Mobilize (Open): Verify GitHub Issue ticket is automatically opened and linked.
    6. Mobilize (Remediate & Auto-Close): Simulate patching and rescanning -> verify finding is marked `fixed`,
       GitHub Issue is automatically `closed`, MTTR and Fixed count update on the Executive Dashboard,
       and the immutable Audit Log records every step!
    """
    headers = await _auth_headers(client)

    # Step 1: Scope — Authorize external client domain
    scope_resp = await client.post(
        "/api/v1/scope",
        headers=headers,
        json={
            "pattern": "*.fintech-demo.io",
            "approved_by": "VP of Security",
            "authorization_ref": "PENTEST-2026-99",
            "is_active": True,
        },
    )
    assert scope_resp.status_code == 201

    # Step 2: Discover — Register asset and run Nuclei scan
    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "fintech-payment-api",
            "asset_type": "web_url",
            "target": "https://pay.fintech-demo.io",
            "ports": "443",
            "business_context": ["internet-facing", "pii"],
            "enabled_scanners": ["nuclei"],
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    scan_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "scanners": ["nuclei"], "run_inline": True},
    )
    assert scan_resp.status_code == 201
    assert scan_resp.json()[0]["status"] == "completed"

    # Step 3: Prioritize — Query grouped Risk Queue
    grouped = (await client.get("/api/v1/findings/grouped", headers=headers)).json()
    assert len(grouped) >= 1
    top_group = grouped[0]
    assert top_group["group_key"] == "CVE-2021-44228"
    assert top_group["priority"] == "P1"
    assert top_group["is_kev"] is True
    assert top_group["max_risk_score"] == 100.0
    p1_finding_id = top_group["findings"][0]["id"]

    # Step 4 & 5: Validate with proof -> Auto-create GitHub Issue ticket
    val_resp = await client.post(
        f"/api/v1/findings/{p1_finding_id}/validate",
        headers=headers,
        data={
            "decision": "validated",
            "note": "Verified JNDI lookup callback during live engagement.",
            "provider": "github",
        },
        files={"evidence": ("poc_callback.log", b"GET /Exploit.class 200 OK", "text/plain")},
    )
    assert val_resp.status_code == 200
    ticket = val_resp.json()["ticket"]
    assert ticket is not None
    assert ticket["status"] == "open"
    assert ticket["provider"] == "github"

    # Step 6: Remediate & Rescan -> Auto-close GitHub Issue ticket
    clean_rescan = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "asset_id": asset_id,
            "scanners": ["nuclei"],
            "run_inline": True,
            "options": {"raw_jsonl": "\n"},
        },
    )
    assert clean_rescan.status_code == 201
    assert clean_rescan.json()[0]["summary"]["fixed"] == 2

    # Confirm ticket auto-closed and Dashboard KPIs reflect remediation
    closed_ticket = (
        await client.get(f"/api/v1/tickets/{ticket['id']}", headers=headers)
    ).json()
    assert closed_ticket["status"] == "closed"
    assert closed_ticket["closed_at"] is not None

    dash = (await client.get("/api/v1/dashboard/summary", headers=headers)).json()
    assert dash["fixed_count"] == 2
    assert dash["open_tickets_count"] == 0
    assert dash["closed_tickets_count"] == 1

    # Confirm complete audit trail
    audits = (await client.get("/api/v1/auth/audit-logs", headers=headers)).json()
    audit_actions = {a["action"] for a in audits}
    assert "scope.allowlist.created" in audit_actions
    assert "asset.created" in audit_actions
    assert "scan_job.completed" in audit_actions
    assert "finding.validation.validated" in audit_actions
    assert "ticket.created" in audit_actions
    assert "finding.marked_fixed" in audit_actions
    assert "ticket.auto_closed" in audit_actions
