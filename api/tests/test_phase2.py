from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.scope_guard import ScopeBlockedError, ScopeGuard
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import FindingPriority, FindingSeverity, User, UserRole
from app.db.session import get_db
from app.main import app
from app.services.intel_sync import IntelSyncService
from app.services.risk_engine import RiskScoringService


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
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_scope_guard_rfc1918_and_allowlist(client: AsyncClient, db_session: AsyncSession):
    headers = await _auth_headers(client)

    # 1. RFC1918 private target is allowed in lab mode
    priv_res = await ScopeGuard.verify(db_session, "http://192.168.1.50:8080/login")
    assert priv_res.allowed is True
    assert priv_res.extracted_host == "192.168.1.50"

    # 2. Public IP and external domain are blocked by default
    with pytest.raises(ScopeBlockedError):
        await ScopeGuard.verify(db_session, "https://app.client-target.org:8443")

    with pytest.raises(ScopeBlockedError):
        await ScopeGuard.verify(db_session, "203.0.113.42")

    # 3. Authorize *.client-target.org and 203.0.113.0/24 via /api/v1/scope
    scope_resp = await client.post(
        "/api/v1/scope",
        headers=headers,
        json={
            "pattern": "*.client-target.org",
            "approved_by": "CISO Jane Doe",
            "authorization_ref": "ROE-2026-001",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            "is_active": True,
        },
    )
    assert scope_resp.status_code == 201

    cidr_resp = await client.post(
        "/api/v1/scope",
        headers=headers,
        json={
            "pattern": "203.0.113.0/24",
            "approved_by": "CISO Jane Doe",
            "authorization_ref": "ROE-2026-002",
            "is_active": True,
        },
    )
    assert cidr_resp.status_code == 201

    # 4. Verify external subdomain and public IP inside allowlisted CIDR now pass ScopeGuard
    check_domain = await client.post(
        "/api/v1/scope/check",
        headers=headers,
        json={"target": "https://api.client-target.org/v1", "asset_type": "web_url"},
    )
    assert check_domain.status_code == 200
    assert check_domain.json()["allowed"] is True
    assert check_domain.json()["matched_pattern"] == "*.client-target.org"

    check_ip = await client.post(
        "/api/v1/scope/check",
        headers=headers,
        json={"target": "203.0.113.42", "asset_type": "host_ip"},
    )
    assert check_ip.status_code == 200
    assert check_ip.json()["allowed"] is True
    assert check_ip.json()["matched_pattern"] == "203.0.113.0/24"


def test_risk_scoring_formula_and_non_cve_floor():
    # Case 1: KEV + High EPSS + internet-facing + OpenVAS QoD 99%
    # CVSS=9.8 * EPSS=0.95 * Business=2.0 * KEV=2.0 * QoDWeight(0.995) * 2.5 = 92.63 -> P1
    b1 = RiskScoringService.calculate(
        cvss_score=9.8,
        severity=FindingSeverity.Critical,
        epss_score=0.95,
        is_kev=True,
        business_context=["internet-facing", "pii"],
        qod=99,
    )
    assert b1.business_multiplier == 2.0
    assert b1.kev_boost == 2.0
    assert b1.qod_weight == 0.995
    assert b1.risk_score == 92.63
    assert b1.priority == FindingPriority.P1

    # Case 2: Non-CVE finding (e.g., Gitleaks secret or ZAP XSS) -> EPSS floor 0.02 + severity fallback
    # High severity fallback CVSS=8.0 * EPSS floor=0.02 * Business(pii=1.8) * KEV=1.0 * QoD=1.0 * 2.5 = 0.72 -> P4
    b2 = RiskScoringService.calculate(
        cvss_score=None,
        severity=FindingSeverity.High,
        epss_score=0.0,
        is_kev=False,
        business_context=["pii"],
        qod=100,
    )
    assert b2.base_cvss == 8.0
    assert b2.epss_factor == 0.02
    assert b2.business_multiplier == 1.8
    assert b2.risk_score == 0.72
    assert b2.priority == FindingPriority.P4


@pytest.mark.asyncio
async def test_assets_findings_grouped_and_dynamic_recalculation(client: AsyncClient):
    headers = await _auth_headers(client)

    # 1. Create an asset with internal-dev business context (multiplier 0.5)
    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "core-gateway",
            "asset_type": "web_url",
            "target": "http://10.10.20.15:9000",
            "ports": "9000,9443",
            "business_context": ["internal-dev"],
            "enabled_scanners": ["nuclei", "openvas", "nmap"],
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]
    assert asset_resp.json()["business_multiplier"] == 0.5

    # 2. Ingest a finding for CVE-2024-3094 (in baseline intel_cache: EPSS=0.8910, in_kev=False)
    # CVSS=10.0 * EPSS=0.8910 * Business(0.5) * KEV(1.0) * QoD(1.0) * 2.5 = 11.14 -> P3
    finding_resp = await client.post(
        "/api/v1/findings",
        headers=headers,
        json={
            "asset_id": asset_id,
            "scanner": "nuclei",
            "fingerprint": "f" * 64,
            "title": "XZ Utils Backdoor (CVE-2024-3094)",
            "severity": "Critical",
            "cvss_score": 10.0,
            "cves": ["CVE-2024-3094"],
            "qod": 100,
            "location": "10.10.20.15:22",
        },
    )
    assert finding_resp.status_code == 201
    f_data = finding_resp.json()
    assert f_data["risk_score"] == 11.14
    assert f_data["priority"] == "P3"

    # 3. Change asset's IP/port AND promote business_context to ["internet-facing"] (multiplier 2.0)
    # New score: 10.0 * 0.8910 * 2.0 * 1.0 * 1.0 * 2.5 = 44.55 -> P1!
    patch_resp = await client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={
            "target": "http://10.10.99.200:9090",
            "business_context": ["internet-facing"],
        },
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["id"] == asset_id
    assert patch_resp.json()["business_multiplier"] == 2.0

    # 4. Verify finding was recalculated in-place without duplication and grouped endpoint works
    grouped_resp = await client.get("/api/v1/findings/grouped", headers=headers)
    assert grouped_resp.status_code == 200
    groups = grouped_resp.json()
    assert len(groups) == 1
    assert groups[0]["group_key"] == "CVE-2024-3094"
    assert groups[0]["max_risk_score"] == 44.55
    assert groups[0]["priority"] == "P1"
    assert groups[0]["finding_count"] == 1
    assert groups[0]["risk_breakdown"]["business_multiplier"] == 2.0
