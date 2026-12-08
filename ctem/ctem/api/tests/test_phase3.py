from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.security import hash_password
from app.db.base import Base
from app.db.models import User, UserRole
from app.db.session import get_db
from app.main import app
from app.services.intel_sync import IntelSyncService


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


@pytest.mark.asyncio
async def test_ip_change_resilience_zero_duplicates(client: AsyncClient):
    """Verify US-3 & T6.2: changing an asset's IP/port and rescanning creates 0 duplicate findings."""
    headers = await _auth_headers(client)

    # 1. Register asset on initial IP & port
    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "dvwa-app",
            "asset_type": "web_url",
            "target": "http://192.168.1.50:8081",
            "ports": "22,8081",
            "business_context": ["internet-facing", "pii"],
            "enabled_scanners": ["nuclei", "openvas"],
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # 2. Run initial scan across Nuclei and OpenVAS
    scan1_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "scanners": ["nuclei", "openvas"], "run_inline": True},
    )
    assert scan1_resp.status_code == 201
    jobs1 = scan1_resp.json()
    assert len(jobs1) == 2
    assert jobs1[0]["summary"]["new"] == 2
    assert jobs1[1]["summary"]["new"] == 2

    findings1 = (await client.get(f"/api/v1/findings?asset_id={asset_id}", headers=headers)).json()
    assert len(findings1) == 4

    # 3. Move target container to a new IP and port in the Asset Registry
    patch_resp = await client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={"target": "http://10.10.99.200:9090", "ports": "22,9090"},
    )
    assert patch_resp.status_code == 200

    # 4. Rescan across Nuclei and OpenVAS -> assert 0 new findings, all 4 updated in place!
    scan2_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "scanners": ["nuclei", "openvas"], "run_inline": True},
    )
    assert scan2_resp.status_code == 201
    jobs2 = scan2_resp.json()
    assert jobs2[0]["summary"]["new"] == 0
    assert jobs2[0]["summary"]["updated"] == 2
    assert jobs2[1]["summary"]["new"] == 0
    assert jobs2[1]["summary"]["updated"] == 2

    findings2 = (await client.get(f"/api/v1/findings?asset_id={asset_id}", headers=headers)).json()
    assert len(findings2) == 4
    # Verify location updated to new IP/port
    nuclei_locs = [f["location"] for f in findings2 if f["scanner"] == "nuclei"]
    assert any("10.10.99.200:9090" in loc for loc in nuclei_locs)


@pytest.mark.asyncio
async def test_easm_subfinder_auto_registers_scoped_child_assets(client: AsyncClient):
    """Verify T3.3: Subfinder+httpx discovers live subdomains and registers them as child assets if in scope."""
    headers = await _auth_headers(client)

    # 1. Authorize *.acme-client.org in scope_allowlist
    await client.post(
        "/api/v1/scope",
        headers=headers,
        json={
            "pattern": "*.acme-client.org",
            "approved_by": "CISO",
            "authorization_ref": "EASM-ROE-01",
            "is_active": True,
        },
    )

    # 2. Create root domain asset
    dom_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "acme-root-domain",
            "asset_type": "domain",
            "target": "acme-client.org",
            "business_context": ["internet-facing"],
            "enabled_scanners": ["subfinder"],
        },
    )
    assert dom_resp.status_code == 201
    dom_id = dom_resp.json()["id"]

    # 3. Trigger Subfinder+httpx scan
    scan_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": dom_id, "scanners": ["subfinder"], "run_inline": True},
    )
    assert scan_resp.status_code == 201
    job = scan_resp.json()[0]
    assert job["status"] == "completed"
    assert job["summary"]["discovered_assets"] == 2

    # 4. Confirm discovered subdomains were registered in /api/v1/assets
    all_assets = (await client.get("/api/v1/assets", headers=headers)).json()
    targets = [a["target"] for a in all_assets]
    assert "https://api.acme-client.org" in targets
    assert "https://staging-portal.acme-client.org" in targets


@pytest.mark.asyncio
async def test_all_nine_scanner_adapters_and_secret_masking(client: AsyncClient):
    """Verify all 9 adapters normalize findings and Gitleaks masks secrets."""
    headers = await _auth_headers(client)

    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "multi-aspect-lab",
            "asset_type": "web_url",
            "target": "http://192.168.50.10:8000",
            "ports": "22,443,8000",
            "business_context": ["internet-facing"],
            "enabled_scanners": [
                "openvas",
                "nmap",
                "nuclei",
                "zap",
                "trivy",
                "semgrep",
                "gitleaks",
                "testssl",
            ],
        },
    )
    asset_id = asset_resp.json()["id"]

    scan_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "run_inline": True},
    )
    assert scan_resp.status_code == 201
    jobs = scan_resp.json()
    assert len(jobs) == 8
    assert all(j["status"] == "completed" for j in jobs)

    findings = (await client.get(f"/api/v1/findings?asset_id={asset_id}", headers=headers)).json()
    scanners_present = {f["scanner"] for f in findings}
    assert scanners_present == {
        "openvas",
        "nmap",
        "nuclei",
        "zap",
        "trivy",
        "semgrep",
        "gitleaks",
        "testssl",
    }

    # Verify Gitleaks masked the raw secret (Constitution §3)
    gitleaks_finding = next(f for f in findings if f["scanner"] == "gitleaks")
    masked = gitleaks_finding["raw_evidence"]["masked_secret"]
    assert "REDACTED" in masked
    assert "AKIAIOSFODNN7EXAMPLE" not in str(gitleaks_finding["raw_evidence"])
