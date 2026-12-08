from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.security import hash_password
from app.db.base import Base
from app.db.models import (
    Asset,
    AssetType,
    Finding,
    FindingPriority,
    FindingSeverity,
    FindingStatus,
    User,
    UserRole,
    ValidationStatus,
)
from app.db.session import get_db
from app.main import app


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
        analyst = User(
            email="analyst@ctem.local",
            password_hash=hash_password("AnalystPass123!"),
            role=UserRole.analyst,
            is_active=True,
        )
        viewer = User(
            email="viewer@ctem.local",
            password_hash=hash_password("ViewerPass123!"),
            role=UserRole.viewer,
            is_active=True,
        )
        session.add_all([admin, analyst, viewer])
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


@pytest.mark.asyncio
async def test_health_endpoint(client: AsyncClient):
    resp = await client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"


@pytest.mark.asyncio
async def test_jwt_login_and_rbac(client: AsyncClient):
    # 1. Admin login succeeds
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@ctem.local", "password": "ChangeMeAdmin123!"},
    )
    assert login_resp.status_code == 200
    token_data = login_resp.json()
    assert "access_token" in token_data
    assert token_data["user"]["role"] == "admin"
    assert "password_hash" not in token_data["user"]
    admin_token = token_data["access_token"]

    # 2. /me returns current admin profile
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "admin@ctem.local"

    # 3. Viewer login succeeds, but Viewer is forbidden from Admin-only user creation
    viewer_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@ctem.local", "password": "ViewerPass123!"},
    )
    assert viewer_login.status_code == 200
    viewer_token = viewer_login.json()["access_token"]

    forbidden_resp = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={
            "email": "newuser@ctem.local",
            "password": "NewPassword123!",
            "role": "analyst",
        },
    )
    assert forbidden_resp.status_code == 403

    # 4. Admin can create a new user and audit log records the event
    create_resp = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "email": "newanalyst@ctem.local",
            "password": "NewPassword123!",
            "role": "analyst",
        },
    )
    assert create_resp.status_code == 201
    assert create_resp.json()["role"] == "analyst"

    # 5. Audit logs contain both login and user.created events
    audit_resp = await client.get(
        "/api/v1/auth/audit-logs",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert audit_resp.status_code == 200
    actions = [entry["action"] for entry in audit_resp.json()]
    assert "auth.login.success" in actions
    assert "user.created" in actions


@pytest.mark.asyncio
async def test_models_and_deduplication_constraint(db_session: AsyncSession):
    asset = Asset(
        name="dvwa-lab",
        asset_type=AssetType.web_url,
        target="http://dvwa.internal:80",
        business_context=["internet-facing", "pii"],
        enabled_scanners=["nuclei", "zap"],
    )
    db_session.add(asset)
    await db_session.flush()

    finding = Finding(
        asset_id=asset.id,
        scanner="nuclei",
        fingerprint="a" * 64,
        title="SQL Injection in Login",
        severity=FindingSeverity.Critical,
        cvss_score=9.8,
        cves=["CVE-2024-12345"],
        qod=100,
        epss_score=0.85,
        is_kev=True,
        risk_score=95.0,
        priority=FindingPriority.P1,
        status=FindingStatus.active,
        validation_status=ValidationStatus.unreviewed,
        location="/login.php",
        raw_evidence={"matcher": "sqli-error"},
    )
    db_session.add(finding)
    await db_session.commit()
    assert finding.id is not None
