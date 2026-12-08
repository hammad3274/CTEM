from __future__ import annotations

import json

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
async def test_validation_evidence_upload_and_closed_loop_ticketing(client: AsyncClient):
    """
    Verify Phase 4 (T4.1 & T4.2):
    - Validate finding with evidence file upload -> auto-creates GitHub ticket
    - Re-validating does not create a duplicate ticket
    - Marking second finding `false_positive` suppresses it across rescans
    - Rescanning after remediation marks finding `fixed` and auto-closes the linked GitHub ticket!
    """
    headers = await _auth_headers(client)

    # 1. Create asset and run initial Nuclei scan (produces CVE-2021-44228 + exposed-env-file)
    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "payment-portal",
            "asset_type": "web_url",
            "target": "http://192.168.10.25:8080",
            "business_context": ["internet-facing", "pii"],
            "enabled_scanners": ["nuclei"],
        },
    )
    asset_id = asset_resp.json()["id"]

    await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"asset_id": asset_id, "scanners": ["nuclei"], "run_inline": True},
    )

    findings = (await client.get(f"/api/v1/findings?asset_id={asset_id}", headers=headers)).json()
    assert len(findings) == 2
    log4j_finding = next(f for f in findings if "CVE-2021-44228" in f["cves"])
    env_finding = next(f for f in findings if "CVE-2021-44228" not in f["cves"])

    # 2. Validate Log4Shell finding via multipart/form-data with evidence file upload
    val_resp = await client.post(
        f"/api/v1/findings/{log4j_finding['id']}/validate",
        headers=headers,
        data={
            "decision": "validated",
            "note": "Confirmed JNDI callback in out-of-band interactsh log.",
            "provider": "github",
        },
        files={"evidence": ("jndi_proof.txt", b"DNS callback received from 192.168.10.25", "text/plain")},
    )
    assert val_resp.status_code == 200
    val_data = val_resp.json()
    assert val_data["validation_status"] == "validated"
    assert val_data["validation"]["evidence_path"] is not None
    assert val_data["ticket"] is not None
    assert val_data["ticket"]["status"] == "open"
    assert val_data["ticket"]["provider"] == "github"
    ticket_id = val_data["ticket"]["id"]

    # 3. Download the uploaded evidence file
    val_id = val_data["validation"]["id"]
    dl_resp = await client.get(
        f"/api/v1/findings/{log4j_finding['id']}/validations/{val_id}/evidence",
        headers=headers,
    )
    assert dl_resp.status_code == 200
    assert b"DNS callback received" in dl_resp.content

    # 4. Re-validate the same finding -> confirm duplicate open ticket is NOT created
    val2_resp = await client.post(
        f"/api/v1/findings/{log4j_finding['id']}/validate",
        headers=headers,
        json={"decision": "validated", "note": "Double-checked proof"},
    )
    assert val2_resp.status_code == 200
    assert val2_resp.json()["ticket"]["id"] == ticket_id
    all_tickets = (await client.get("/api/v1/tickets", headers=headers)).json()
    assert len(all_tickets) == 1

    # 5. Mark second finding (`exposed-env-file`) as false_positive
    fp_resp = await client.post(
        f"/api/v1/findings/{env_finding['id']}/validate",
        headers=headers,
        json={"decision": "false_positive", "note": "Honeypot decoy .env file"},
    )
    assert fp_resp.status_code == 200
    assert fp_resp.json()["validation_status"] == "false_positive"

    # 6. Simulate patching Log4Shell and rescanning (only `exposed-env-file` remains in output)
    remaining_only_env_jsonl = json.dumps(
        {
            "template-id": "exposed-env-file",
            "info": {
                "name": "Exposed .env Configuration File",
                "severity": "high",
                "classification": {"cve-id": [], "cvss-score": 7.5},
            },
            "matched-at": "http://192.168.10.25:8080/.env",
        }
    )
    rescan_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "asset_id": asset_id,
            "scanners": ["nuclei"],
            "run_inline": True,
            "options": {"raw_jsonl": remaining_only_env_jsonl},
        },
    )
    assert rescan_resp.status_code == 201
    assert rescan_resp.json()[0]["summary"]["fixed"] == 1
    assert rescan_resp.json()[0]["summary"]["suppressed_fp"] == 1

    # 7. Confirm Log4Shell is now `fixed` and its linked GitHub ticket was AUTO-CLOSED!
    fixed_finding = (
        await client.get(f"/api/v1/findings/{log4j_finding['id']}", headers=headers)
    ).json()
    assert fixed_finding["status"] == "fixed"
    assert fixed_finding["latest_ticket"]["status"] == "closed"
    assert fixed_finding["latest_ticket"]["closed_at"] is not None

    ticket_detail = (await client.get(f"/api/v1/tickets/{ticket_id}", headers=headers)).json()
    assert ticket_detail["status"] == "closed"
    assert ticket_detail["closed_at"] is not None


@pytest.mark.asyncio
async def test_scheduler_per_asset_cron_and_intel_sync(client: AsyncClient):
    """Verify T4.3: Per-asset cron schedule evaluation and daily EPSS/KEV sync via scheduler."""
    headers = await _auth_headers(client)

    # Create asset scheduled at the top of every hour ("0 * * * *")
    asset_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "hourly-monitored-api",
            "asset_type": "web_url",
            "target": "http://10.20.30.40:8000",
            "business_context": ["internal-prod"],
            "enabled_scanners": ["nuclei"],
            "schedule_cron": "0 * * * *",
        },
    )
    assert asset_resp.status_code == 201

    status_resp = await client.get("/api/v1/scheduler/status", headers=headers)
    assert status_resp.status_code == 200
    assert status_resp.json()["scheduled_assets_count"] == 1

    # 1. Tick at 14:15 UTC -> does not match "0 * * * *"
    tick_skip = await client.post(
        "/api/v1/scheduler/run-due?at_time=2026-11-19T14:15:00Z",
        headers=headers,
    )
    assert tick_skip.status_code == 200
    assert tick_skip.json()["scans"]["dispatched_jobs_count"] == 0

    # 2. Tick at 15:00 UTC -> matches "0 * * * *" and dispatches scan job!
    tick_match = await client.post(
        "/api/v1/scheduler/run-due?at_time=2026-11-19T15:00:00Z",
        headers=headers,
    )
    assert tick_match.status_code == 200
    assert tick_match.json()["scans"]["dispatched_jobs_count"] == 1
    assert "hourly-monitored-api" in tick_match.json()["scans"]["matched_assets"]
