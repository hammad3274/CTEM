from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.security import hash_password
from app.db.models import User, UserRole
from app.db.session import AsyncSessionLocal, get_db
from app.routers import assets, auth, dashboard, findings, scans, scheduler, scope, tickets
from app.services.intel_sync import IntelSyncService
from app.services.scan_orchestrator import register_ticket_closer_hook
from app.services.scheduler import PlatformSchedulerService
from app.services.ticket_service import _scan_orchestrator_ticket_closer

logging.basicConfig(level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO))
logger = logging.getLogger("ctem.api")

# Register Phase 4 TicketService auto-close hook with Phase 3 ScanOrchestrator
register_ticket_closer_hook(_scan_orchestrator_ticket_closer)


async def bootstrap_platform_state() -> None:
    """Idempotently bootstrap initial admin user and baseline threat-intel cache."""
    try:
        async with AsyncSessionLocal() as db:
            admin_email = settings.BOOTSTRAP_ADMIN_EMAIL.strip().lower()
            result = await db.execute(select(User).where(User.email == admin_email))
            existing = result.scalar_one_or_none()
            if existing is None:
                admin_user = User(
                    email=admin_email,
                    password_hash=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
                    role=UserRole.admin,
                    is_active=True,
                )
                db.add(admin_user)
                await db.flush()
                await record_audit_log(
                    db,
                    actor_id=admin_user.id,
                    action="system.bootstrap.admin_created",
                    resource_type="user",
                    resource_id=admin_user.id,
                    metadata={"email": admin_email, "role": UserRole.admin.value},
                )
                logger.info("Bootstrapped initial admin user: %s", admin_email)

            await IntelSyncService.ensure_baseline_seeded(db)
            await db.commit()
    except Exception as exc:
        logger.warning(
            "Skipping startup bootstrap (database migrations may not have run yet): %s", exc
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    await bootstrap_platform_state()
    scheduler_task = asyncio.create_task(PlatformSchedulerService.run_background_loop())
    try:
        yield
    finally:
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title=settings.PROJECT_NAME,
    version="2.0.0",
    description=(
        "Portable Continuous Threat Exposure Management (CTEM) Platform v2 API — "
        "Scope -> Discover -> Prioritize -> Validate -> Mobilize"
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(assets.router, prefix=settings.API_V1_STR)
app.include_router(scope.router, prefix=settings.API_V1_STR)
app.include_router(scans.router, prefix=settings.API_V1_STR)
app.include_router(findings.router, prefix=settings.API_V1_STR)
app.include_router(tickets.router, prefix=settings.API_V1_STR)
app.include_router(tickets.validations_router, prefix=settings.API_V1_STR)
app.include_router(scheduler.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)
app.include_router(scans.ws_router)


@app.get("/health", tags=["System"])
@app.get(f"{settings.API_V1_STR}/health", tags=["System"])
async def health_check(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Liveness and database connectivity probe."""
    await db.execute(text("SELECT 1"))
    return {
        "status": "ok",
        "service": settings.PROJECT_NAME,
        "version": "2.0.0",
        "environment": settings.ENVIRONMENT,
        "database": "connected",
    }
