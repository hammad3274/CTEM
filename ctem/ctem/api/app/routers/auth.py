from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    require_admin,
    require_viewer,
    verify_password,
)
from app.db.models import AuditLog, User
from app.db.session import get_db
from app.schemas.auth import (
    AuditLogRead,
    LoginRequest,
    TokenResponse,
    UserCreate,
    UserRead,
    UserUpdate,
)

router = APIRouter(prefix="/auth", tags=["Authentication & RBAC"])


async def _authenticate_user(
    db: AsyncSession, email: str, password: str
) -> User:
    normalized_email = email.strip().lower()
    result = await db.execute(select(User).where(User.email == normalized_email))
    user = result.scalar_one_or_none()

    if user is None or not verify_password(password, user.password_hash):
        await record_audit_log(
            db,
            action="auth.login.failed",
            resource_type="user",
            actor_id=user.id if user else None,
            metadata={"email": normalized_email},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        await record_audit_log(
            db,
            action="auth.login.blocked_inactive",
            resource_type="user",
            actor_id=user.id,
            resource_id=user.id,
            metadata={"email": normalized_email},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    await record_audit_log(
        db,
        action="auth.login.success",
        resource_type="user",
        actor_id=user.id,
        resource_id=user.id,
        metadata={"email": user.email, "role": user.role.value},
        commit=True,
    )
    return user


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Authenticate with email & password and receive a signed JWT access token."""
    user = await _authenticate_user(db, payload.email, payload.password)
    access_token = create_access_token(
        subject=user.id,
        role=user.role,
        extra_claims={"email": user.email},
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserRead.model_validate(user),
    )


@router.post("/token", response_model=TokenResponse)
async def login_oauth2_form(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """OAuth2-compatible token endpoint for interactive OpenAPI documentation."""
    user = await _authenticate_user(db, form_data.username, form_data.password)
    access_token = create_access_token(
        subject=user.id,
        role=user.role,
        extra_claims={"email": user.email},
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserRead.model_validate(user),
    )


@router.get("/me", response_model=UserRead)
async def get_me(
    current_user: User = Depends(require_viewer),
) -> UserRead:
    """Return the currently authenticated user's profile and RBAC role."""
    return UserRead.model_validate(current_user)


@router.get("/users", response_model=List[UserRead])
async def list_users(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
) -> List[UserRead]:
    """List all platform users (Admin only)."""
    result = await db.execute(select(User).order_by(User.created_at.asc()))
    users = result.scalars().all()
    return [UserRead.model_validate(u) for u in users]


@router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    db: AsyncSession = Depends(get_db),
    current_admin: User = Depends(require_admin),
) -> UserRead:
    """Create a new platform user with an assigned RBAC role (Admin only)."""
    normalized_email = payload.email.strip().lower()
    existing = await db.execute(select(User).where(User.email == normalized_email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"User with email '{normalized_email}' already exists",
        )

    user = User(
        email=normalized_email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=payload.is_active,
    )
    db.add(user)
    await db.flush()

    await record_audit_log(
        db,
        actor_id=current_admin.id,
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        metadata={
            "email": user.email,
            "role": user.role.value,
            "is_active": user.is_active,
        },
    )
    await db.commit()
    await db.refresh(user)
    return UserRead.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserRead)
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_admin: User = Depends(require_admin),
) -> UserRead:
    """Update a user's RBAC role, active status, or password (Admin only)."""
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    changes: dict[str, object] = {}
    if payload.role is not None and payload.role != user.role:
        changes["role"] = {"from": user.role.value, "to": payload.role.value}
        user.role = payload.role
    if payload.is_active is not None and payload.is_active != user.is_active:
        changes["is_active"] = {"from": user.is_active, "to": payload.is_active}
        user.is_active = payload.is_active
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changes["password_Reset"] = True

    await record_audit_log(
        db,
        actor_id=current_admin.id,
        action="user.updated",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": user.email, "changes": changes},
    )
    await db.commit()
    await db.refresh(user)
    return UserRead.model_validate(user)


@router.get("/audit-logs", response_model=List[AuditLogRead])
async def list_audit_logs(
    action: Optional[str] = Query(default=None, description="Filter by action name"),
    resource_type: Optional[str] = Query(default=None, description="Filter by resource type"),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[AuditLogRead]:
    """Inspect the immutable platform audit log."""
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)

    result = await db.execute(stmt)
    logs = result.scalars().all()
    return [AuditLogRead.model_validate(entry) for entry in logs]
