from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_log
from app.core.security import require_analyst, require_viewer
from app.db.models import Asset, AssetType, User
from app.db.session import get_db
from app.schemas.assets import AssetCreate, AssetRead, AssetUpdate
from app.services.risk_engine import RiskScoringService

router = APIRouter(prefix="/assets", tags=["Assets"])


def _to_asset_read(asset: Asset) -> AssetRead:
    data = AssetRead.model_validate(asset)
    data.business_multiplier = RiskScoringService.resolve_business_multiplier(
        asset.business_context
    )
    return data


@router.get("", response_model=List[AssetRead])
async def list_assets(
    asset_type: Optional[AssetType] = Query(default=None),
    tag: Optional[str] = Query(default=None, description="Filter by business_context tag"),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> List[AssetRead]:
    """List all registered assets in the dynamic Asset Registry."""
    stmt = select(Asset).order_by(Asset.created_at.desc())
    if asset_type is not None:
        stmt = stmt.where(Asset.asset_type == asset_type)

    rows = (await db.execute(stmt)).scalars().all()
    if tag:
        norm_tag = tag.strip().lower()
        rows = [
            a
            for a in rows
            if norm_tag in [str(t).lower() for t in (a.business_context or [])]
        ]
    return [_to_asset_read(a) for a in rows]


@router.get("/{asset_id}", response_model=AssetRead)
async def get_asset(
    asset_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
) -> AssetRead:
    """Retrieve a single asset by its immutable UUID."""
    asset = (
        await db.execute(select(Asset).where(Asset.id == asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return _to_asset_read(asset)


@router.post("", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetRead:
    """Register a new scannable asset with Business Context and enabled scanners."""
    existing = (
        await db.execute(select(Asset).where(Asset.name == payload.name.strip()))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset with name '{payload.name.strip()}' already exists",
        )

    asset = Asset(
        name=payload.name.strip(),
        asset_type=payload.asset_type,
        target=payload.target.strip(),
        ports=payload.ports.strip() if payload.ports else None,
        business_context=payload.business_context,
        enabled_scanners=payload.enabled_scanners,
        schedule_cron=payload.schedule_cron.strip() if payload.schedule_cron else None,
    )
    db.add(asset)
    await db.flush()

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="asset.created",
        resource_type="asset",
        resource_id=asset.id,
        metadata={
            "name": asset.name,
            "asset_type": asset.asset_type.value,
            "target": asset.target,
            "ports": asset.ports,
            "business_context": asset.business_context,
            "enabled_scanners": asset.enabled_scanners,
        },
    )
    await db.commit()
    await db.refresh(asset)
    return _to_asset_read(asset)


@router.patch("/{asset_id}", response_model=AssetRead)
@router.put("/{asset_id}", response_model=AssetRead)
async def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetRead:
    """Update an asset's target IP/port, Business Context, or scanners without changing its UUID (US-3, FR-4)."""
    asset = (
        await db.execute(select(Asset).where(Asset.id == asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    changes: dict[str, object] = {}
    context_changed = False

    if payload.name is not None and payload.name.strip() != asset.name:
        dup = (
            await db.execute(
                select(Asset).where(
                    Asset.name == payload.name.strip(),
                    Asset.id != asset_id,
                )
            )
        ).scalar_one_or_none()
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Asset with name '{payload.name.strip()}' already exists",
            )
        changes["name"] = {"from": asset.name, "to": payload.name.strip()}
        asset.name = payload.name.strip()

    if payload.asset_type is not None and payload.asset_type != asset.asset_type:
        changes["asset_type"] = {
            "from": asset.asset_type.value,
            "to": payload.asset_type.value,
        }
        asset.asset_type = payload.asset_type

    if payload.target is not None and payload.target.strip() != asset.target:
        changes["target"] = {"from": asset.target, "to": payload.target.strip()}
        asset.target = payload.target.strip()

    if payload.ports is not None and payload.ports != asset.ports:
        cleaned_ports = payload.ports.strip() if payload.ports.strip() else None
        changes["ports"] = {"from": asset.ports, "to": cleaned_ports}
        asset.ports = cleaned_ports

    if payload.business_context is not None and payload.business_context != asset.business_context:
        changes["business_context"] = {
            "from": asset.business_context,
            "to": payload.business_context,
        }
        asset.business_context = payload.business_context
        context_changed = True

    if payload.enabled_scanners is not None and payload.enabled_scanners != asset.enabled_scanners:
        changes["enabled_scanners"] = {
            "from": asset.enabled_scanners,
            "to": payload.enabled_scanners,
        }
        asset.enabled_scanners = payload.enabled_scanners

    if payload.schedule_cron is not None and payload.schedule_cron != asset.schedule_cron:
        cleaned_cron = payload.schedule_cron.strip() if payload.schedule_cron.strip() else None
        changes["schedule_cron"] = {"from": asset.schedule_cron, "to": cleaned_cron}
        asset.schedule_cron = cleaned_cron

    recalculated_count = 0
    if context_changed:
        recalculated_count = await RiskScoringService.recalculate_for_asset(db, asset.id)
        changes["findings_recalculated"] = recalculated_count

    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="asset.updated",
        resource_type="asset",
        resource_id=asset.id,
        metadata={"name": asset.name, "changes": changes},
    )
    await db.commit()
    await db.refresh(asset)
    return _to_asset_read(asset)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> None:
    """Delete an asset and its associated scan jobs and findings."""
    asset = (
        await db.execute(select(Asset).where(Asset.id == asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    asset_name = asset.name
    asset_target = asset.target
    await db.delete(asset)
    await record_audit_log(
        db,
        actor_id=current_user.id,
        action="asset.deleted",
        resource_type="asset",
        resource_id=asset_id,
        metadata={"name": asset_name, "target": asset_target},
    )
    await db.commit()
