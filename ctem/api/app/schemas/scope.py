from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import AssetType


class ScopeAllowlistCreate(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=255)
    approved_by: str = Field(..., min_length=1, max_length=255)
    authorization_ref: str = Field(..., min_length=1, max_length=255)
    expires_at: Optional[datetime] = None
    is_active: bool = True


class ScopeAllowlistUpdate(BaseModel):
    pattern: Optional[str] = Field(default=None, min_length=1, max_length=255)
    approved_by: Optional[str] = Field(default=None, min_length=1, max_length=255)
    authorization_ref: Optional[str] = Field(default=None, min_length=1, max_length=255)
    expires_at: Optional[datetime] = None
    is_active: Optional[bool] = None


class ScopeAllowlistRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    pattern: str
    approved_by: str
    authorization_ref: str
    expires_at: Optional[datetime] = None
    is_active: bool
    created_at: datetime


class ScopeCheckRequest(BaseModel):
    target: str = Field(..., min_length=1)
    asset_type: Optional[AssetType] = None


class ScopeCheckResponse(BaseModel):
    allowed: bool
    target: str
    extracted_host: str
    reason: str
    matched_allowlist_id: Optional[uuid.UUID] = None
    matched_pattern: Optional[str] = None
