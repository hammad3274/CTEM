from __future__ import annotations

import uuid
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.db.models import AssetType

VALID_BUSINESS_CONTEXT_TAGS = {
    "internet-facing",
    "pii",
    "internal-prod",
    "internal-dev",
}

VALID_SCANNERS = {
    "openvas",
    "nuclei",
    "trivy",
    "nmap",
    "zap",
    "subfinder",
    "semgrep",
    "gitleaks",
    "testssl",
}


class AssetBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    asset_type: AssetType
    target: str = Field(..., min_length=1)
    ports: Optional[str] = Field(default=None, max_length=255)
    business_context: List[str] = Field(default_factory=list)
    enabled_scanners: List[str] = Field(default_factory=list)
    schedule_cron: Optional[str] = Field(default=None, max_length=100)

    @field_validator("business_context")
    @classmethod
    def validate_business_context(cls, v: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in v:
            tag = item.strip().lower()
            if not tag:
                continue
            if tag not in VALID_BUSINESS_CONTEXT_TAGS:
                allowed = ", ".join(sorted(VALID_BUSINESS_CONTEXT_TAGS))
                raise ValueError(
                    f"Invalid business_context tag '{tag}'. Allowed: {allowed}"
                )
            if tag not in cleaned:
                cleaned.append(tag)
        return cleaned

    @field_validator("enabled_scanners")
    @classmethod
    def validate_enabled_scanners(cls, v: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in v:
            scanner = item.strip().lower()
            if not scanner:
                continue
            if scanner not in VALID_SCANNERS:
                allowed = ", ".join(sorted(VALID_SCANNERS))
                raise ValueError(f"Invalid scanner '{scanner}'. Allowed: {allowed}")
            if scanner not in cleaned:
                cleaned.append(scanner)
        return cleaned


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    asset_type: Optional[AssetType] = None
    target: Optional[str] = Field(default=None, min_length=1)
    ports: Optional[str] = Field(default=None, max_length=255)
    business_context: Optional[List[str]] = None
    enabled_scanners: Optional[List[str]] = None
    schedule_cron: Optional[str] = Field(default=None, max_length=100)

    @field_validator("business_context")
    @classmethod
    def validate_business_context(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        return AssetBase.validate_business_context(v)

    @field_validator("enabled_scanners")
    @classmethod
    def validate_enabled_scanners(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        return AssetBase.validate_enabled_scanners(v)


class AssetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    asset_type: AssetType
    target: str
    ports: Optional[str] = None
    business_context: List[str]
    enabled_scanners: List[str]
    schedule_cron: Optional[str] = None
    business_multiplier: float = 1.0
    created_at: datetime
    updated_at: datetime
