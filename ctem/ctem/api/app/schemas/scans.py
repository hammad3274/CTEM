from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.db.models import ScanJobStatus
from app.schemas.assets import VALID_SCANNERS


class ScanTriggerRequest(BaseModel):
    asset_id: uuid.UUID
    scanners: Optional[List[str]] = Field(
        default=None,
        description="Scanners to run; defaults to the asset's enabled_scanners",
    )
    run_inline: bool = Field(
        default=True,
        description="Execute scan inline within the async worker loop (or set false to enqueue only)",
    )
    run_async: bool = Field(
        default=False,
        description="Launch scan in an async background task and return immediately for live WebSocket streaming",
    )
    options: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional adapter overrides or raw scanner report payload",
    )

    @field_validator("scanners")
    @classmethod
    def validate_scanners(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        cleaned: List[str] = []
        for s in v:
            norm = s.strip().lower()
            if not norm:
                continue
            if norm not in VALID_SCANNERS:
                allowed = ", ".join(sorted(VALID_SCANNERS))
                raise ValueError(f"Unsupported scanner '{norm}'. Allowed: {allowed}")
            if norm not in cleaned:
                cleaned.append(norm)
        return cleaned


class ScanJobRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: Optional[str] = None
    asset_target: Optional[str] = None
    scanner: str
    status: ScanJobStatus
    external_task_id: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    summary: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    created_at: datetime
