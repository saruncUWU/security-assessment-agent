from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    target_id: str = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[a-z0-9_]+$",
        description="内置靶场 ID，例如 shop_backend",
    )

