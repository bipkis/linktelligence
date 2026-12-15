"""Typed models for the real remediation execution control plane.

This module defines data contracts only. It does not expose an API or execute
package-manager commands.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


ExecutionStatus = Literal[
    "queued",
    "claimed",
    "preflight",
    "running",
    "verifying",
    "succeeded",
    "failed",
    "blocked",
    "stale",
    "cancelled",
    "expired",
    "interrupted_needs_reconciliation",
]


class ExecutionPackage(BaseModel):
    """One exact package upgrade included in an approved APT transaction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    package: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$",
    )
    action: Literal["upgrade"]
    current_version: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[0-9A-Za-z.+:~_-]+$",
    )
    target_version: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[0-9A-Za-z.+:~_-]+$",
    )


class ExecutionJob(BaseModel):
    """Immutable job snapshot plus its separately tracked execution lifecycle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str
    authorization_id: str
    approval_id: str
    simulation_id: str
    plan_id: str

    asset_key: str
    executor_id: str
    machine_id: str

    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    transaction_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str = Field(min_length=1, max_length=128)

    idempotency_key: str = Field(min_length=8, max_length=128)
    status: ExecutionStatus

    transaction: list[ExecutionPackage] = Field(min_length=1, max_length=100)
    claim_id: str | None = None
    worker_version: str = ""

    created_at: datetime
    updated_at: datetime
    claimed_at: datetime | None = None
    heartbeat_at: datetime | None = None
    lease_expires_at: datetime | None = None
    expires_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None

    result: dict[str, Any] = Field(default_factory=dict)
    result_digest: str = ""
    error_summary: str = ""

    @model_validator(mode="after")
    def validate_transaction_packages(self) -> "ExecutionJob":
        names = [item.package for item in self.transaction]
        if len(names) != len(set(names)):
            raise ValueError("execution transaction contains duplicate package names")
        return self
