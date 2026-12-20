"""Input models for the unified platform API."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator


class TopologyAssetMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: int = Field(ge=0)
    hostname: str = Field(default="", max_length=255)
    ip: str = Field(default="", max_length=128)
    ip_addresses: list[str] = Field(default_factory=list, max_length=32)
    mac_address: str = Field(default="", max_length=64)
    mac_addresses: list[str] = Field(default_factory=list, max_length=32)
    machine_id: str = Field(default="", max_length=128)
    node_type: str = Field(default="", max_length=64)
    os_name: str = Field(default="", max_length=255)
    os_version: str = Field(default="", max_length=255)


class EdgeEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    link: Literal["lldp", "fdb", "inventory", "collapsed_core", "unknown"]
    bandwidth: Literal["measured", "node_hint", "default", "unknown"] = "unknown"
    throughput: Literal["measured", "default", "unknown"] = "unknown"
    observed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_observation(self):
        measured = "measured" in (self.bandwidth, self.throughput)
        if measured and self.link not in {"lldp", "inventory"}:
            raise ValueError("Measured metrics require an identified LLDP or inventory link")
        if (measured or self.link in {"lldp", "fdb"}) and not self.observed_at:
            raise ValueError("Link observations require a timestamp with timezone")
        if self.observed_at and self.observed_at > datetime.now(timezone.utc):
            raise ValueError("Link observations cannot be in the future")
        return self


class PlatformEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: int = Field(strict=True)
    target: int = Field(strict=True)
    bandwidth: int = Field(strict=True, gt=0)
    throughput: int = Field(strict=True, ge=0)
    evidence: EdgeEvidence | None = None


class CollectorInterface(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-zA-Z0-9_.][a-zA-Z0-9_.:-]{0,14}$")
    kind: Literal["adapter", "virtual", "wifi"]
    state: Literal["up", "down", "unknown"]
    speed_mbps: int | None = Field(default=None, strict=True, gt=0, le=10_000_000)
    max_supported_mbps: int | None = Field(default=None, strict=True, gt=0, le=10_000_000)
    speed_source: Literal["ethtool", "sysfs", "unknown"]

    @model_validator(mode="after")
    def check_speed(self):
        if (self.speed_mbps is None) != (self.speed_source == "unknown"):
            raise ValueError("Link speed and source must be supplied together")
        if self.speed_mbps is not None and self.state != "up":
            raise ValueError("Live speed requires an active link")
        return self


class RiskContext(BaseModel):
    """Reported concerns. Null means the control has not been reviewed."""
    model_config = ConfigDict(extra="forbid", strict=True)
    protection: bool | None = None
    segmentation: bool | None = None


class PlatformTopologyRequest(BaseModel):
    risk_context: RiskContext | None = None
    model_config = ConfigDict(extra="forbid")
    nodes: list[dict] = Field(min_length=1, max_length=100)
    edges: list[PlatformEdge] = Field(default_factory=list, max_length=500)
    assets: list[TopologyAssetMetadata] = Field(default_factory=list, max_length=100)
    collector_interfaces: list[CollectorInterface] = Field(default_factory=list, max_length=128)
    collector_id: str = Field(default="", max_length=255)
    site: str = Field(default="", max_length=255)
    source: str = Field(default="collector", max_length=64)



class RemediationPlanRequest(BaseModel):
    """Select open Grype findings on one asset for a draft remediation plan."""

    model_config = ConfigDict(extra="forbid")
    asset_key: str = Field(min_length=1, max_length=255)
    finding_keys: list[str] = Field(min_length=1, max_length=100)


class ExecutorEnrollmentRequest(BaseModel):
    """Enroll one host-scoped mock executor against a stable asset identity."""

    model_config = ConfigDict(extra="forbid")
    asset_key: str = Field(min_length=1, max_length=255)


class RemediationSimulationRequest(BaseModel):
    """Idempotency key for queueing a draft-plan simulation."""

    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(min_length=8, max_length=128)


class AptRefreshPackage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    installed_version: str = Field(max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]*$")
    candidate_version: str = Field(max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]*$")


class AptRefreshResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    machine_id: str = Field(min_length=1, max_length=128)
    error: Literal["", "index_check", "policy_query", "platform"] = ""
    packages: dict[str, AptRefreshPackage] = Field(default_factory=dict, max_length=3000)


class ExecutorClaimRequest(BaseModel):
    """Host identity asserted by the enrolled executor when claiming a simulation job."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)


class ExecutionJobCreateRequest(BaseModel):
    """Idempotency key and audit comment for creating an execution job."""

    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(min_length=8, max_length=128)
    comment: str = Field(default="", max_length=1000)


class ExecutorExecutionClaimRequest(BaseModel):
    """Claim request uniquely identifies one polling worker instance."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)
    claim_id: str = Field(min_length=36, max_length=36, pattern=r"^[0-9a-fA-F-]{36}$")
    worker_version: str = Field(default="", max_length=128)
    # False retains the control-plane-only claim contract. Real execution
    # requires this explicit request plus the independent server-side opt-in.
    execution_requested: bool = False


class ExecutorExecutionHeartbeatRequest(BaseModel):
    """Heartbeat bound to the exact enrolled host and immutable claim ID."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)
    claim_id: str = Field(min_length=36, max_length=36, pattern=r"^[0-9a-fA-F-]{36}$")



class ExecutorPackageChange(BaseModel):
    """Normalized simulation transaction item; never a command or shell fragment."""

    model_config = ConfigDict(extra="forbid")
    package: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$",
    )
    action: Literal["upgrade", "install", "remove", "downgrade", "configure", "unknown"]
    current_version: str = Field(default="", max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]*$")
    target_version: str = Field(default="", max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]*$")


class ExecutorSimulationResultRequest(BaseModel):
    """Structured mock or local APT-simulation result; never accepts commands."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    executor_mode: Literal["mock", "apt_simulation"] = "mock"
    result_status: Literal["passed", "blocked", "failed"] = "passed"
    blocked_reasons: list[str] = Field(default_factory=list, max_length=20)
    transaction: list[ExecutorPackageChange] = Field(default_factory=list, max_length=500)

    @field_validator("blocked_reasons")
    @classmethod
    def validate_blocked_reason_lengths(cls, value: list[str]) -> list[str]:
        if any(len(reason) > 1000 for reason in value):
            raise ValueError("blocked reason entries must not exceed 1000 characters")
        return value


class ExecutorExecutionPhaseRequest(BaseModel):
    """A claim-bound, strictly ordered worker phase transition."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)
    claim_id: str = Field(min_length=36, max_length=36, pattern=r"^[0-9a-fA-F-]{36}$")
    phase: Literal["preflight", "running", "verifying"]


class ExecutorExecutionPackageResult(BaseModel):
    """Observed package version returned by the enrolled host executor."""

    model_config = ConfigDict(extra="forbid")
    package: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$",
    )
    expected_version: str = Field(min_length=1, max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]+$")
    observed_version: str = Field(min_length=1, max_length=128, pattern=r"^[0-9A-Za-z.+:~_-]+$")
    status: Literal["updated"]


class ExecutorExecutionResultRequest(BaseModel):
    """Bounded terminal result; arbitrary commands and paths are never accepted."""

    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(min_length=1, max_length=128)
    claim_id: str = Field(min_length=36, max_length=36, pattern=r"^[0-9a-fA-F-]{36}$")
    status: Literal[
        "succeeded", "failed", "blocked", "stale", "interrupted_needs_reconciliation"
    ]
    transaction_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    packages: list[ExecutorExecutionPackageResult] = Field(default_factory=list, max_length=100)
    blocked_reasons: list[str] = Field(default_factory=list, max_length=20)
    error_summary: str = Field(default="", max_length=1000)
    apt_exit_code: int | None = Field(default=None, ge=-255, le=255)
    apt_output: str = Field(default="", max_length=8000)
    dpkg_audit: str = Field(default="", max_length=8000)

    @field_validator("blocked_reasons")
    @classmethod
    def validate_execution_reason_lengths(cls, value: list[str]) -> list[str]:
        if any(len(reason) > 1000 for reason in value):
            raise ValueError("blocked reason entries must not exceed 1000 characters")
        return value


class ExecutionReconciliationRequest(BaseModel):
    """Administrator decision resolving a job whose package outcome is uncertain."""

    model_config = ConfigDict(extra="forbid")
    status: Literal["succeeded", "failed"]
    comment: str = Field(min_length=1, max_length=1000)


class RemediationApprovalRequest(BaseModel):
    """Idempotency key and optional audit comment for an administrator decision."""

    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(min_length=8, max_length=128)
    comment: str = Field(default="", max_length=1000)
