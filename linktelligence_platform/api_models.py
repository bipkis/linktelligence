"""Input models for the unified platform API."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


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


class PlatformTopologyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nodes: list[dict] = Field(min_length=1, max_length=100)
    edges: list[dict] = Field(default_factory=list, max_length=500)
    assets: list[TopologyAssetMetadata] = Field(default_factory=list, max_length=100)
    collector_id: str = Field(default="", max_length=255)
    site: str = Field(default="", max_length=255)
    source: str = Field(default="collector", max_length=64)



class RemediationPlanRequest(BaseModel):
    """Select open Grype findings on one asset for a draft remediation plan."""

    model_config = ConfigDict(extra="forbid")
    asset_key: str = Field(min_length=1, max_length=255)
    finding_keys: list[str] = Field(min_length=1, max_length=100)
