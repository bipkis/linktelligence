"""API schemas for host-agent reports."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_AGENT_FINDINGS = 50_000


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentFinding(StrictModel):
    vulnerability_id: str = Field(min_length=1, max_length=128)
    severity: str = Field(default="unknown", max_length=32)
    package: str = Field(min_length=1, max_length=512)
    package_type: str = Field(default="unknown", max_length=64)
    purl: str = Field(default="", max_length=2048)
    installed_version: str = Field(default="unknown", max_length=128)
    fixed_versions: list[str] = Field(default_factory=list, max_length=100)
    fix_state: str = Field(default="unknown", max_length=32)
    description: str = Field(default="", max_length=12000)
    data_source: str = Field(default="", max_length=2048)
    urls: list[str] = Field(default_factory=list, max_length=30)


class AptPackagePolicy(StrictModel):
    installed_version: str = Field(default="", max_length=128)
    candidate_version: str = Field(default="", max_length=128)
    status: Literal[
        "candidate_available", "current", "no_candidate", "not_found", "not_installed", "unknown"
    ] = "unknown"


class AptPolicy(StrictModel):
    status: Literal[
        "checked", "not_needed", "unsupported_os", "unavailable", "error"
    ] = "unavailable"
    source: str = Field(default="apt-cache", max_length=64)
    checked_at: str = Field(default="", max_length=64)
    architecture: str = Field(default="unknown", max_length=64)
    packages: dict[str, AptPackagePolicy] = Field(default_factory=dict)
    requested_package_count: int = Field(default=0, ge=0)
    checked_package_count: int = Field(default=0, ge=0)
    detail: str = Field(default="", max_length=1000)
    truncated: bool = False


class AgentReport(StrictModel):
    hostname: str = Field(min_length=1, max_length=255)
    machine_id: str = Field(default="", max_length=128)
    ip_addresses: list[str] = Field(default_factory=list, max_length=32)
    mac_addresses: list[str] = Field(default_factory=list, max_length=32)
    os_name: str = Field(default="unknown", max_length=255)
    os_version: str = Field(default="unknown", max_length=255)
    os_id: str = Field(default="", max_length=64)
    os_codename: str = Field(default="", max_length=64)
    architecture: str = Field(default="unknown", max_length=64)
    package_manager: str = Field(default="", max_length=32)
    apt_policy: AptPolicy = Field(default_factory=AptPolicy)
    agent_version: str = Field(default="0.1.0", max_length=32)
    grype_version: str = Field(default="unknown", max_length=128)
    # Older agents default to false so their reports cannot close findings outside known scope.
    scan_root: str = Field(default="unknown", max_length=1024)
    scan_is_full_host: bool = Field(default=False)
    scan_excludes: list[str] = Field(default_factory=list, max_length=32)
    scan_started_at: str = Field(min_length=10, max_length=64)
    scan_finished_at: str = Field(min_length=10, max_length=64)
    vulnerable_package_count: int = Field(default=0, ge=0)
    listening_ports: list[int] = Field(default_factory=list, max_length=2048)
    findings: list[AgentFinding] = Field(default_factory=list, max_length=MAX_AGENT_FINDINGS)
