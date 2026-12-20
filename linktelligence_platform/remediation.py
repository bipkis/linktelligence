"""Draft-only remediation planning for Grype package findings.

This module deliberately does not execute package-manager commands. It turns
selected, currently-open Grype findings into a persisted proposal that can be
reviewed before a future approval/execution workflow is implemented.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import uuid
from datetime import date, datetime, timezone
from typing import Any

from . import storage
from .advisories import CURATED_ADVISORIES


_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "negligible": 4,
    "unknown": 5,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_plan_table(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS remediation_plans (
            plan_id TEXT PRIMARY KEY,
            asset_key TEXT NOT NULL REFERENCES assets(asset_key),
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            plan_json TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_remediation_plans_asset_created "
        "ON remediation_plans(asset_key, created_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_remediation_plans_status_created "
        "ON remediation_plans(status, created_at)"
    )


def _fixed_versions(row) -> list[str]:
    try:
        values = json.loads(row["fixed_versions_json"] or "[]")
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(values, list):
        return []
    result: list[str] = []
    for value in values:
        candidate = str(value).strip()
        if candidate and candidate.lower() not in {"unknown", "none", "null"} and candidate not in result:
            result.append(candidate[:128])
    return result


def _apt_family(os_name: str, os_id: str = "") -> str | None:
    normalized_id = str(os_id or "").strip().lower()
    normalized_name = str(os_name or "").strip().lower()
    if normalized_id == "debian" or "debian" in normalized_name:
        return "debian"
    if normalized_id == "ubuntu" or "ubuntu" in normalized_name:
        return "ubuntu"
    return None


def _architecture_family(value: str) -> str | None:
    architecture = str(value or "").strip().lower()
    if architecture in {"amd64", "x86_64", "i386", "i486", "i586", "i686", "x86"}:
        return "x86"
    if architecture in {"arm64", "aarch64", "armhf", "armel", "armv7l", "armv6l"}:
        return "arm"
    if architecture in {"ppc64el", "ppc64le", "powerpc", "ppc"}:
        return "ppc"
    if architecture in {"s390x"}:
        return "s390"
    if architecture in {"riscv64"}:
        return "riscv"
    return None


def _debian_version_compare(candidate: str, fixed: str) -> bool | None:
    """Return candidate >= fixed using dpkg's Debian version algorithm."""
    candidate = str(candidate or "").strip()
    fixed = str(fixed or "").strip()
    if not candidate or not fixed:
        return None
    if candidate == fixed:
        return True
    dpkg = shutil.which("dpkg")
    if not dpkg:
        return None
    try:
        result = subprocess.run(
            [dpkg, "--compare-versions", candidate, "ge", fixed],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _advisory_assessment(
    vulnerability_id: str,
    package: str,
    asset: Any,
    metadata: dict[str, Any],
) -> dict[str, Any] | None:
    advisory = CURATED_ADVISORIES.get(vulnerability_id.upper())
    if not advisory:
        return None
    try:
        reviewed = date.fromisoformat(str(advisory.get("reviewed_at") or ""))
        age_days = (date.today() - reviewed).days
    except ValueError:
        return None
    if age_days < 0 or age_days > 90:
        # Never let an old curated snapshot drive a positive applicability/fix decision.
        return None

    os_id = str(metadata.get("os_id") or "").strip().lower()
    codename = str(metadata.get("os_codename") or "").strip().lower()
    architecture = str(asset["architecture"] or "")
    family = _architecture_family(architecture)

    if advisory.get("kind") == "exclusive_architecture_scope":
        package_name = package.strip().lower()
        if not package_name.startswith(("linux-image", "linux-kernel", "linux-source", "kernel")):
            return None
        if family is None:
            return None
        affected = set(advisory.get("affected_architecture_families") or [])
        if family not in affected:
            return {
                "status": "not_applicable",
                "source": advisory.get("source_name", "curated_advisory"),
                "source_urls": advisory.get("source_urls", []),
                "reviewed_at": advisory.get("reviewed_at", ""),
                "reason": advisory.get("reason", "Architecture is outside the advisory scope."),
                "applicability": "not_applicable",
                "architecture_family": family,
            }

    if advisory.get("kind") == "distribution_status":
        package_names = {
            str(value).strip().lower()
            for value in advisory.get("package_names", [])
        }
        if (
            os_id == str(advisory.get("os_id") or "").lower()
            and codename in set(advisory.get("os_codenames") or [])
            and package.strip().lower() in package_names
        ):
            return {
                "status": advisory.get("status", "unknown"),
                "source": advisory.get("source_name", "curated_advisory"),
                "source_urls": advisory.get("source_urls", []),
                "reviewed_at": advisory.get("reviewed_at", ""),
                "reason": advisory.get("reason", "Vendor advisory status requires review."),
                "applicability": "affected_scope",
                "upstream_fixed_version": advisory.get("upstream_fixed_version", ""),
                "fixed_version_other_release": advisory.get("fixed_version_other_release", ""),
            }
    return None


def _normalize_architecture(value: str) -> str:
    architecture = str(value or "").strip().lower()
    return {
        "x86_64": "amd64",
        "x64": "amd64",
        "aarch64": "arm64",
        "armv8l": "arm64",
        "armv7l": "armhf",
        "armv6l": "armel",
        "ppc64le": "ppc64el",
    }.get(architecture, architecture)


def _is_deb_finding(raw: dict[str, Any]) -> bool:
    package_type = str(raw.get("package_type") or "").strip().lower()
    purl = str(raw.get("purl") or "").strip().lower()
    return package_type in {"deb", "debian"} or (
        package_type in {"", "unknown"} and purl.startswith("pkg:deb/")
    )


def _purl_qualifier(purl: str, key: str) -> str:
    query = str(purl or "").partition("?")[2]
    for part in query.split("&"):
        name, separator, value = part.partition("=")
        if separator and name.lower() == key.lower():
            return value.strip().lower()
    return ""


def _verify_apt_package_identity(
    *,
    row: Any,
    asset: Any,
    raw: dict[str, Any],
    apt_policy: dict[str, Any],
    package_policy: dict[str, Any],
    apt_supported: bool,
) -> tuple[bool, str, str]:
    """Verify that APT describes the same Debian package/version Grype found."""
    if not apt_supported:
        return False, "unsupported_os", "The asset does not use a supported APT-based OS."
    if not _is_deb_finding(raw):
        return (
            False,
            "not_a_deb_package",
            "Grype did not identify this artifact as a Debian package; host APT evidence is not applicable.",
        )
    if str(apt_policy.get("status") or "").lower() != "checked":
        return (
            False,
            "apt_not_checked",
            "Host APT package metadata was not successfully collected for this scan.",
        )

    host_architecture = _normalize_architecture(asset["architecture"])
    apt_architecture = _normalize_architecture(apt_policy.get("architecture"))
    if not host_architecture or not apt_architecture or host_architecture != apt_architecture:
        return (
            False,
            "architecture_mismatch",
            "The APT metadata architecture does not match the host architecture; the candidate is ignored.",
        )

    purl_architecture = _purl_qualifier(str(raw.get("purl") or ""), "arch")
    normalized_purl_architecture = _normalize_architecture(purl_architecture)
    if not purl_architecture:
        return (
            False,
            "purl_architecture_missing",
            "The Grype package PURL does not identify a Debian architecture; the APT candidate is not trusted.",
        )
    if normalized_purl_architecture not in {"all", apt_architecture}:
        return (
            False,
            "purl_architecture_mismatch",
            f"Grype identifies the package as {purl_architecture}, but host APT uses {apt_architecture}; the candidate is ignored.",
        )

    if not package_policy:
        return (
            False,
            "package_not_checked",
            "The host report contains no APT data for this package. This does not establish whether the vendor has released a fix.",
        )

    grype_installed = str(row["installed_version"] or "").strip()
    apt_installed = str(package_policy.get("installed_version") or "").strip()
    if not apt_installed:
        return (
            False,
            "not_installed_on_host",
            "APT does not report this package as installed on the host; the Grype match may belong to another filesystem such as a container image.",
        )
    if not grype_installed or grype_installed in {"unknown", "(none)"}:
        return (
            False,
            "grype_version_missing",
            "Grype did not provide an installed version that can be matched to the host dpkg database.",
        )
    if apt_installed != grype_installed:
        return (
            False,
            "installed_version_mismatch",
            f"Host APT installed version {apt_installed} does not match the Grype-reported version {grype_installed}; the candidate is ignored because these may be different package instances.",
        )
    return True, "verified", ""


def _assess_finding(
    row: Any,
    *,
    asset: Any,
    metadata: dict[str, Any],
    apt_policy: dict[str, Any],
    apt_supported: bool,
) -> dict[str, Any]:
    package = str(row["package"] or "").strip()
    vulnerability_id = str(row["vulnerability_id"] or "unknown").upper()
    fixed_versions = _fixed_versions(row)
    raw = _json_object(row["raw_json"])
    fix_state = str(raw.get("fix_state") or "unknown").strip().lower()
    policy_packages = apt_policy.get("packages") if isinstance(apt_policy.get("packages"), dict) else {}
    package_policy = policy_packages.get(package, {}) if isinstance(policy_packages, dict) else {}
    if not isinstance(package_policy, dict):
        package_policy = {}

    apt_installed = str(package_policy.get("installed_version") or "").strip()
    reported_candidate = str(package_policy.get("candidate_version") or "").strip()
    checked_at = str(apt_policy.get("checked_at") or "")
    identity_verified, identity_status, identity_reason = _verify_apt_package_identity(
        row=row,
        asset=asset,
        raw=raw,
        apt_policy=apt_policy,
        package_policy=package_policy,
        apt_supported=apt_supported,
    )
    # Candidate versions are deliberately hidden from the decision path unless
    # package type, host architecture and exact installed version all match.
    candidate = reported_candidate if identity_verified else ""
    apt_status = (
        str(package_policy.get("status") or "unknown")
        if identity_verified
        else identity_status
    )
    evidence = {
        "apt_identity_verified": identity_verified,
        "apt_identity_status": identity_status,
        "apt_installed_version": apt_installed,
        "apt_candidate_version": candidate,
        "apt_policy_status": apt_status,
        "apt_policy_checked_at": checked_at,
        "grype_fix_state": fix_state,
        "grype_fixed_versions": fixed_versions,
    }

    if apt_supported and not identity_verified:
        return {
            "status": "unknown",
            "source": "Grype + host APT package identity",
            "source_urls": [],
            "reviewed_at": "",
            "reason": identity_reason,
            "applicability": "not_reviewed",
            **evidence,
        }

    advisory_result = _advisory_assessment(vulnerability_id, package, asset, metadata)
    if advisory_result:
        return {
            **advisory_result,
            **evidence,
        }

    installed = str(row["installed_version"] or "").strip()
    if fixed_versions and installed:
        installed_checks = [
            _debian_version_compare(installed, fixed) for fixed in fixed_versions
        ]
        if any(result is True for result in installed_checks):
            return {
                "status": "unknown",
                "source": "Grype + installed package version",
                "source_urls": [],
                "reviewed_at": "",
                "reason": (
                    "The installed package version already satisfies a Grype-reported "
                    "fixed-version threshold, but Grype still reports the CVE. Refresh "
                    "the vulnerability database and verify the package/advisory match."
                ),
                "applicability": "not_reviewed",
                **evidence,
            }

    if fix_state in {"not-affected", "not_affected", "not applicable", "not_applicable"}:
        status = "not_applicable"
        reason = "Grype explicitly reports this match as not affected."
        source = "Grype fix state"
    elif fix_state in {"wont-fix", "wont_fix", "will-not-fix"}:
        status = "unfixed"
        reason = "Grype reports that the vendor will not provide a fix."
        source = "Grype fix state"
    elif fixed_versions and apt_supported and candidate:
        comparisons = [_debian_version_compare(candidate, fixed) for fixed in fixed_versions]
        if any(result is True for result in comparisons):
            status = "fix_available"
            reason = (
                "The host APT candidate satisfies at least one Grype-reported fixed "
                "version, and the APT installed version exactly matches the Grype artifact. "
                "Repository metadata and package dependencies still require review."
            )
            source = "Grype + identity-verified host APT cache"
        elif comparisons and all(result is False for result in comparisons):
            status = "unknown"
            reason = (
                "The host APT candidate is older than every Grype-reported fixed version. "
                "APT lists may be stale, or the vendor package may not have been published; "
                "refresh/check the vendor advisory before deciding."
            )
            source = "Grype + identity-verified host APT cache"
        else:
            status = "unknown"
            reason = "The candidate/fixed-version comparison could not be established."
            source = "insufficient version evidence"
    elif fixed_versions and apt_supported and not candidate:
        status = "unknown"
        reason = (
            "Grype reports fixed versions, but no host APT candidate was collected. "
            "The planner will not infer repository availability."
        )
        source = "Grype; APT candidate unavailable"
    else:
        status = "unknown"
        reason = (
            "No authoritative fixed-version or vendor-status evidence is available "
            "for this OS release and package."
        )
        source = "insufficient advisory evidence"

    return {
        "status": status,
        "source": source,
        "source_urls": [],
        "reviewed_at": "",
        "reason": reason,
        "applicability": "not_reviewed",
        **evidence,
    }

def _build_items(
    rows: list[Any],
    *,
    apt_supported: bool,
    asset: Any,
    metadata: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    apt_policy = metadata.get("apt_policy") if isinstance(metadata.get("apt_policy"), dict) else {}
    grouped: dict[tuple[str, str], dict[str, Any]] = {}

    for row in rows:
        package = str(row["package"] or "").strip()
        installed = str(row["installed_version"] or "unknown").strip()
        if not package:
            raise ValueError("Selected Grype finding has no package name")
        key = (package, installed)
        item = grouped.setdefault(key, {
            "package": package,
            "installed_version": installed,
            "vulnerability_ids": [],
            "severities": [],
            "fixed_versions": [],
            "finding_keys": [],
            "vulnerabilities": [],
        })
        vulnerability_id = str(row["vulnerability_id"] or "unknown")
        severity = str(row["severity"] or "unknown").strip().lower()
        fixed_versions = _fixed_versions(row)
        assessment = _assess_finding(
            row,
            asset=asset,
            metadata=metadata,
            apt_policy=apt_policy,
            apt_supported=apt_supported,
        )
        if vulnerability_id not in item["vulnerability_ids"]:
            item["vulnerability_ids"].append(vulnerability_id)
        if severity not in item["severities"]:
            item["severities"].append(severity)
        for version in fixed_versions:
            if version not in item["fixed_versions"]:
                item["fixed_versions"].append(version)
        item["finding_keys"].append(str(row["finding_key"]))
        item["vulnerabilities"].append({
            "finding_key": str(row["finding_key"]),
            "vulnerability_id": vulnerability_id,
            "severity": severity,
            "remediation": assessment,
        })

    result: list[dict[str, Any]] = []
    vulnerability_status_counts = {
        "fix_available": 0,
        "vendor_fix_pending": 0,
        "not_applicable": 0,
        "unfixed": 0,
        "unknown": 0,
    }
    for index, (_, item) in enumerate(sorted(grouped.items()), start=1):
        item["item_id"] = f"item-{index:03d}"
        item["severity"] = min(
            item["severities"] or ["unknown"],
            key=lambda value: _SEVERITY_RANK.get(value, 99),
        )
        statuses = [
            str(entry["remediation"]["status"])
            for entry in item["vulnerabilities"]
        ]
        for status in statuses:
            if status in vulnerability_status_counts:
                vulnerability_status_counts[status] += 1

        package_policy = (
            apt_policy.get("packages", {}).get(item["package"], {})
            if isinstance(apt_policy.get("packages"), dict)
            else {}
        )
        if not isinstance(package_policy, dict):
            package_policy = {}
        remediation_evidence = [
            entry["remediation"] for entry in item["vulnerabilities"]
        ]
        identity_verified = bool(
            apt_supported
            and remediation_evidence
            and all(entry.get("apt_identity_verified") is True for entry in remediation_evidence)
        )
        item["apt_identity_verified"] = identity_verified
        item["apt_identity_status"] = (
            "verified"
            if identity_verified
            else next(
                (
                    entry.get("apt_identity_status")
                    for entry in remediation_evidence
                    if entry.get("apt_identity_status") not in {"unsupported_os", None}
                ),
                "unsupported_os" if not apt_supported else "unverified",
            )
        )
        item["apt_installed_version"] = str(package_policy.get("installed_version") or "")
        item["apt_candidate_version"] = (
            str(package_policy.get("candidate_version") or "") if identity_verified else ""
        )
        item["apt_policy_status"] = str(
            package_policy.get("status")
            if identity_verified
            else item["apt_identity_status"]
        )
        item["apt_policy_checked_at"] = str(apt_policy.get("checked_at") or "")
        item["apt_identity_reason"] = next(
            (
                entry.get("reason", "")
                for entry in remediation_evidence
                if entry.get("apt_identity_verified") is not True
                and entry.get("reason")
            ),
            "",
        )

        if statuses and all(status == "not_applicable" for status in statuses):
            item["remediation_status"] = "not_applicable"
            item["proposed_operation"] = "no_action"
            item["reason"] = "All selected CVEs are outside the verified applicability scope."
        elif (
            apt_supported
            and "fix_available" in statuses
            and all(status in {"fix_available", "not_applicable"} for status in statuses)
        ):
            item["remediation_status"] = "fix_available"
            item["proposed_operation"] = "apt_package_upgrade"
            item["reason"] = (
                "The APT candidate satisfies the fixed-version evidence for every "
                "applicable selected CVE in this package."
            )
        else:
            priority = (
                "vendor_fix_pending", "unfixed", "unknown", "not_applicable"
            )
            item["remediation_status"] = next(
                (status for status in priority if status in statuses),
                "unknown",
            )
            item["proposed_operation"] = "manual_review"
            reasons = list(dict.fromkeys(
                entry["remediation"]["reason"] for entry in item["vulnerabilities"]
                if entry["remediation"].get("reason")
            ))
            item["reason"] = " ".join(reasons[:3])
        item["execution_supported"] = False
        result.append(item)

    package_action_counts = {
        "apt_upgrade_candidates": sum(
            item["proposed_operation"] == "apt_package_upgrade" for item in result
        ),
        "manual_review": sum(
            item["proposed_operation"] == "manual_review" for item in result
        ),
    }
    return result, {**vulnerability_status_counts, **package_action_counts}


def create_draft_plan(asset_key: str, finding_keys: list[str]) -> dict[str, Any]:
    """Persist a draft plan for explicitly selected, open Grype findings."""
    normalized_keys = [str(value).strip() for value in finding_keys]
    if not normalized_keys or any(not value for value in normalized_keys):
        raise ValueError("At least one non-empty finding key is required")
    if len(normalized_keys) > 100:
        raise ValueError("A remediation plan can contain at most 100 findings")
    if len(set(normalized_keys)) != len(normalized_keys):
        raise ValueError("finding_keys must not contain duplicates")

    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        conn.execute("BEGIN")
        asset = conn.execute(
            """
            SELECT asset_key, hostname, primary_ip, os_name, os_version, architecture, metadata_json
            FROM assets WHERE asset_key=?
            """,
            (asset_key,),
        ).fetchone()
        if asset is None:
            raise KeyError(f"Unknown asset_key: {asset_key}")

        placeholders = ",".join("?" for _ in normalized_keys)
        found_rows = conn.execute(
            f"SELECT * FROM platform_findings WHERE asset_key=? "
            f"AND finding_key IN ({placeholders})",
            (asset_key, *normalized_keys),
        ).fetchall()
        found_by_key = {str(row["finding_key"]): row for row in found_rows}
        missing = [key for key in normalized_keys if key not in found_by_key]
        if missing:
            raise ValueError(
                "Selected findings do not belong to this asset or no longer exist: "
                + ", ".join(missing)
            )

        ordered_rows = [found_by_key[key] for key in normalized_keys]
        for row in ordered_rows:
            if str(row["source"]).lower() != "grype":
                raise ValueError("Only Grype findings can be planned in this MVP")
            if str(row["finding_type"]).lower() != "vulnerability":
                raise ValueError("Only vulnerability findings can be planned")
            if str(row["status"]).lower() != "open":
                raise ValueError("Only currently open findings can be planned")

        metadata = _json_object(asset["metadata_json"])
        os_id = str(metadata.get("os_id") or "").strip().lower()
        os_codename = str(metadata.get("os_codename") or "").strip().lower()
        os_family = _apt_family(asset["os_name"], os_id)
        items, assessment_counts = _build_items(
            ordered_rows,
            apt_supported=os_family is not None,
            asset=asset,
            metadata=metadata,
        )
        apt_policy = metadata.get("apt_policy") if isinstance(metadata.get("apt_policy"), dict) else {}
        now = _now()
        plan_id = str(uuid.uuid4())
        plan = {
            "plan_id": plan_id,
            "planner_version": 3,
            "status": "draft",
            "created_at": now,
            "updated_at": now,
            "asset": {
                "asset_key": asset["asset_key"],
                "hostname": asset["hostname"] or "",
                "primary_ip": asset["primary_ip"] or "",
                "os_name": asset["os_name"] or "unknown",
                "os_version": asset["os_version"] or "unknown",
                "architecture": asset["architecture"] or "unknown",
                "os_id": os_id,
                "os_codename": os_codename,
                "os_family": os_family or "unsupported",
                "package_manager": "apt" if os_family else None,
                "apt_policy_status": apt_policy.get("status", "unavailable"),
                "apt_policy_checked_at": apt_policy.get("checked_at", ""),
            },
            "summary": {
                "selected_findings": len(ordered_rows),
                "packages": len(items),
                **assessment_counts,
            },
            "items": items,
            "requires_approval": True,
            "execution_enabled": False,
            "warnings": [
                "This plan is advisory only. Creating it does not run commands or modify the host.",
                "APT candidates are used only when the Grype artifact is identified as a Debian package and the host architecture and exact installed version match the host dpkg/APT record.",
                "The Host Agent excludes common Docker, containerd and Podman storage directories from its host OS scan; container images require a separate image-scanning workflow.",
                "APT candidate versions are read from the host's cached package lists; repository freshness, dependency changes and service restart impact still require review.",
                "Curated advisory overrides are source-backed snapshots and must be reviewed as vendor data changes.",
                "Every item requires administrator review; no remediation executor is available in this release.",
            ],
        }
        serialized = json.dumps(plan, ensure_ascii=False, separators=(",", ":"), default=str)
        conn.execute(
            """
            INSERT INTO remediation_plans(
                plan_id, asset_key, status, created_at, updated_at, plan_json
            ) VALUES (?, ?, 'draft', ?, ?, ?)
            """,
            (plan_id, asset_key, now, now, serialized),
        )
        conn.commit()
        return plan
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_remediation_plans(
    limit: int = 50,
    asset_key: str = "",
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 100))
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        if asset_key:
            rows = conn.execute(
                "SELECT plan_json FROM remediation_plans WHERE asset_key=? "
                "ORDER BY created_at DESC LIMIT ?",
                (asset_key, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT plan_json FROM remediation_plans "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["plan_json"]) for row in rows]
    finally:
        conn.close()


def get_remediation_plan(plan_id: str) -> dict[str, Any] | None:
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        row = conn.execute(
            "SELECT plan_json FROM remediation_plans WHERE plan_id=?",
            (plan_id,),
        ).fetchone()
        return json.loads(row["plan_json"]) if row else None
    finally:
        conn.close()
