"""Draft-only remediation planning for Grype package findings.

This module deliberately does not execute package-manager commands. It turns
selected, currently-open Grype findings into a persisted proposal that can be
reviewed before a future approval/execution workflow is implemented.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from . import storage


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


def _apt_family(os_name: str) -> str | None:
    normalized = str(os_name or "").strip().lower()
    if "debian" in normalized:
        return "debian"
    if "ubuntu" in normalized:
        return "ubuntu"
    return None


def _build_items(rows: list[Any], apt_supported: bool) -> list[dict[str, Any]]:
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
        })
        vulnerability_id = str(row["vulnerability_id"] or "unknown")
        if vulnerability_id not in item["vulnerability_ids"]:
            item["vulnerability_ids"].append(vulnerability_id)
        severity = str(row["severity"] or "unknown").strip().lower()
        if severity not in item["severities"]:
            item["severities"].append(severity)
        for version in _fixed_versions(row):
            if version not in item["fixed_versions"]:
                item["fixed_versions"].append(version)
        item["finding_keys"].append(str(row["finding_key"]))

    result: list[dict[str, Any]] = []
    for index, (_, item) in enumerate(sorted(grouped.items()), start=1):
        item["item_id"] = f"item-{index:03d}"
        item["severity"] = min(
            item["severities"] or ["unknown"],
            key=lambda value: _SEVERITY_RANK.get(value, 99),
        )
        if apt_supported and item["fixed_versions"]:
            item["proposed_operation"] = "apt_package_upgrade"
            item["reason"] = (
                "Grype reports one or more fixed versions. The target version, "
                "repository availability, dependency changes and service impact "
                "must be checked on the host before execution."
            )
        else:
            item["proposed_operation"] = "manual_review"
            if not item["fixed_versions"]:
                item["reason"] = "Grype did not report a fixed version for this package."
            elif not apt_supported:
                item["reason"] = (
                    "The asset OS is not identified as Debian or Ubuntu; "
                    "this planner currently proposes APT actions only."
                )
        item["execution_supported"] = False
        result.append(item)
    return result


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
            SELECT asset_key, hostname, primary_ip, os_name, os_version, architecture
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

        os_family = _apt_family(asset["os_name"])
        items = _build_items(ordered_rows, apt_supported=os_family is not None)
        now = _now()
        plan_id = str(uuid.uuid4())
        actionable = sum(
            item["proposed_operation"] == "apt_package_upgrade" for item in items
        )
        plan = {
            "plan_id": plan_id,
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
                "os_family": os_family or "unsupported",
                "package_manager": "apt" if os_family else None,
            },
            "summary": {
                "selected_findings": len(ordered_rows),
                "packages": len(items),
                "apt_upgrade_candidates": actionable,
                "manual_review": len(items) - actionable,
            },
            "items": items,
            "requires_approval": True,
            "execution_enabled": False,
            "warnings": [
                "This plan is advisory only. Creating it does not run commands or modify the host.",
                "APT repository availability, dependency changes and service restart impact have not been verified.",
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
