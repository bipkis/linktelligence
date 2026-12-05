from __future__ import annotations

import pytest

from linktelligence_platform.remediation import (
    create_draft_plan,
    get_remediation_plan,
    list_remediation_plans,
)
from linktelligence_platform.storage import list_findings_page, record_agent_report


def _record_agent(db_label: str, os_name: str = "Debian GNU/Linux"):
    asset_key = record_agent_report(db_label, {
        "hostname": "planner-host",
        "machine_id": f"machine-{db_label}",
        "ip_addresses": ["192.0.2.40"],
        "os_name": os_name,
        "os_version": "13",
        "architecture": "x86_64",
        "findings": [
            {
                "vulnerability_id": "CVE-2025-1111",
                "severity": "High",
                "package": "openssl",
                "installed_version": "3.0.14-1",
                "fixed_versions": ["3.0.15-1"],
            },
            {
                "vulnerability_id": "CVE-2025-2222",
                "severity": "Critical",
                "package": "openssl",
                "installed_version": "3.0.14-1",
                "fixed_versions": ["3.0.15-1", "3.0.16-1"],
            },
            {
                "vulnerability_id": "CVE-2025-3333",
                "severity": "Medium",
                "package": "curl",
                "installed_version": "8.5.0-1",
                "fixed_versions": [],
            },
        ],
    })
    findings, total = list_findings_page(
        asset_key=asset_key, source="grype", status="open", limit=20
    )
    assert total == 3
    return asset_key, findings


def test_debian_plan_groups_findings_by_package_and_never_executes(
    tmp_path, monkeypatch
):
    db = tmp_path / "remediation.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key, findings = _record_agent("debian-report")
    keys = [item["finding_key"] for item in findings]
    plan = create_draft_plan(asset_key, keys)

    assert plan["status"] == "draft"
    assert plan["requires_approval"] is True
    assert plan["execution_enabled"] is False
    assert plan["asset"]["package_manager"] == "apt"
    assert plan["summary"] == {
        "selected_findings": 3,
        "packages": 2,
        "apt_upgrade_candidates": 1,
        "manual_review": 1,
    }

    openssl = next(item for item in plan["items"] if item["package"] == "openssl")
    assert set(openssl["vulnerability_ids"]) == {
        "CVE-2025-1111", "CVE-2025-2222"
    }
    assert openssl["proposed_operation"] == "apt_package_upgrade"
    assert openssl["fixed_versions"] == ["3.0.15-1", "3.0.16-1"]
    assert openssl["execution_supported"] is False

    curl = next(item for item in plan["items"] if item["package"] == "curl")
    assert curl["proposed_operation"] == "manual_review"

    assert get_remediation_plan(plan["plan_id"]) == plan
    listed = list_remediation_plans(asset_key=asset_key)
    assert len(listed) == 1
    assert listed[0]["plan_id"] == plan["plan_id"]


def test_non_debian_asset_gets_manual_review_only(tmp_path, monkeypatch):
    db = tmp_path / "remediation-other-os.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key, findings = _record_agent("alpine-report", os_name="Alpine Linux")
    plan = create_draft_plan(asset_key, [item["finding_key"] for item in findings])

    assert plan["asset"]["package_manager"] is None
    assert plan["asset"]["os_family"] == "unsupported"
    assert all(item["proposed_operation"] == "manual_review" for item in plan["items"])
    assert plan["execution_enabled"] is False


def test_plan_rejects_nonexistent_or_cross_asset_findings(tmp_path, monkeypatch):
    db = tmp_path / "remediation-invalid.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key, findings = _record_agent("valid-report")
    with pytest.raises(ValueError, match="do not belong"):
        create_draft_plan(asset_key, ["not-a-real-finding"])
    with pytest.raises(ValueError, match="duplicates"):
        create_draft_plan(asset_key, [findings[0]["finding_key"], findings[0]["finding_key"]])
