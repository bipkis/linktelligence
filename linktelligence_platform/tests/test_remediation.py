from __future__ import annotations

import pytest
from datetime import date


class _AdvisorySnapshotDate(date):
    @classmethod
    def today(cls):
        return cls(2026, 12, 6)

from linktelligence_platform.remediation import (
    create_draft_plan,
    get_remediation_plan,
    list_remediation_plans,
)
from linktelligence_platform.storage import get_asset, list_findings_page, record_agent_report, record_external_report


def _record_agent(db_label: str, os_name: str = "Debian GNU/Linux"):
    asset_key = record_agent_report(db_label, {
        "hostname": "planner-host",
        "machine_id": f"machine-{db_label}",
        "ip_addresses": ["192.0.2.40"],
        "os_name": os_name,
        "os_version": "13",
        "architecture": "x86_64",
        "os_id": "debian" if "debian" in os_name.lower() else "",
        "os_codename": "trixie" if "debian" in os_name.lower() else "",
        "apt_policy": {
            "status": "checked",
            "source": "apt-cache",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "architecture": "amd64",
            "packages": {
                "openssl": {
                    "installed_version": "3.0.14-1",
                    "candidate_version": "3.0.16-1",
                    "status": "candidate_available",
                },
                "curl": {
                    "installed_version": "8.5.0-1",
                    "candidate_version": "8.5.0-1",
                    "status": "current",
                },
            },
        },
        "findings": [
            {
                "vulnerability_id": "CVE-2025-1111",
                "severity": "High",
                "package": "openssl",
                "package_type": "deb",
                "purl": "pkg:deb/debian/openssl@3.0.14-1?arch=amd64",
                "installed_version": "3.0.14-1",
                "fixed_versions": ["3.0.15-1"],
            },
            {
                "vulnerability_id": "CVE-2025-2222",
                "severity": "Critical",
                "package": "openssl",
                "package_type": "deb",
                "purl": "pkg:deb/debian/openssl@3.0.14-1?arch=amd64",
                "installed_version": "3.0.14-1",
                "fixed_versions": ["3.0.15-1", "3.0.16-1"],
            },
            {
                "vulnerability_id": "CVE-2025-3333",
                "severity": "Medium",
                "package": "curl",
                "package_type": "deb",
                "purl": "pkg:deb/debian/curl@8.5.0-1?arch=amd64",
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
    assert plan["summary"]["selected_findings"] == 3
    assert plan["summary"]["packages"] == 2
    assert plan["summary"]["apt_upgrade_candidates"] == 1
    assert plan["summary"]["manual_review"] == 1
    assert plan["summary"]["fix_available"] == 2
    assert plan["summary"]["unknown"] == 1

    openssl = next(item for item in plan["items"] if item["package"] == "openssl")
    assert set(openssl["vulnerability_ids"]) == {
        "CVE-2025-1111", "CVE-2025-2222"
    }
    assert openssl["proposed_operation"] == "apt_package_upgrade"
    assert openssl["remediation_status"] == "fix_available"
    assert openssl["apt_candidate_version"] == "3.0.16-1"
    assert {v["remediation"]["status"] for v in openssl["vulnerabilities"]} == {"fix_available"}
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



def test_debian_trixie_pyjwt_is_vendor_fix_pending(tmp_path, monkeypatch):
    monkeypatch.setattr("linktelligence_platform.remediation.date", _AdvisorySnapshotDate)
    db = tmp_path / "remediation-pyjwt.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("pyjwt-report", {
        "hostname": "pi-host",
        "machine_id": "pi-machine",
        "ip_addresses": ["192.0.2.41"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "arm64",
        "package_manager": "apt",
        "apt_policy": {
            "status": "checked",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "architecture": "arm64",
            "packages": {
                "python3-jwt": {
                    "installed_version": "2.10.1-2+deb13u1",
                    "candidate_version": "2.10.1-2+deb13u1",
                    "status": "current",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2026-102267",
            "severity": "Critical",
            "package": "python3-jwt",
            "package_type": "deb",
            "purl": "pkg:deb/debian/python3-jwt@2.10.1-2+deb13u1?arch=arm64",
            "installed_version": "2.10.1-2+deb13u1",
            "fixed_versions": [],
            "fix_state": "unknown",
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    item = plan["items"][0]
    assessment = item["vulnerabilities"][0]["remediation"]

    assert item["remediation_status"] == "vendor_fix_pending"
    assert item["proposed_operation"] == "manual_review"
    assert assessment["status"] == "vendor_fix_pending"
    assert assessment["source"] == "Debian Security Tracker"
    assert assessment["upstream_fixed_version"] == "2.14.0"
    assert assessment["apt_candidate_version"] == "2.10.1-2+deb13u1"
    assert plan["execution_enabled"] is False


def test_arm64_kernel_cve_is_not_applicable_by_curated_architecture_scope(
    tmp_path, monkeypatch
):
    monkeypatch.setattr("linktelligence_platform.remediation.date", _AdvisorySnapshotDate)
    db = tmp_path / "remediation-arm64-kernel.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("kernel-report", {
        "hostname": "pi-kernel-host",
        "machine_id": "pi-kernel-machine",
        "ip_addresses": ["192.0.2.42"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "arm64",
        "apt_policy": {
            "status": "checked",
            "architecture": "arm64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "linux-image-6.18.50+rpt-rpi-2712": {
                    "installed_version": "1:6.18.50-1+rpt1",
                    "candidate_version": "1:6.18.50-1+rpt1",
                    "status": "current",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2026-143211",
            "severity": "Critical",
            "package": "linux-image-6.18.50+rpt-rpi-2712",
            "package_type": "deb",
            "purl": "pkg:deb/debian/linux-image-6.18.50+rpt-rpi-2712@1:6.18.50-1+rpt1?arch=arm64",
            "installed_version": "1:6.18.50-1+rpt1",
            "fixed_versions": [],
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    item = plan["items"][0]
    assessment = item["vulnerabilities"][0]["remediation"]

    assert item["remediation_status"] == "not_applicable"
    assert item["proposed_operation"] == "no_action"
    assert assessment["applicability"] == "not_applicable"
    assert "x86-specific" in assessment["reason"]
    assert assessment["source_urls"]
    assert plan["summary"]["not_applicable"] == 1



def test_external_inventory_preserves_latest_agent_apt_policy(tmp_path, monkeypatch):
    db = tmp_path / "remediation-metadata-merge.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("agent-policy-report", {
        "hostname": "pi-metadata-host",
        "machine_id": "pi-metadata-machine",
        "ip_addresses": ["192.0.2.43"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "arm64",
        "apt_policy": {
            "status": "checked",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "python3-jwt": {
                    "installed_version": "2.10.1-2+deb13u1",
                    "candidate_version": "2.10.1-2+deb13u1",
                    "status": "current",
                }
            },
        },
        "findings": [],
    })

    record_external_report("network-report", {
        "hosts": [{
            "address": "192.0.2.43",
            "hostnames": ["pi-metadata-host"],
            "services": [{"port": 22, "protocol": "tcp", "name": "ssh"}],
        }],
        "findings": [],
    })

    asset = get_asset(asset_key)
    assert asset is not None
    assert asset["metadata"]["os_codename"] == "trixie"
    assert asset["metadata"]["apt_policy"]["packages"]["python3-jwt"]["candidate_version"] == "2.10.1-2+deb13u1"



def test_apt_candidate_is_not_used_when_installed_version_differs_from_grype(
    tmp_path, monkeypatch
):
    db = tmp_path / "remediation-version-mismatch.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("apt-version-mismatch", {
        "hostname": "debian-host",
        "machine_id": "debian-mismatch-machine",
        "ip_addresses": ["192.0.2.50"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "amd64",
        "apt_policy": {
            "status": "checked",
            "architecture": "amd64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "openssl": {
                    "installed_version": "3.0.13-1",
                    "candidate_version": "3.0.16-1",
                    "status": "candidate_available",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2025-1111",
            "severity": "Critical",
            "package": "openssl",
            "package_type": "deb",
            "purl": "pkg:deb/debian/openssl@3.0.14-1?arch=amd64",
            "installed_version": "3.0.14-1",
            "fixed_versions": ["3.0.15-1"],
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    item = plan["items"][0]
    assessment = item["vulnerabilities"][0]["remediation"]

    assert assessment["status"] == "unknown"
    assert assessment["apt_identity_verified"] is False
    assert assessment["apt_identity_status"] == "installed_version_mismatch"
    assert assessment["apt_candidate_version"] == ""
    assert item["apt_candidate_version"] == ""
    assert item["proposed_operation"] == "manual_review"
    assert "does not match" in assessment["reason"]


def test_apt_candidate_is_not_used_for_non_deb_grype_artifact(tmp_path, monkeypatch):
    db = tmp_path / "remediation-non-deb.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("apt-non-deb", {
        "hostname": "debian-host",
        "machine_id": "debian-non-deb-machine",
        "ip_addresses": ["192.0.2.51"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "amd64",
        "apt_policy": {
            "status": "checked",
            "architecture": "amd64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "openssl": {
                    "installed_version": "3.0.14-1",
                    "candidate_version": "3.0.16-1",
                    "status": "candidate_available",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2025-1111",
            "severity": "Critical",
            "package": "openssl",
            "package_type": "apk",
            "installed_version": "3.0.14-1",
            "fixed_versions": ["3.0.15-1"],
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    item = plan["items"][0]
    assessment = item["vulnerabilities"][0]["remediation"]

    assert assessment["status"] == "unknown"
    assert assessment["apt_identity_verified"] is False
    assert assessment["apt_identity_status"] == "not_a_deb_package"
    assert item["proposed_operation"] == "manual_review"
    assert item["apt_candidate_version"] == ""


def test_curated_advisory_requires_verified_host_package_identity(tmp_path, monkeypatch):
    monkeypatch.setattr("linktelligence_platform.remediation.date", _AdvisorySnapshotDate)
    db = tmp_path / "remediation-advisory-identity.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("pyjwt-mismatch-report", {
        "hostname": "debian-pi",
        "machine_id": "pyjwt-mismatch-machine",
        "ip_addresses": ["192.0.2.52"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "arm64",
        "apt_policy": {
            "status": "checked",
            "architecture": "arm64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "python3-jwt": {
                    "installed_version": "2.10.1-2+deb13u2",
                    "candidate_version": "2.10.1-2+deb13u2",
                    "status": "current",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2026-102267",
            "severity": "Critical",
            "package": "python3-jwt",
            "package_type": "deb",
            "purl": "pkg:deb/debian/python3-jwt@2.10.1-2+deb13u1?arch=arm64",
            "installed_version": "2.10.1-2+deb13u1",
            "fixed_versions": [],
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    assessment = plan["items"][0]["vulnerabilities"][0]["remediation"]

    assert assessment["status"] == "unknown"
    assert assessment["apt_identity_verified"] is False
    assert assessment["apt_identity_status"] == "installed_version_mismatch"
    assert assessment["source"] == "Grype + host APT package identity"



def test_apt_candidate_is_not_used_when_purl_architecture_differs(tmp_path, monkeypatch):
    db = tmp_path / "remediation-purl-architecture-mismatch.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    asset_key = record_agent_report("apt-purl-architecture-mismatch", {
        "hostname": "debian-host",
        "machine_id": "debian-purl-arch-machine",
        "ip_addresses": ["192.0.2.53"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "amd64",
        "apt_policy": {
            "status": "checked",
            "architecture": "amd64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "openssl": {
                    "installed_version": "3.0.14-1",
                    "candidate_version": "3.0.16-1",
                    "status": "candidate_available",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2025-1111",
            "severity": "Critical",
            "package": "openssl",
            "package_type": "deb",
            "purl": "pkg:deb/debian/openssl@3.0.14-1?arch=i386",
            "installed_version": "3.0.14-1",
            "fixed_versions": ["3.0.15-1"],
        }],
    })
    findings, total = list_findings_page(asset_key=asset_key, source="grype", status="open")
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    assessment = plan["items"][0]["vulnerabilities"][0]["remediation"]

    assert assessment["status"] == "unknown"
    assert assessment["apt_identity_status"] == "purl_architecture_mismatch"
    assert assessment["apt_identity_verified"] is False
    assert assessment["apt_candidate_version"] == ""
    assert plan["items"][0]["proposed_operation"] == "manual_review"


def test_apt_candidate_below_grype_fixed_version_requires_manual_review(
    tmp_path, monkeypatch
):
    db = tmp_path / "remediation-candidate-below-fixed.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    installed_version = "7:7.1.5-0+deb13u1"
    candidate_version = "7:7.1.6-0+deb13u1"
    fixed_version = "7:7.1.8-0+deb13u1"

    asset_key = record_agent_report("apt-candidate-below-fixed", {
        "hostname": "debian-host",
        "machine_id": "debian-candidate-below-fixed-machine",
        "ip_addresses": ["192.0.2.54"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": "amd64",
        "apt_policy": {
            "status": "checked",
            "architecture": "amd64",
            "checked_at": "2026-12-06T00:00:00+00:00",
            "packages": {
                "libavcodec61": {
                    "installed_version": installed_version,
                    "candidate_version": candidate_version,
                    "status": "candidate_available",
                }
            },
        },
        "findings": [{
            "vulnerability_id": "CVE-2026-75143",
            "severity": "Critical",
            "package": "libavcodec61",
            "package_type": "deb",
            "purl": (
                "pkg:deb/debian/libavcodec61@"
                "7:7.1.5-0+deb13u1?arch=amd64"
            ),
            "installed_version": installed_version,
            "fixed_versions": [fixed_version],
            "fix_state": "fixed",
        }],
    })
    findings, total = list_findings_page(
        asset_key=asset_key, source="grype", status="open"
    )
    assert total == 1

    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    item = plan["items"][0]
    assessment = item["vulnerabilities"][0]["remediation"]

    assert assessment["apt_identity_verified"] is True
    assert assessment["apt_installed_version"] == installed_version
    assert assessment["apt_candidate_version"] == candidate_version
    assert assessment["grype_fixed_versions"] == [fixed_version]
    assert assessment["status"] == "unknown"
    assert "older than every Grype-reported fixed version" in assessment["reason"]

    assert item["apt_identity_verified"] is True
    assert item["apt_candidate_version"] == candidate_version
    assert item["remediation_status"] == "unknown"
    assert item["proposed_operation"] == "manual_review"
    assert plan["summary"]["fix_available"] == 0
    assert plan["summary"]["unknown"] == 1
    assert plan["summary"]["apt_upgrade_candidates"] == 0
    assert plan["summary"]["manual_review"] == 1
    assert plan["execution_enabled"] is False
