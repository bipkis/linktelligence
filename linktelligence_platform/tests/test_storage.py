import json
import sqlite3

import pytest

from linktelligence_platform.storage import (
    _connect,
    get_asset,
    list_assets,
    list_findings,
    list_findings_page,
    overview,
    record_agent_report,
    record_external_report,
    save_topology,
)



def test_connect_returns_live_connection_after_schema_migrations(tmp_path, monkeypatch):
    db = tmp_path / "connect-contract.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    connection = _connect()
    assert connection is not None
    try:
        assert connection.execute("SELECT 1").fetchone()[0] == 1
        versions = {
            row["version"]
            for row in connection.execute(
                "SELECT version FROM schema_migrations"
            ).fetchall()
        }
        assert {1, 2, 3, 4}.issubset(versions)
        assert connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name='remediation_native_approvals'"
        ).fetchone() is not None
    finally:
        connection.close()


def test_legacy_nuclei_reference_cves_are_migrated_to_template_finding(tmp_path, monkeypatch):
    db = tmp_path / "legacy-platform.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    # Simulate the pre-finding_type schema produced by earlier application versions.
    with sqlite3.connect(db) as connection:
        connection.executescript("""
            CREATE TABLE assets (
                asset_key TEXT PRIMARY KEY,
                hostname TEXT,
                primary_ip TEXT,
                mac_address TEXT,
                asset_type TEXT,
                os_name TEXT,
                os_version TEXT,
                architecture TEXT,
                agent_version TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_agent_seen TEXT,
                last_network_seen TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE platform_findings (
                finding_key TEXT PRIMARY KEY,
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                source TEXT NOT NULL,
                vulnerability_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                package TEXT NOT NULL DEFAULT '',
                installed_version TEXT NOT NULL DEFAULT '',
                fixed_versions_json TEXT NOT NULL DEFAULT '[]',
                description TEXT NOT NULL DEFAULT '',
                reference_url TEXT NOT NULL DEFAULT '',
                matched_at TEXT NOT NULL DEFAULT '',
                scan_report_id TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                raw_json TEXT NOT NULL DEFAULT '{}'
            );
        """)
        connection.execute(
            "INSERT INTO assets(asset_key, first_seen, last_seen) VALUES (?, ?, ?)",
            ("ip:192.0.2.10", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )
        raw = {
            "template_id": "openssh-detect",
            "title": "OpenSSH Service - Detect",
            "severity": "info",
            "host": "192.0.2.10",
            "ip": "192.0.2.10",
            "port": "22",
            "protocol": "tcp",
            "type": "tcp",
            "matched_at": "192.0.2.10:22",
            "cve_ids": ["CVE-2016-6210", "CVE-2018-15473"],
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2016-6210",
                "https://nvd.nist.gov/vuln/detail/CVE-2018-15473",
            ],
        }
        for index, cve_id in enumerate(raw["cve_ids"], start=1):
            connection.execute("""
                INSERT INTO platform_findings(
                    finding_key, asset_key, source, vulnerability_id, title, severity,
                    matched_at, scan_report_id, first_seen, last_seen, raw_json
                ) VALUES (?, ?, 'nuclei', ?, ?, 'info', ?, 'legacy-report',
                          '2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00', ?)
            """, (
                f"legacy-{index}",
                "ip:192.0.2.10",
                cve_id,
                "OpenSSH Service - Detect",
                "192.0.2.10:22",
                json.dumps(raw),
            ))

    items, total = list_findings_page(status="all", limit=20)

    assert total == 1
    assert len(items) == 1
    assert items[0]["vulnerability_id"] == "openssh-detect"
    assert items[0]["finding_type"] == "service_detection"
    assert items[0]["raw"]["cve_ids"] == []


def test_topology_agent_and_external_reports_correlate_by_ip(tmp_path, monkeypatch):
    db = tmp_path / "platform.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    topology = {"nodes": [{"id": 1, "type": "host"}], "edges": []}
    snapshot = save_topology(
        topology=topology,
        assets=[{"node_id": 1, "ip": "10.10.0.15", "mac_address": "00:11:22:33:44:55"}],
        model={"score": 0.8},
        diagnostics={"issues": []},
        summary="ok",
    )
    assert snapshot

    record_external_report("external-test", {
        "hosts": [{"address": "10.10.0.15", "hostnames": ["app01.internal"], "services": []}],
        "findings": [],
    })
    asset_key = record_agent_report("agent-test", {
        "hostname": "app01.internal",
        "machine_id": "machine-identity-01",
        "ip_addresses": ["10.10.0.15"],
        "mac_addresses": ["00:11:22:33:44:55"],
        "os_name": "Debian",
        "os_version": "12",
        "agent_version": "0.1.0",
        "findings": [{
            "vulnerability_id": "CVE-2025-1234",
            "severity": "High",
            "package": "openssl",
            "installed_version": "3.0.0",
            "fixed_versions": ["3.0.1"],
        }],
    })
    asset = get_asset(asset_key)
    assert asset is not None
    assert asset["primary_ip"] == "10.10.0.15"
    assert asset["os_name"] == "Debian"
    assert len(list_assets()) == 1
    findings = list_findings()
    assert len(findings) == 1
    assert findings[0]["vulnerability_id"] == "CVE-2025-1234"
    assert findings[0]["finding_type"] == "vulnerability"
    assert overview()["assets_total"] == 1



def test_nuclei_service_detection_is_not_classified_as_vulnerability(tmp_path, monkeypatch):
    db = tmp_path / "finding-types.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    record_external_report("nuclei-detection-test", {
        "hosts": [{
            "address": "192.0.2.10",
            "hostnames": ["ssh-host"],
            "services": [{"port": 22, "protocol": "tcp", "name": "ssh"}],
        }],
        "findings": [{
            "source": "nuclei",
            "template_id": "openssh-detect",
            "title": "OpenSSH Service - Detect",
            "severity": "info",
            "finding_type": "service_detection",
            "template_tags": ["network", "ssh", "detect", "detection"],
            "cve_ids": [],
            "host": "192.0.2.10",
            "ip": "192.0.2.10",
            "port": "22",
            "protocol": "tcp",
            "matched_at": "192.0.2.10:22",
        }],
    })

    detections, detection_total = list_findings_page(
        finding_type="service_detection", status="all"
    )
    vulnerabilities, vulnerability_total = list_findings_page(
        finding_type="vulnerability", status="all"
    )

    assert detection_total == 1
    assert detections[0]["vulnerability_id"] == "openssh-detect"
    assert detections[0]["finding_type"] == "service_detection"
    assert detections[0]["raw"]["cve_ids"] == []
    assert vulnerability_total == 0
    summary = overview()
    assert summary["findings_by_type"]["service_detection"] == 1
    assert summary["open_findings"] == 1
    assert summary["open_security_findings"] == 0
    assets = list_assets()
    assert assets[0]["open_findings"] == 1
    assert assets[0]["open_security_findings"] == 0


def test_nuclei_finding_lifecycle_marks_not_observed_and_reopens(tmp_path, monkeypatch):
    db = tmp_path / "nuclei-lifecycle.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    coverage = {
        "http": {"status": "skipped_no_http_targets", "targets": []},
        "network": {
            "status": "completed",
            "targets": ["192.0.2.10:22"],
            "tags": ["detect", "discovery"],
            "template_paths": [],
            "types": ["tcp", "ssl"],
            "severity": "info,low,medium,high,critical,unknown",
        },
    }
    host = {
        "address": "192.0.2.10",
        "hostnames": ["ssh-host"],
        "services": [{"port": 22, "protocol": "tcp", "name": "ssh"}],
    }
    finding = {
        "source": "nuclei",
        "template_id": "openssh-detect",
        "title": "OpenSSH Service - Detect",
        "severity": "info",
        "finding_type": "service_detection",
        "template_tags": ["network", "ssh", "detect", "detection"],
        "cve_ids": [],
        "host": "192.0.2.10",
        "ip": "192.0.2.10",
        "port": "22",
        "protocol": "tcp",
        "type": "tcp",
        "matched_at": "192.0.2.10:22",
    }

    first = record_external_report("nuclei-run-1", {
        "hosts": [host],
        "findings": [finding],
        "scan_coverage": coverage,
    })
    assert first["marked_not_observed"] == 0

    absent = record_external_report("nuclei-run-2", {
        "hosts": [host],
        "findings": [],
        "scan_coverage": coverage,
    })
    assert absent["marked_not_observed"] == 1
    not_observed, not_observed_total = list_findings_page(
        status="not_observed", finding_type="service_detection"
    )
    assert not_observed_total == 1
    assert not_observed[0]["seen_count"] == 1
    assert not_observed[0]["reopen_count"] == 0
    assert not_observed[0]["not_observed_at"]
    assert not_observed[0]["last_checked_report_id"] == "nuclei-run-2"

    repeated_absence = record_external_report("nuclei-run-2b", {
        "hosts": [host],
        "findings": [],
        "scan_coverage": coverage,
    })
    assert repeated_absence["marked_not_observed"] == 0
    not_observed, _ = list_findings_page(
        status="not_observed", finding_type="service_detection"
    )
    assert not_observed[0]["not_observed_at"]
    assert not_observed[0]["last_checked_report_id"] == "nuclei-run-2b"

    returned = record_external_report("nuclei-run-3", {
        "hosts": [host],
        "findings": [finding],
        "scan_coverage": coverage,
    })
    assert returned["reopened"] == 1
    open_items, open_total = list_findings_page(status="open", finding_type="service_detection")
    assert open_total == 1
    assert open_items[0]["seen_count"] == 2
    assert open_items[0]["reopen_count"] == 1
    assert open_items[0]["not_observed_at"] is None
    assert open_items[0]["scan_report_id"] == "nuclei-run-3"


def test_nuclei_failed_or_changed_scope_does_not_mark_findings_not_observed(tmp_path, monkeypatch):
    db = tmp_path / "nuclei-coverage.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    host = {
        "address": "192.0.2.11",
        "hostnames": [],
        "services": [{"port": 22, "protocol": "tcp", "name": "ssh"}],
    }
    finding = {
        "template_id": "openssh-detect",
        "title": "OpenSSH Service - Detect",
        "severity": "info",
        "finding_type": "service_detection",
        "host": "192.0.2.11",
        "ip": "192.0.2.11",
        "port": "22",
        "protocol": "tcp",
        "type": "tcp",
        "matched_at": "192.0.2.11:22",
    }
    baseline = {
        "network": {
            "status": "completed", "targets": ["192.0.2.11:22"],
            "tags": ["detect", "discovery"], "template_paths": [],
            "types": ["tcp", "ssl"], "severity": "info,low,medium,high,critical,unknown",
        }
    }
    record_external_report("coverage-1", {
        "hosts": [host], "findings": [finding], "scan_coverage": baseline,
    })

    failed = {"network": {**baseline["network"], "status": "failed"}}
    record_external_report("coverage-2", {
        "hosts": [host], "findings": [], "scan_coverage": failed,
    })
    changed_profile = {"network": {**baseline["network"], "tags": ["openssh"]}}
    record_external_report("coverage-3", {
        "hosts": [host], "findings": [], "scan_coverage": changed_profile,
    })

    still_open, total = list_findings_page(status="open", finding_type="service_detection")
    assert total == 1
    assert still_open[0]["seen_count"] == 1


def test_grype_full_root_report_reconciles_missing_findings(tmp_path, monkeypatch):
    db = tmp_path / "grype-lifecycle.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    base = {
        "hostname": "agent-host",
        "machine_id": "agent-host-id",
        "ip_addresses": ["192.0.2.20"],
        "mac_addresses": [],
        "os_name": "Debian",
        "os_version": "13",
        "architecture": "x86_64",
        "agent_version": "0.1.0",
        "grype_version": "test",
        "scan_root": "/host",
        "scan_is_full_host": True,
    }
    finding = {
        "vulnerability_id": "CVE-2025-5555",
        "severity": "high",
        "package": "openssl",
        "installed_version": "3.0.0",
    }
    record_agent_report("grype-run-1", {**base, "findings": [finding]})
    record_agent_report("grype-run-2", {**base, "findings": []})
    record_agent_report("grype-run-2b", {**base, "findings": []})

    missing, total = list_findings_page(source="grype", status="not_observed")
    assert total == 1
    assert missing[0]["seen_count"] == 1
    assert missing[0]["last_checked_report_id"] == "grype-run-2b"

    record_agent_report("grype-run-3", {**base, "findings": [finding]})
    current, total = list_findings_page(source="grype", status="open")
    assert total == 1
    assert current[0]["seen_count"] == 2
    assert current[0]["reopen_count"] == 1


def test_grype_scoped_scan_does_not_mark_full_host_findings_not_observed(tmp_path, monkeypatch):
    db = tmp_path / "grype-scoped.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    base = {
        "hostname": "agent-host",
        "machine_id": "agent-host-id",
        "ip_addresses": ["192.0.2.21"],
        "os_name": "Debian",
        "os_version": "13",
    }
    finding = {
        "vulnerability_id": "CVE-2025-7777",
        "severity": "medium",
        "package": "curl",
        "installed_version": "8.0.0",
    }
    record_agent_report("grype-full", {
        **base, "scan_root": "/host", "scan_is_full_host": True, "findings": [finding],
    })
    record_agent_report("grype-scoped", {
        **base, "scan_root": "/host/opt/application", "scan_is_full_host": False, "findings": [],
    })

    items, total = list_findings_page(source="grype", status="open")
    assert total == 1
    assert items[0]["vulnerability_id"] == "CVE-2025-7777"
    assert items[0]["seen_count"] == 1


def test_findings_filters_search_sort_and_pagination(tmp_path, monkeypatch):
    db = tmp_path / "findings.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    web_asset = record_agent_report("agent-web", {
        "hostname": "web-01",
        "machine_id": "machine-web-01",
        "ip_addresses": ["10.10.0.10"],
        "findings": [
            {
                "vulnerability_id": "CVE-2025-0001",
                "severity": "Critical",
                "package": "openssl",
                "installed_version": "3.0.0",
            },
            {
                "vulnerability_id": "CVE-2025-0002",
                "severity": "Medium",
                "package": "curl",
                "installed_version": "8.0.0",
            },
        ],
    })
    record_agent_report("agent-db", {
        "hostname": "db-01",
        "machine_id": "machine-db-01",
        "ip_addresses": ["10.10.0.20"],
        "findings": [{
            "vulnerability_id": "CVE-2025-0003",
            "severity": "High",
            "package": "postgresql",
            "installed_version": "15.0",
        }],
    })
    record_external_report("nuclei-test", {
        "hosts": [{
            "address": "10.10.0.10",
            "hostnames": ["web-01"],
            "services": [],
        }],
        "findings": [{
            "host": "10.10.0.10",
            "cve_ids": ["CVE-2025-0004"],
            "title": "HTTP exposure",
            "severity": "High",
            "finding_type": "vulnerability",
            "matched_at": "http://10.10.0.10:8080/health",
        }],
    })

    all_items, total = list_findings_page(status="all", limit=20)
    assert total == 4
    assert len(all_items) == 4

    by_host, host_total = list_findings_page(asset_key=web_asset, status="all")
    assert host_total == 3
    assert {item["asset"]["hostname"] for item in by_host} == {"web-01"}

    critical, critical_total = list_findings_page(severity="critical", status="all")
    assert critical_total == 1
    assert critical[0]["vulnerability_id"] == "CVE-2025-0001"

    grype, grype_total = list_findings_page(source="grype", status="all")
    assert grype_total == 3
    assert all(item["source"] == "grype" for item in grype)

    combined, combined_total = list_findings_page(
        asset_key=web_asset,
        severity="medium",
        source="grype",
        status="open",
    )
    assert combined_total == 1
    assert combined[0]["vulnerability_id"] == "CVE-2025-0002"

    host_search, host_search_total = list_findings_page(search="db-01", status="all")
    assert host_search_total == 1
    assert host_search[0]["asset"]["hostname"] == "db-01"

    id_search, id_search_total = list_findings_page(search="CVE-2025-0004", status="all")
    assert id_search_total == 1
    assert id_search[0]["source"] == "nuclei"

    sorted_items, _ = list_findings_page(
        sort_by="hostname",
        sort_order="asc",
        status="all",
        limit=20,
    )
    assert sorted_items[0]["asset"]["hostname"] == "db-01"

    page, page_total = list_findings_page(
        status="all",
        sort_by="vulnerability_id",
        sort_order="asc",
        limit=1,
        offset=1,
    )
    assert page_total == 4
    assert len(page) == 1
    assert page[0]["vulnerability_id"] == "CVE-2025-0002"

    with pytest.raises(ValueError):
        list_findings_page(sort_by="severity; DROP TABLE assets")
