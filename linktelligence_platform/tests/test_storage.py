import pytest

from linktelligence_platform.storage import (
    get_asset,
    list_assets,
    list_findings,
    list_findings_page,
    overview,
    record_agent_report,
    record_external_report,
    save_topology,
)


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
    assert overview()["findings_by_type"]["service_detection"] == 1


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
