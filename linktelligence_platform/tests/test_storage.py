from linktelligence_platform.storage import (
    get_asset,
    list_assets,
    list_findings,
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
    assert overview()["assets_total"] == 1
