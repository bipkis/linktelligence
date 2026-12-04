from cve_researcher.agent import build_report


def test_build_report_normalizes_grype_matches(monkeypatch):
    monkeypatch.setattr("cve_researcher.agent._os_release", lambda: ("Debian GNU/Linux", "12"))
    monkeypatch.setattr("cve_researcher.agent._listening_ports", lambda: [22, 443])
    report = build_report({
        "matches": [{
            "vulnerability": {
                "id": "CVE-2024-1234",
                "severity": "High",
                "description": "A test issue",
                "dataSource": "https://nvd.nist.gov/",
                "fix": {"versions": ["2.0.1"]},
                "urls": ["https://example.test/advisory"],
            },
            "artifact": {"name": "openssl", "version": "1.1.1"},
        }]
    }, "grype 0.XX", "2026-01-01T00:00:00+00:00")
    assert report["os_name"] == "Debian GNU/Linux"
    assert report["vulnerable_package_count"] == 1
    assert report["findings"][0]["vulnerability_id"] == "CVE-2024-1234"
    assert report["findings"][0]["fixed_versions"] == ["2.0.1"]
    assert report["listening_ports"] == [22, 443]



def test_build_report_marks_matching_host_root_as_full_scan(monkeypatch):
    monkeypatch.setattr("cve_researcher.agent._os_release", lambda root="/": ("Debian", "13"))
    monkeypatch.setattr("cve_researcher.agent._network_identity", lambda: ([], []))
    monkeypatch.setattr("cve_researcher.agent._listening_ports", lambda: [])

    report = build_report(
        {"matches": []},
        "grype test",
        "2026-01-01T00:00:00+00:00",
        host_root="/host",
        scan_root="/host",
    )

    assert report["scan_is_full_host"] is True


def test_build_report_records_scan_root(monkeypatch, tmp_path):
    monkeypatch.setattr("cve_researcher.agent._os_release", lambda root="/": ("Debian", "13"))
    monkeypatch.setattr("cve_researcher.agent._network_identity", lambda: ([], []))
    monkeypatch.setattr("cve_researcher.agent._listening_ports", lambda: [])

    report = build_report(
        {"matches": []},
        "grype test",
        "2026-01-01T00:00:00+00:00",
        scan_root=str(tmp_path),
    )

    assert report["scan_root"] == str(tmp_path.resolve())
    assert report["scan_is_full_host"] is False
