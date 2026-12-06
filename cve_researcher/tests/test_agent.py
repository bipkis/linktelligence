from cve_researcher.agent import build_report


def test_build_report_normalizes_grype_matches(monkeypatch):
    monkeypatch.setattr("cve_researcher.agent._os_release", lambda: ("Debian GNU/Linux", "12"))
    monkeypatch.setattr("cve_researcher.agent._listening_ports", lambda: [22, 443])
    monkeypatch.setattr("cve_researcher.agent._apt_policy_for_packages", lambda *args, **kwargs: {"status": "unavailable", "packages": {}})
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
    assert report["findings"][0]["fix_state"] == "unknown"
    assert report["listening_ports"] == [22, 443]

    from cve_researcher.schemas import AgentReport
    AgentReport.model_validate(report)



def test_build_report_marks_matching_host_root_as_full_scan(monkeypatch):
    monkeypatch.setattr("cve_researcher.agent._os_release", lambda root="/": ("Debian", "13"))
    monkeypatch.setattr("cve_researcher.agent._network_identity", lambda: ([], []))
    monkeypatch.setattr("cve_researcher.agent._listening_ports", lambda: [])
    monkeypatch.setattr("cve_researcher.agent._apt_policy_for_packages", lambda *args, **kwargs: {"status": "unavailable", "packages": {}})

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
    monkeypatch.setattr("cve_researcher.agent._apt_policy_for_packages", lambda *args, **kwargs: {"status": "unavailable", "packages": {}})

    report = build_report(
        {"matches": []},
        "grype test",
        "2026-01-01T00:00:00+00:00",
        scan_root=str(tmp_path),
    )

    assert report["scan_root"] == str(tmp_path.resolve())
    assert report["scan_is_full_host"] is False



def test_normalize_grype_match_preserves_fix_state():
    from cve_researcher.agent import _normalize_grype_match

    normalized = _normalize_grype_match({
        "vulnerability": {
            "id": "CVE-2026-1234",
            "fix": {"state": "not-fixed", "versions": []},
        },
        "artifact": {"name": "openssl", "version": "3.0.0"},
    })

    assert normalized is not None
    assert normalized["fix_state"] == "not-fixed"


def test_parse_apt_policy_output_reads_installed_and_candidate_versions():
    from cve_researcher.agent import _parse_apt_policy_output

    output = """python3-jwt:
  Installed: 2.10.1-2+deb13u1
  Candidate: 2.10.1-2+deb13u1
  Version table:
 *** 2.10.1-2+deb13u1 500
        500 https://deb.debian.org/debian trixie/main arm64 Packages
openssl:
  Installed: 3.0.14-1
  Candidate: 3.0.16-1
  Version table:
     3.0.16-1 500
"""
    parsed = _parse_apt_policy_output(output, ["python3-jwt", "openssl"])

    assert parsed["python3-jwt"] == {
        "installed_version": "2.10.1-2+deb13u1",
        "candidate_version": "2.10.1-2+deb13u1",
    }
    assert parsed["openssl"]["candidate_version"] == "3.0.16-1"



def test_agent_report_accepts_inventory_above_previous_api_limit():
    from cve_researcher.schemas import AgentReport, MAX_AGENT_FINDINGS

    findings = [
        {
            "vulnerability_id": f"TEST-{index:06d}",
            "package": "sample-package",
            "installed_version": "1.0.0",
        }
        for index in range(21_392)
    ]
    report = AgentReport.model_validate({
        "hostname": "large-inventory-host",
        "scan_started_at": "2026-12-06T00:00:00+00:00",
        "scan_finished_at": "2026-12-06T00:01:00+00:00",
        "findings": findings,
    })

    assert MAX_AGENT_FINDINGS == 50_000
    assert len(report.findings) == 21_392
