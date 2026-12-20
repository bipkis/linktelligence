from cve_researcher.agent import build_report


def test_canonical_architecture_maps_aarch64_to_debian_arm64():
    from cve_researcher.agent import _canonical_architecture

    assert _canonical_architecture("aarch64") == "arm64"
    assert _canonical_architecture("armv8l") == "arm64"
    assert _canonical_architecture("x86_64") == "amd64"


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



def test_normalize_grype_match_captures_debian_package_identity():
    from cve_researcher.agent import _normalize_grype_match

    normalized = _normalize_grype_match({
        "vulnerability": {"id": "CVE-2026-1234"},
        "artifact": {
            "name": "openssl",
            "version": "3.0.14-1",
            "type": "deb",
            "purl": "pkg:deb/debian/openssl@3.0.14-1",
        },
    })

    assert normalized is not None
    assert normalized["package_type"] == "deb"
    assert normalized["purl"] == "pkg:deb/debian/openssl@3.0.14-1"


def test_apt_package_selection_filters_non_deb_and_prioritizes_severity():
    from cve_researcher.agent import _select_apt_packages

    findings = [
        {"package": "zlib1g", "package_type": "deb", "severity": "high", "fixed_versions": ["1.2.3"]},
        {"package": "container-openssl", "package_type": "apk", "severity": "critical", "fixed_versions": ["3.0.0"]},
        {"package": "openssl", "package_type": "deb", "severity": "critical", "fixed_versions": ["3.0.15"]},
        {"package": "openssl", "package_type": "deb", "severity": "high", "fixed_versions": ["3.0.16"]},
        {"package": "python3-jwt", "purl": "pkg:deb/debian/python3-jwt@2.10.1", "severity": "medium"},
    ]

    selected, requested = _select_apt_packages(findings, limit=2)

    assert requested == 3
    assert selected == ["openssl", "zlib1g"]


def test_grype_scan_command_excludes_container_storage():
    from cve_researcher.agent import DEFAULT_GRYPE_EXCLUDES, _grype_scan_command

    command = _grype_scan_command("/usr/bin/grype", "/host")

    assert command[:4] == ["/usr/bin/grype", "dir:/host", "-o", "json"]
    assert len([value for value in command if value == "--exclude"]) == len(DEFAULT_GRYPE_EXCLUDES)
    assert "--exclude" in command
    assert "./var/lib/docker/**" in command
    assert "./var/lib/containerd/**" in command
    assert "./var/cache/apt/archives" in command
    assert "./var/cache/apt/archives/**" in command



def test_agent_schema_accepts_not_installed_apt_package_status():
    from cve_researcher.schemas import AptPackagePolicy

    policy = AptPackagePolicy.model_validate({
        "installed_version": "",
        "candidate_version": "1.2.3-1",
        "status": "not_installed",
    })

    assert policy.status == "not_installed"


def test_host_apt_options_resolve_paths_from_the_host_root():
    from pathlib import Path

    from cve_researcher.agent import _host_apt_options

    options = _host_apt_options(Path("/host"), "amd64")

    assert "Dir=/host" in options
    assert "Dir::Etc::sourcelist=sources.list" in options
    assert "Dir::Etc::sourceparts=sources.list.d" in options
    assert "Dir::Etc::main=apt.conf" in options
    assert "Dir::Etc::parts=apt.conf.d" in options
    assert f"Dir::State::status={Path('/host') / 'var/lib/dpkg/status'}" in options
    assert "Dir::State::lists=lists/" in options
    assert not any(
        value.startswith("Dir::Etc::") and "etc/apt/" in value
        for value in options
    )


def test_apt_policy_reads_host_installed_package_metadata(monkeypatch, tmp_path):
    import subprocess

    from cve_researcher.agent import _apt_policy_for_packages

    host_status = tmp_path / "var/lib/dpkg/status"
    host_status.parent.mkdir(parents=True)
    host_status.write_text("Package: openssl\nStatus: install ok installed\n")
    (tmp_path / "var/lib/apt/lists").mkdir(parents=True)

    monkeypatch.setattr("cve_researcher.agent.shutil.which", lambda _: "/usr/bin/apt-cache")
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=(
                "openssl:\n"
                "  Installed: 3.0.14-1\n"
                "  Candidate: 3.0.16-1\n"
                "  Version table:\n"
            ),
            stderr="",
        )

    monkeypatch.setattr("cve_researcher.agent.subprocess.run", fake_run)
    report = _apt_policy_for_packages(
        [{"package": "openssl", "package_type": "deb", "severity": "high"}],
        host_root=str(tmp_path),
        os_id="debian",
        architecture="amd64",
    )

    assert report["status"] == "checked"
    assert report["checked_package_count"] == 1
    assert report["packages"]["openssl"] == {
        "installed_version": "3.0.14-1",
        "candidate_version": "3.0.16-1",
        "status": "candidate_available",
    }
    command = captured["command"]
    for option in (
        "Dir::Etc::sourcelist=sources.list",
        "Dir::Etc::sourceparts=sources.list.d",
        f"Dir::State::status={tmp_path / 'var/lib/dpkg/status'}",
        "Dir::State::lists=lists/",
    ):
        assert option in command



def test_apt_policy_batches_and_partial_failure(monkeypatch, tmp_path):
    import subprocess
    from cve_researcher.agent import _apt_policy_for_packages
    from cve_researcher.schemas import AptPolicy

    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").touch()
    (tmp_path / "var/lib/apt/lists").mkdir(parents=True)
    monkeypatch.setattr("cve_researcher.agent.shutil.which", lambda _: "/usr/bin/apt-cache")
    findings = [{"package": f"pkg{i:03}", "package_type": "deb"} for i in range(540)]
    findings += [findings[0], {"package": "--bad", "package_type": "deb"}]
    batches = []

    def fake_run(cmd, **kwargs):
        assert kwargs["env"]["LC_ALL"] == "C"
        names = cmd[cmd.index("policy") + 1:]
        batches.append(len(names))
        if fail and len(batches) == 2:
            raise subprocess.TimeoutExpired(cmd, 30)
        rc = int(fail and len(batches) == 3)
        output = "".join(f"{name}:\n  Installed: 1\n  Candidate: 2\n" for name in names)
        return subprocess.CompletedProcess(cmd, rc, stdout=output, stderr="")

    monkeypatch.setattr("cve_researcher.agent.subprocess.run", fake_run)
    for fail in (False, True):
        batches.clear()
        report = AptPolicy(**_apt_policy_for_packages(
            findings, host_root=str(tmp_path), os_id="debian", architecture="amd64"
        ))
        assert batches == [128, 128, 128, 128, 28]
        assert report.requested_package_count == 540
        assert report.checked_package_count == len(report.packages) == (284 if fail else 540)
        assert report.truncated is fail
        assert report.status == ("error" if fail else "checked")
        assert ("pkg128" in report.packages) is not fail
        assert ("pkg256" in report.packages) is not fail
        assert report.packages["pkg539"].candidate_version == "2"
