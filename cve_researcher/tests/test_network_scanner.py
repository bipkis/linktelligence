import json
import sqlite3
import subprocess

import pytest

from cve_researcher.config import validate_scan_target
from cve_researcher.finding_classification import classify_nuclei_finding
from cve_researcher.network_scanner import (
    _tcp_targets,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    run_network_scan,
)


def test_target_requires_explicit_allowlist(monkeypatch):
    monkeypatch.delenv("CVE_ALLOWED_CIDRS", raising=False)
    with pytest.raises(PermissionError):
        validate_scan_target("192.0.2.10")


def test_target_must_be_inside_allowlist(monkeypatch):
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.10.0.0/24")
    with pytest.raises(PermissionError):
        validate_scan_target("10.11.0.10")


def test_target_limit(monkeypatch):
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.0.0.0/8")
    with pytest.raises(ValueError):
        validate_scan_target("10.10.0.0/16", max_targets=256)


def test_target_cidr_allowlist(monkeypatch):
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.20.0.0/24")
    network = validate_scan_target("10.20.0.12")
    assert str(network) == "10.20.0.12/32"

def test_http_service_profile_maps_known_products():
    from cve_researcher.network_scanner import _http_service_profile

    assert _http_service_profile({
        "name": "http",
        "product": "nginx",
        "cpes": ["cpe:/a:igor_sysoev:nginx"],
    }) == "nginx"

    assert _http_service_profile({
        "name": "http",
        "product": "Caddy httpd",
    }) == "caddy"

    assert _http_service_profile({
        "name": "http",
        "product": "Microsoft HTTPAPI httpd",
        "cpes": ["cpe:/o:microsoft:windows"],
    }) == "windows_httpapi"

    assert _http_service_profile({
        "name": "http",
        "product": "LG smart TV http service",
    }) == "lg_smart_tv"

    assert _http_service_profile({
        "name": "http",
        "product": "",
    }) == "unknown_web"

def test_http_scan_plan_groups_targets_by_exact_templates():
    from cve_researcher.network_scanner import _build_http_scan_plan

    hosts = [
        {
            "address": "192.0.2.10",
            "services": [
                {
                    "port": 80,
                    "protocol": "tcp",
                    "name": "http",
                    "product": "nginx",
                    "tunnel": "",
                }
            ],
        },
        {
            "address": "192.0.2.11",
            "services": [
                {
                    "port": 443,
                    "protocol": "tcp",
                    "name": "http",
                    "product": "Caddy httpd",
                    "tunnel": "ssl",
                }
            ],
        },
    ]

    templates = {
        "nginx": ["/templates/tech-detect.yaml", "/templates/nginx-version.yaml"],
        "caddy": ["/templates/tech-detect.yaml"],
    }

    groups, profiles, skipped, truncated = _build_http_scan_plan(
        hosts, templates, 128
    )

    assert set(profiles) == {
        "http://192.0.2.10:80",
        "https://192.0.2.11:443",
    }
    assert len(groups) == 2
    assert skipped == []
    assert truncated == 0
    assert profiles["http://192.0.2.10:80"]["service_profile"] == "nginx"
    assert profiles["https://192.0.2.11:443"]["service_profile"] == "caddy"


def test_network_scan_runs_http_service_profiles_once_and_preserves_tcp_phase(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TYPES", "tcp,ssl")
    from pathlib import Path

    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("CVE_NUCLEI_TEMPLATES_DIR", str(tmp_path))
    monkeypatch.setenv("CVE_NUCLEI_HTTP_MAX_TARGETS", "128")
    monkeypatch.setenv(
        "CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON",
        json.dumps({
            "nginx": [
                "http/technologies/tech-detect.yaml",
                "http/technologies/nginx/nginx-version.yaml",
                "http/misconfiguration/nginx/nginx-status.yaml",
            ],
            "caddy": ["http/technologies/tech-detect.yaml"],
        }),
    )
    monkeypatch.setenv(
        "CVE_NUCLEI_SERVICE_TEMPLATES_JSON",
        json.dumps({
            "ssh": ["network/detection/openssh-detect.yaml"],
        }),
    )
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TAGS", "")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TEMPLATES", "")
    monkeypatch.setattr(
        "cve_researcher.network_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}",
    )

    template_paths = [
        "http/technologies/tech-detect.yaml",
        "http/technologies/nginx/nginx-version.yaml",
        "http/misconfiguration/nginx/nginx-status.yaml",
        "network/detection/openssh-detect.yaml",
    ]
    for relative_path in template_paths:
        template = tmp_path / relative_path
        template.parent.mkdir(parents=True, exist_ok=True)
        template.write_text("id: test-template\\n", encoding="utf-8")

    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" product="OpenSSH"/>
          </port>
          <port protocol="tcp" portid="80"><state state="open"/>
            <service name="http" product="nginx"/>
          </port>
        </ports>
      </host>
      <host>
        <status state="up"/>
        <address addr="192.0.2.11" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/>
            <service name="https" product="Caddy httpd" tunnel="ssl"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    commands = []
    nuclei_runs = []

    def fake_run(command, timeout):
        commands.append(command)
        if command[0].endswith("nmap"):
            return subprocess.CompletedProcess(command, 0, nmap_xml, "")

        target_file = command[command.index("-list") + 1]
        targets = Path(target_file).read_text(encoding="utf-8").splitlines()
        nuclei_runs.append((command, targets))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)

    report = run_network_scan("192.0.2.0/24")

    http_runs = [
        (command, targets)
        for command, targets in nuclei_runs
        if command[command.index("-type") + 1] == "http"
    ]
    tcp_runs = [
        (command, targets)
        for command, targets in nuclei_runs
        if command[command.index("-type") + 1] == "tcp,ssl"
    ]

    assert len(http_runs) == 2
    assert len(tcp_runs) == 1
    assert {
        target
        for _, targets in http_runs
        for target in targets
    } == {
        "http://192.0.2.10:80",
        "https://192.0.2.11:443",
    }

    nginx_command = next(
        command for command, targets in http_runs
        if "http://192.0.2.10:80" in targets
    )
    nginx_templates = {
        nginx_command[index + 1]
        for index, value in enumerate(nginx_command[:-1])
        if value == "-t"
    }
    assert nginx_templates == {
        str(tmp_path / "http/technologies/tech-detect.yaml"),
        str(tmp_path / "http/technologies/nginx/nginx-version.yaml"),
        str(tmp_path / "http/misconfiguration/nginx/nginx-status.yaml"),
    }

    tcp_command, tcp_targets = tcp_runs[0]
    assert tcp_targets == ["192.0.2.10:22"]
    assert tcp_command[tcp_command.index("-t") + 1] == str(
        tmp_path / "network/detection/openssh-detect.yaml"
    )

    assert report["scanner"]["nuclei_http_service_mode"] is True
    assert report["scanner"]["nuclei_http_service_profiles"] == ["caddy", "nginx"]
    assert report["scanner"]["nuclei_http_target_count"] == 2
    assert report["scanner"]["nuclei_http_status"] == "completed"
    assert report["scanner"]["nuclei_network_service_mode"] is True
    assert report["scanner"]["nuclei_network_status"] == "completed"
    assert report["scanner"]["nuclei_network_target_count"] == 1
    assert report["scan_coverage"]["http"]["target_profiles"][
        "http://192.0.2.10:80"
    ]["service_profile"] == "nginx"
    assert report["scan_coverage"]["http"]["target_profiles"][
        "https://192.0.2.11:443"
    ]["service_profile"] == "caddy"
    assert report["scan_coverage"]["http"]["discovered_targets"] == [
        "http://192.0.2.10:80",
        "https://192.0.2.11:443",
    ]


def test_network_scan_skips_service_scan_when_discovery_finds_no_hosts(monkeypatch):
    monkeypatch.delenv("CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON", raising=False)
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.20.0.15/32")
    monkeypatch.setenv("CVE_NUCLEI_SERVICE_TEMPLATES_JSON", "{}")
    monkeypatch.setattr(
        "cve_researcher.network_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}",
    )

    commands = []

    def fake_run(command, timeout):
        commands.append(command)
        return subprocess.CompletedProcess(
            command, 0, "<nmaprun></nmaprun>", ""
        )

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)

    report = run_network_scan("10.20.0.15")

    assert len(commands) == 1
    assert "-sn" in commands[0]
    assert report["scanner"]["nmap_discovery_status"] == "completed_no_hosts"
    assert report["scanner"]["nmap_service_scan_status"] == "skipped_no_hosts"
    assert report["summary"]["hosts_discovered"] == 0
    assert report["hosts"] == []

def test_parse_nmap_xml_only_open_services():
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.20.0.15" addrtype="ipv4"/>
        <hostnames><hostname name="app01.internal"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/>
            <service name="https" product="nginx" version="1.24.0" tunnel="ssl"/>
          </port>
          <port protocol="tcp" portid="22"><state state="closed"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    hosts = parse_nmap_xml(xml)
    assert len(hosts) == 1
    assert hosts[0]["address"] == "10.20.0.15"
    assert len(hosts[0]["services"]) == 1
    assert hosts[0]["services"][0]["product"] == "nginx"


def test_parse_nuclei_jsonl_extracts_cve():
    line = json.dumps({
        "template-id": "CVE-2024-12345",
        "info": {"name": "Example vulnerability", "severity": "high", "reference": ["https://example.test/advisory"]},
        "matched-at": "https://10.20.0.15/",
        "host": "10.20.0.15",
    })
    result = parse_nuclei_jsonl(line)
    assert len(result) == 1
    assert result[0]["cve_ids"] == ["CVE-2024-12345"]
    assert result[0]["severity"] == "high"



def test_parse_nuclei_does_not_promote_reference_cves_to_target_findings():
    line = json.dumps({
        "template-id": "openssh-detect",
        "info": {
            "name": "OpenSSH Service - Detect",
            "severity": "info",
            "tags": ["network", "ssh", "detect", "detection", "discovery"],
            "reference": [
                "https://nvd.nist.gov/vuln/detail/CVE-2016-6210",
                "https://nvd.nist.gov/vuln/detail/CVE-2018-15473",
            ],
            "classification": {"cve-id": None},
        },
        "host": "192.0.2.10",
        "port": "22",
        "type": "tcp",
        "matched-at": "192.0.2.10:22",
    })

    finding = parse_nuclei_jsonl(line)[0]

    assert finding["cve_ids"] == []
    assert finding["finding_type"] == "service_detection"
    assert finding["template_tags"] == ["network", "ssh", "detect", "detection", "discovery"]


def test_parse_nuclei_extracts_only_structured_cve_metadata():
    line = json.dumps({
        "template-id": "web-check",
        "info": {
            "name": "Example vulnerability",
            "severity": "high",
            "tags": ["cve", "http"],
            "reference": ["https://example.test/CVE-2020-1111"],
            "classification": {"cve-id": "CVE-2025-12345"},
        },
        "host": "192.0.2.11",
    })

    finding = parse_nuclei_jsonl(line)[0]

    assert finding["cve_ids"] == ["CVE-2025-12345"]
    assert finding["finding_type"] == "vulnerability"


@pytest.mark.parametrize(
    ("template_id", "tags", "severity", "expected"),
    [
        ("CVE-2025-1234", [], "high", "vulnerability"),
        ("generic-rce-check", ["rce", "network"], "critical", "vulnerability"),
        ("mongodb-unauth", ["unauth", "network"], "high", "exposure"),
        ("nginx-config-check", ["misconfig"], "medium", "misconfiguration"),
        ("cobalt-strike-c2", ["c2", "detect"], "info", "threat_detection"),
        ("openssh-detect", ["ssh", "detect"], "info", "service_detection"),
        ("generic-banner", [], "info", "informational"),
        ("unknown-check", [], "high", "unclassified"),
    ],
)
def test_nuclei_finding_classification(template_id, tags, severity, expected):
    assert classify_nuclei_finding(
        template_id,
        tags=tags,
        severity=severity,
    ) == expected


def test_tcp_targets_uses_only_open_tcp_services_and_formats_ipv6():
    hosts = [
        {
            "address": "192.0.2.10",
            "services": [
                {"port": 22, "protocol": "tcp"},
                {"port": 111, "protocol": "tcp"},
                {"port": 111, "protocol": "udp"},
                {"port": 70000, "protocol": "tcp"},
            ],
        },
        {
            "address": "2001:db8::10",
            "services": [{"port": 443, "protocol": "tcp"}],
        },
    ]
    assert _tcp_targets(hosts) == [
        "192.0.2.10:111",
        "192.0.2.10:22",
        "[2001:db8::10]:443",
    ]


def test_parse_nuclei_jsonl_extracts_tcp_endpoint():
    line = json.dumps({
        "template-id": "rpcbind-portmapper-detect",
        "info": {"name": "Rpcbind Portmapper - Detect", "severity": "info"},
        "matched-at": "192.0.2.10:111",
        "host": "192.0.2.10:111",
        "port": "111",
        "type": "tcp",
    })
    finding = parse_nuclei_jsonl(line)[0]
    assert finding["ip"] == "192.0.2.10"
    assert finding["host"] == "192.0.2.10"
    assert finding["port"] == "111"
    assert finding["protocol"] == "tcp"
    assert finding["severity"] == "info"


def test_network_scan_runs_http_and_tcp_nuclei_phases(monkeypatch):
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TYPES", "tcp,ssl")
    monkeypatch.delenv("CVE_NUCLEI_SERVICE_TEMPLATES_JSON", raising=False)
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.20.0.15/32")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_MAX_TARGETS", "100")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TAGS", "openssh,ssh")
    monkeypatch.setenv(
        "CVE_NUCLEI_NETWORK_TEMPLATES",
        "/approved/extra-template.yaml",
    )
    monkeypatch.delenv(
        "CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON",
        raising=False,
    )
    monkeypatch.setattr(
        "cve_researcher.network_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}",
    )
    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.20.0.15" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80"><state state="open"/>
            <service name="http"/>
          </port>
          <port protocol="tcp" portid="111"><state state="open"/>
            <service name="rpcbind"/>
          </port>
          <port protocol="udp" portid="53"><state state="open"/>
            <service name="domain"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    http_output = json.dumps({
        "template-id": "http-test",
        "info": {"name": "HTTP test", "severity": "medium"},
        "matched-at": "http://10.20.0.15:80",
        "host": "10.20.0.15",
        "ip": "10.20.0.15",
        "port": "80",
        "type": "http",
    })
    tcp_output = json.dumps({
        "template-id": "rpcbind-portmapper-detect",
        "info": {"name": "RPCbind", "severity": "info"},
        "matched-at": "10.20.0.15:111",
        "host": "10.20.0.15:111",
        "port": "111",
        "type": "tcp",
    })
    commands = []

    def fake_run(command, timeout):
        commands.append(command)
        if command[0].endswith("nmap"):
            return subprocess.CompletedProcess(command, 0, nmap_xml, "")
        if "-type" in command:
            return subprocess.CompletedProcess(command, 0, tcp_output, "")
        return subprocess.CompletedProcess(command, 0, http_output, "")

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)
    report = run_network_scan("10.20.0.15")

    assert report["scanner"]["nuclei_http_status"] == "completed"
    assert report["scanner"]["nuclei_network_status"] == "completed"
    assert report["summary"]["nuclei_http_targets"] == 1
    assert report["summary"]["nuclei_network_targets"] == 2
    assert report["summary"]["nuclei_findings"] == 2
    assert report["scan_coverage"]["http"]["status"] == "completed"
    assert report["scan_coverage"]["http"]["targets"] == ["http://10.20.0.15:80"]
    assert report["scan_coverage"]["network"]["status"] == "completed"
    assert report["scan_coverage"]["network"]["targets"] == [
        "10.20.0.15:111", "10.20.0.15:80"
    ]
    network_command = next(command for command in commands if "-type" in command)
    assert network_command[network_command.index("-type") + 1] == "tcp,ssl"
    template_paths = [
        network_command[index + 1]
        for index, value in enumerate(network_command[:-1])
        if value == "-t"
    ]
    assert template_paths == ["/approved/extra-template.yaml"]
    assert network_command[network_command.index("-tags") + 1] == "openssh,ssh"


def test_network_nuclei_is_skipped_when_template_allowlist_is_empty(monkeypatch):
    monkeypatch.delenv("CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON", raising=False)
    monkeypatch.delenv("CVE_NUCLEI_SERVICE_TEMPLATES_JSON", raising=False)
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.20.0.15/32")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TEMPLATES", "")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TAGS", "")
    monkeypatch.setattr(
        "cve_researcher.network_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}",
    )
    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.20.0.15" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    commands = []

    def fake_run(command, timeout):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, nmap_xml, "")

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)
    report = run_network_scan("10.20.0.15")

    assert report["scanner"]["nuclei_network_status"] == "skipped_no_templates"
    assert report["summary"]["nuclei_network_findings"] == 0
    assert not any("-type" in command for command in commands)
    assert any("CVE_NUCLEI_NETWORK_TAGS and CVE_NUCLEI_NETWORK_TEMPLATES are empty" in item
               for item in report["warnings"])


def test_external_tcp_findings_are_persisted_per_endpoint(tmp_path, monkeypatch):
    from linktelligence_platform.storage import record_external_report

    database = tmp_path / "platform.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(database))
    report = {
        "hosts": [{"address": "192.0.2.10", "hostnames": [], "services": []}],
        "findings": [
            {
                "host": "192.0.2.10",
                "ip": "192.0.2.10",
                "port": "111",
                "protocol": "tcp",
                "template_id": "rpcbind-portmapper-detect",
                "title": "RPCbind Portmapper",
                "severity": "info",
                "matched_at": "192.0.2.10:111",
                "cve_ids": [],
            },
            {
                "host": "192.0.2.10",
                "ip": "192.0.2.10",
                "port": "222",
                "protocol": "tcp",
                "template_id": "rpcbind-portmapper-detect",
                "title": "RPCbind Portmapper",
                "severity": "info",
                "matched_at": "192.0.2.10:222",
                "cve_ids": [],
            },
        ],
    }
    record_external_report("test-report", report)

    with sqlite3.connect(database) as connection:
        rows = connection.execute(
            "SELECT severity, vulnerability_id, matched_at, source "
            "FROM platform_findings ORDER BY matched_at"
        ).fetchall()
    assert len(rows) == 2
    assert [row[2] for row in rows] == ["192.0.2.10:111", "192.0.2.10:222"]
    assert all(row[0] == "info" and row[3] == "nuclei" for row in rows)



@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([], "skipped_no_templates"),
        (["completed"], "completed"),
        (["completed", "failed"], "partial"),
        (["failed", "timeout"], "timeout"),
        (["failed"], "failed"),
    ],
)
def test_combine_nuclei_phase_statuses(statuses, expected):
    from cve_researcher.network_scanner import _combine_nuclei_phase_statuses

    assert _combine_nuclei_phase_statuses(statuses) == expected


def test_service_profile_maps_known_nmap_services():
    from cve_researcher.network_scanner import _service_profile

    assert _service_profile({"name": "ssh", "port": 22}) == "ssh"
    assert _service_profile({"name": "postgresql", "port": 5432}) == "postgresql"
    assert _service_profile({"name": "redis", "port": 6379}) == "redis"
    assert _service_profile({"name": "microsoft-ds", "port": 445}) == "smb"
    assert _service_profile({"name": "netbios-ssn", "port": 139}) is None
    assert _service_profile({"name": "ms-wbt-server", "port": 3389}) == "rdp"
    assert _service_profile({"name": "telnet", "port": 23}) == "telnet"
    assert _service_profile({"name": "http", "port": 8080}) is None
    assert _service_profile({"name": "unknown", "port": 49152}) is None


def test_network_scan_uses_only_service_matched_template_profiles(tmp_path, monkeypatch):
    monkeypatch.delenv("CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON", raising=False)
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "192.0.2.10/32")
    monkeypatch.setenv("CVE_NUCLEI_TEMPLATES_DIR", str(tmp_path))
    monkeypatch.setenv(
        "CVE_NUCLEI_SERVICE_TEMPLATES_JSON",
        json.dumps({
            "ssh": ["network/detection/openssh-detect.yaml"],
            "postgresql": ["network/detection/postgresql-detect.yaml"],
        }),
    )
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TAGS", "detect,discovery")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TEMPLATES", "")
    monkeypatch.setattr(
        "cve_researcher.network_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}",
    )

    ssh_template = tmp_path / "network/detection/openssh-detect.yaml"
    postgres_template = tmp_path / "network/detection/postgresql-detect.yaml"
    ssh_template.parent.mkdir(parents=True)
    ssh_template.write_text("id: openssh-detect\n", encoding="utf-8")
    postgres_template.write_text("id: postgresql-detect\n", encoding="utf-8")

    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" product="OpenSSH"/>
          </port>
          <port protocol="tcp" portid="5432"><state state="open"/>
            <service name="postgresql" product="PostgreSQL"/>
          </port>
          <port protocol="tcp" portid="6379"><state state="open"/>
            <service name="redis" product="Redis"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    commands = []
    captured_targets = []

    def fake_run(command, timeout):
        commands.append(command)
        if command[0].endswith("nmap"):
            return subprocess.CompletedProcess(command, 0, nmap_xml, "")
        target_file = command[command.index("-list") + 1]
        from pathlib import Path
        captured_targets.extend(Path(target_file).read_text(encoding="utf-8").splitlines())
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)
    report = run_network_scan("192.0.2.10")

    nuclei_commands = [command for command in commands if "-list" in command]
    assert len(nuclei_commands) == 2

    selected_templates = set()
    for command in nuclei_commands:
        selected_templates.update(
            command[index + 1]
            for index, value in enumerate(command[:-1])
            if value == "-t"
        )
        assert "-tags" not in command

    assert set(captured_targets) == {"192.0.2.10:22", "192.0.2.10:5432"}
    assert selected_templates == {str(ssh_template), str(postgres_template)}
    assert report["scan_coverage"]["network"]["targets"] == [
        "192.0.2.10:22",
        "192.0.2.10:5432",
    ]
    assert report["scan_coverage"]["network"]["target_profiles"]["192.0.2.10:22"]["service_profile"] == "ssh"
    assert report["scan_coverage"]["network"]["target_profiles"]["192.0.2.10:5432"]["service_profile"] == "postgresql"
    assert report["scan_coverage"]["network"]["skipped_targets"] == [
        {
            "target": "192.0.2.10:6379",
            "service": "redis",
            "profile": "redis",
            "reason": "profile_not_configured",
        }
    ]
    assert report["scanner"]["nuclei_network_target_count"] == 2
    assert report["scanner"]["nuclei_network_service_mode"] is True


def test_service_template_profiles_reject_paths_outside_templates_root(tmp_path, monkeypatch):
    from cve_researcher.network_scanner import _load_service_template_profiles

    templates_root = tmp_path / "templates"
    templates_root.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("id: outside\n", encoding="utf-8")
    monkeypatch.setenv("CVE_NUCLEI_TEMPLATES_DIR", str(templates_root))
    monkeypatch.setenv(
        "CVE_NUCLEI_SERVICE_TEMPLATES_JSON",
        json.dumps({"ssh": [str(outside)]}),
    )

    with pytest.raises(ValueError, match="must stay inside"):
        _load_service_template_profiles()


def test_network_nuclei_phase_supports_javascript_protocol(monkeypatch):
    from cve_researcher.network_scanner import _run_nuclei_phase

    monkeypatch.setenv(
        "CVE_NUCLEI_NETWORK_TYPES",
        "tcp,ssl,javascript",
    )
    captured = {}

    def fake_run(command, timeout):
        captured["command"] = command
        captured["timeout"] = timeout
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("cve_researcher.network_scanner._run", fake_run)

    findings, status, warning = _run_nuclei_phase(
        "/usr/bin/nuclei",
        ["192.0.2.10:445"],
        phase="network",
        timeout=30,
        network_template_paths=[
            "/templates/smb-version-detect.yaml",
            "/templates/smb-v1-supported.yaml",
        ],
        network_template_tags=[],
    )

    command = captured["command"]
    assert command[command.index("-type") + 1] == "tcp,ssl,javascript"
    assert command.count("-t") == 2
    assert status == "completed"
    assert findings == []
    assert warning is None

