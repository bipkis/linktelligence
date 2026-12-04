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
    monkeypatch.setenv("CVE_ALLOWED_CIDRS", "10.20.0.15/32")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_MAX_TARGETS", "100")
    monkeypatch.setenv("CVE_NUCLEI_NETWORK_TAGS", "openssh,ssh")
    monkeypatch.setenv(
        "CVE_NUCLEI_NETWORK_TEMPLATES",
        "/approved/extra-template.yaml",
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
