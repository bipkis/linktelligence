import json

import pytest

from cve_researcher.config import validate_scan_target
from cve_researcher.network_scanner import parse_nmap_xml, parse_nuclei_jsonl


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
