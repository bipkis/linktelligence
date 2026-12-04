"""Non-exploitative network inventory and template-based vulnerability checks."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from .config import validate_scan_target

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9443}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse Nmap XML into host/service inventory; no raw packet data is retained."""
    root = ET.fromstring(xml_text)
    hosts: list[dict[str, Any]] = []
    for host_element in root.findall("host"):
        addresses = host_element.findall("address")
        address = next(
            (item.get("addr") for item in addresses if item.get("addrtype") in {"ipv4", "ipv6"}),
            None,
        )
        if not address:
            continue

        hostnames = [
            item.get("name")
            for item in host_element.findall("./hostnames/hostname")
            if item.get("name")
        ]
        services: list[dict[str, Any]] = []
        for port in host_element.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            service_data = service.attrib if service is not None else {}
            services.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "name": service_data.get("name", "unknown"),
                "product": service_data.get("product", ""),
                "version": service_data.get("version", ""),
                "extra_info": service_data.get("extrainfo", ""),
                "tunnel": service_data.get("tunnel", ""),
                "cpes": [item.text for item in (service.findall("cpe") if service is not None else []) if item.text],
            })
        hosts.append({
            "address": address,
            "hostnames": hostnames,
            "status": (host_element.find("status").get("state")
                       if host_element.find("status") is not None else "unknown"),
            "services": services,
        })
    return hosts


def _http_targets(hosts: list[dict[str, Any]]) -> list[str]:
    targets: set[str] = set()
    for host in hosts:
        address = host["address"]
        for service in host["services"]:
            name = service["name"].lower()
            port = service["port"]
            if "http" not in name and port not in HTTP_PORTS:
                continue
            scheme = "https" if service.get("tunnel") == "ssl" or port in {443, 8443, 9443} else "http"
            # IPv6 URL literals must be enclosed in brackets.
            url_host = f"[{address}]" if ":" in address else address
            targets.add(f"{scheme}://{url_host}:{port}")
    return sorted(targets)


def parse_nuclei_jsonl(output: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info") or {}
        template_id = str(item.get("template-id") or item.get("templateID") or "unknown")
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        candidates = " ".join([template_id, str(info.get("name", "")), *map(str, refs)])
        cve_ids = sorted({match.upper() for match in CVE_RE.findall(candidates)})
        findings.append({
            "source": "nuclei",
            "template_id": template_id,
            "title": str(info.get("name") or template_id)[:512],
            "severity": str(info.get("severity") or "unknown").lower(),
            "matched_at": str(item.get("matched-at") or item.get("matched") or "")[:2048],
            "host": str(item.get("host") or item.get("ip") or "")[:255],
            "type": str(item.get("type") or "")[:64],
            "cve_ids": cve_ids,
            "description": str(info.get("description") or "")[:12000],
            "references": [str(ref)[:2048] for ref in refs[:30]],
            "timestamp": str(item.get("timestamp") or ""),
        })
    return findings


def _run(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_network_scan(target: str) -> dict[str, Any]:
    """Run bounded Nmap discovery and optional safe Nuclei templates."""
    network = validate_scan_target(target)
    target_text = network.with_prefixlen
    nmap_bin = shutil.which(os.getenv("CVE_NMAP_BIN", "nmap"))
    if not nmap_bin:
        raise FileNotFoundError("nmap is not installed or CVE_NMAP_BIN is invalid")

    started_at = utc_now()
    nmap_cmd = [
        nmap_bin,
        "-n",                 # no DNS lookups
        "-Pn",                # do not rely on ICMP discovery
        "-sT",                # TCP connect scan; no raw-packet privileges needed
        "-sV",
        "--version-light",
        "-T3",
        "--top-ports", os.getenv("CVE_NMAP_TOP_PORTS", "100"),
        "--max-retries", "1",
        "--host-timeout", "5m",
        "-oX", "-",
        target_text,
    ]
    nmap_result = _run(nmap_cmd, timeout=int(os.getenv("CVE_NMAP_TIMEOUT", "900")))
    if nmap_result.returncode not in (0, 1):
        message = (nmap_result.stderr or nmap_result.stdout or "Nmap failed")[-2000:]
        raise RuntimeError(f"Nmap failed ({nmap_result.returncode}): {message}")
    try:
        hosts = parse_nmap_xml(nmap_result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap returned invalid XML output") from exc

    nuclei_findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    nuclei_bin = shutil.which(os.getenv("CVE_NUCLEI_BIN", "nuclei"))
    targets = _http_targets(hosts)
    nuclei_status = "unavailable" if not nuclei_bin else "skipped_no_http_targets"
    if targets and nuclei_bin:
        nuclei_status = "pending"
        # A temporary target file avoids shell interpolation and command-line
        # length limits. Raw HTTP request/response data is explicitly omitted.
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write("\n".join(targets) + "\n")
            targets_file = handle.name
        try:
            nuclei_cmd = [
                nuclei_bin,
                "-list", targets_file,
                "-jsonl",
                "-silent",
                "-omit-raw",
                "-duc",
                "-rate-limit", os.getenv("CVE_NUCLEI_RATE_LIMIT", "5"),
                "-concurrency", os.getenv("CVE_NUCLEI_CONCURRENCY", "10"),
                "-timeout", "5",
                "-retries", "1",
                "-severity", "medium,high,critical",
                "-tags", "cve,misconfig",
                "-exclude-tags", "dos,intrusive,bruteforce,fuzz,headless",
            ]
            try:
                nuclei_result = _run(
                    nuclei_cmd,
                    timeout=int(os.getenv("CVE_NUCLEI_TIMEOUT", "900")),
                )
                if nuclei_result.returncode == 0:
                    nuclei_findings = parse_nuclei_jsonl(nuclei_result.stdout)
                    nuclei_status = "completed"
                else:
                    nuclei_status = "failed"
                    warnings.append(
                        f"Nuclei exited with code {nuclei_result.returncode}: "
                        f"{(nuclei_result.stderr or '')[-1000:]}"
                    )
            except subprocess.TimeoutExpired:
                nuclei_status = "timeout"
                warnings.append("Nuclei timed out; Nmap service inventory is still available")
        finally:
            try:
                os.unlink(targets_file)
            except OSError:
                pass
    elif not nuclei_bin:
        warnings.append("Nuclei executable is unavailable; template-based checks were skipped")
    else:
        warnings.append("No HTTP(S) endpoints were discovered; Nuclei was not run")

    return {
        "scan_type": "external",
        "target": target_text,
        "started_at": started_at,
        "finished_at": utc_now(),
        "scanner": {
            "nmap": "nmap",
            "nuclei": "nuclei" if nuclei_bin else None,
            "nuclei_status": nuclei_status,
            "nuclei_target_count": len(targets),
            "nuclei_template_scope": ["cve", "misconfig"],
            "intrusive_templates_excluded": True,
        },
        "summary": {
            "hosts_discovered": len(hosts),
            "open_services": sum(len(host["services"]) for host in hosts),
            "nuclei_targets": len(targets),
            "nuclei_findings": len(nuclei_findings),
        },
        "hosts": hosts,
        "findings": nuclei_findings,
        "warnings": warnings,
    }