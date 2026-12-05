"""Non-exploitative network inventory and template-based security observations."""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import validate_scan_target
from .finding_classification import classify_nuclei_finding, extract_explicit_cve_ids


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


def _tcp_targets(hosts: list[dict[str, Any]]) -> list[str]:
    """Build deterministic IP:PORT targets for open TCP services discovered by Nmap."""
    targets: set[str] = set()
    for host in hosts:
        address = str(host.get("address") or "").strip()
        if not address:
            continue
        target_host = f"[{address}]" if ":" in address else address
        for service in host.get("services", []):
            if str(service.get("protocol") or "tcp").lower() != "tcp":
                continue
            try:
                port = int(service.get("port", 0))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            targets.add(f"{target_host}:{port}")
    return sorted(targets)

def _build_http_scan_plan(
    hosts: list[dict[str, Any]],
    service_templates: dict[str, list[str]],
    target_limit: int,
) -> tuple[
    dict[tuple[str, ...], list[str]],
    dict[str, dict[str, Any]],
    list[dict[str, str]],
    int,
]:
    """Group HTTP endpoints by exact, reviewed template allowlists."""
    candidates: dict[str, dict[str, Any]] = {}
    skipped: dict[str, dict[str, str]] = {}

    for host in hosts:
        address = str(host.get("address") or "").strip()
        if not address:
            continue

        url_host = f"[{address}]" if ":" in address else address

        for service in host.get("services", []):
            if str(service.get("protocol") or "tcp").lower() != "tcp":
                continue

            try:
                port = int(service.get("port", 0))
            except (TypeError, ValueError):
                continue

            name = str(service.get("name") or "").lower()

            if "http" not in name and port not in HTTP_PORTS:
                continue

            if not 1 <= port <= 65535:
                continue

            scheme = (
                "https"
                if service.get("tunnel") == "ssl"
                or port in {443, 8443, 9443}
                else "http"
            )

            target = f"{scheme}://{url_host}:{port}"
            profile = _http_service_profile(service)
            template_paths = service_templates.get(profile, [])

            if not template_paths:
                skipped[target] = {
                    "target": target,
                    "service": str(service.get("name") or "unknown"),
                    "profile": profile,
                    "reason": "profile_not_configured",
                }
                continue

            candidates[target] = {
                "service_profile": profile,
                "template_paths": list(template_paths),
                "product": str(service.get("product") or ""),
                "version": str(service.get("version") or ""),
            }
            skipped.pop(target, None)

    ordered_targets = sorted(candidates)
    selected_targets = ordered_targets[:target_limit]
    truncated_count = max(0, len(ordered_targets) - len(selected_targets))

    groups: dict[tuple[str, ...], list[str]] = {}
    target_profiles: dict[str, dict[str, Any]] = {}

    for target in selected_targets:
        profile = candidates[target]
        template_key = tuple(profile["template_paths"])

        groups.setdefault(template_key, []).append(target)
        target_profiles[target] = profile

    return groups, target_profiles, list(skipped.values()), truncated_count

def _http_service_profile(service: dict[str, Any]) -> str:
    """Map Nmap HTTP fingerprint to a narrow HTTP Nuclei profile."""
    name = str(service.get("name") or "").lower()
    product = str(service.get("product") or "").lower()
    extra = str(service.get("extra_info") or "").lower()
    cpes = " ".join(service.get("cpes") or []).lower()

    fingerprint = f"{name} {product} {extra} {cpes}"

    if "nginx" in fingerprint:
        return "nginx"

    if "caddy" in fingerprint:
        return "caddy"

    if "microsoft httpapi" in fingerprint:
        return "windows_httpapi"

    if "lg smart tv" in fingerprint:
        return "lg_smart_tv"

    return "unknown_web"

def _service_profile(service: dict[str, Any]) -> str | None:
    """Map Nmap's service fingerprint to a narrow, reviewed Nuclei profile."""
    try:
        port = int(service.get("port", 0))
    except (TypeError, ValueError):
        port = 0

    name = str(service.get("name") or "").strip().lower()
    product = str(service.get("product") or "").strip().lower()
    description = f"{name} {product}"

    # HTTP endpoints already have their own, separate Nuclei phase.
    if port in HTTP_PORTS or "http" in name:
        return None

    if port == 22 or any(value in description for value in ("ssh", "openssh", "dropbear")):
        return "ssh"
    if port == 5432 or any(value in description for value in ("postgres", "pgsql")):
        return "postgresql"
    if port == 3306 or any(value in description for value in ("mysql", "mariadb")):
        return "mysql"
    if port == 6379 or "redis" in description:
        return "redis"
    if port == 27017 or "mongodb" in description or "mongo db" in description:
        return "mongodb"
    if port in {139, 445} or any(value in description for value in ("smb", "microsoft-ds", "netbios-ssn")):
        return "smb"
    if port == 3389 or any(value in description for value in ("ms-wbt-server", "rdp")):
        return "rdp"
    if 5900 <= port <= 5999 or "vnc" in description:
        return "vnc"
    if port in {21, 990} or "ftp" in name:
        return "ftp"
    if port in {25, 465, 587} or "smtp" in name:
        return "smtp"
    if port in {389, 636} or "ldap" in description:
        return "ldap"
    if port == 23 or "telnet" in name:
        return "telnet"
    if port == 1433 or any(value in description for value in ("ms-sql", "mssql", "microsoft sql")):
        return "mssql"
    if port == 111 or "rpcbind" in description or "portmapper" in description:
        return "rpcbind"
    return None


def _load_service_template_profiles(
        env_name: str = "CVE_NUCLEI_SERVICE_TEMPLATES_JSON",
    ) -> tuple[bool, dict[str, list[str]], list[str]]:
    """Load exact YAML allowlists keyed by service profile.

    Paths may be absolute or relative to CVE_NUCLEI_TEMPLATES_DIR, but must
    resolve to files inside that templates directory. Directories are rejected
    so a profile can never silently expand to the full community template tree.
    """
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return False, {}, []

    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{env_name} must be a valid JSON object"
        )
    if not isinstance(document, dict):
        raise ValueError(
            f"{env_name} must be a valid JSON object"
        )

    templates_root = Path(os.path.expanduser(os.getenv(
        "CVE_NUCLEI_TEMPLATES_DIR",
        str(Path.home() / "nuclei-templates"),
    ))).resolve()
    profiles: dict[str, list[str]] = {}
    missing: list[str] = []

    for raw_profile, raw_paths in document.items():
        profile = str(raw_profile).strip().lower()
        if not profile or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for char in profile):
            raise ValueError(f"Invalid Nuclei service profile name: {raw_profile!r}")

        if isinstance(raw_paths, str):
            path_values = [raw_paths]
        elif isinstance(raw_paths, list):
            path_values = raw_paths
        else:
            raise ValueError(
                f"Template paths for profile {profile!r} must be a string or a list"
            )

        resolved_paths: list[str] = []
        for raw_path in path_values:
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ValueError(f"Invalid template path in service profile {profile!r}")
            candidate = Path(os.path.expanduser(raw_path.strip()))
            if not candidate.is_absolute():
                candidate = templates_root / candidate
            resolved = candidate.resolve()
            try:
                resolved.relative_to(templates_root)
            except ValueError as exc:
                raise ValueError(
                    f"Template path for profile {profile!r} must stay inside "
                    "CVE_NUCLEI_TEMPLATES_DIR"
                ) from exc
            if resolved.suffix.lower() not in {".yaml", ".yml"}:
                raise ValueError(
                    f"Only individual .yaml/.yml files are allowed: {raw_path}"
                )
            if not resolved.is_file():
                missing.append(f"{profile}: {resolved}")
                continue
            resolved_paths.append(str(resolved))

        if resolved_paths:
            profiles[profile] = sorted(set(resolved_paths))

    return True, profiles, missing


def _build_service_scan_plan(
    hosts: list[dict[str, Any]],
    service_templates: dict[str, list[str]],
    target_limit: int,
) -> tuple[dict[tuple[str, ...], list[str]], dict[str, dict[str, Any]], list[dict[str, str]], int]:
    """Group only discovered endpoints that have an explicit service template profile."""
    candidates: dict[str, dict[str, Any]] = {}
    skipped: dict[str, dict[str, str]] = {}

    for host in hosts:
        address = str(host.get("address") or "").strip()
        if not address:
            continue
        target_host = f"[{address}]" if ":" in address else address

        for service in host.get("services", []):
            if str(service.get("protocol") or "tcp").lower() != "tcp":
                continue
            try:
                port = int(service.get("port", 0))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue

            target = f"{target_host}:{port}"
            profile = _service_profile(service)
            service_name = str(service.get("name") or "unknown")
            if not profile:
                skipped[target] = {
                    "target": target,
                    "service": service_name,
                    "profile": "",
                    "reason": "no_service_profile",
                }
                continue

            template_paths = service_templates.get(profile, [])
            if not template_paths:
                skipped[target] = {
                    "target": target,
                    "service": service_name,
                    "profile": profile,
                    "reason": "profile_not_configured",
                }
                continue

            candidates[target] = {
                "service_profile": profile,
                "template_paths": list(template_paths),
                "tags": [],
            }
            skipped.pop(target, None)

    ordered_targets = sorted(candidates)
    selected_targets = ordered_targets[:target_limit]
    truncated_count = max(0, len(ordered_targets) - len(selected_targets))

    groups: dict[tuple[str, ...], list[str]] = {}
    target_profiles: dict[str, dict[str, Any]] = {}
    for target in selected_targets:
        profile = candidates[target]
        template_key = tuple(profile["template_paths"])
        groups.setdefault(template_key, []).append(target)
        target_profiles[target] = profile

    return groups, target_profiles, list(skipped.values()), truncated_count



def _combine_nuclei_phase_statuses(statuses: list[str]) -> str:
    """Combine the outcomes of multiple service-profile Nuclei runs."""
    if not statuses:
        return "skipped_no_templates"
    if all(status == "completed" for status in statuses):
        return "completed"
    if any(status == "completed" for status in statuses):
        return "partial"
    if any(status == "timeout" for status in statuses):
        return "timeout"
    return "failed"

def _extract_nuclei_ip(value: Any) -> str:
    """Extract an IP from an IP, IP:PORT, bracketed IPv6 target, or URL."""
    candidate = str(value or "").strip()
    if not candidate:
        return ""

    candidates = [candidate]
    if candidate.startswith("[") and "]" in candidate:
        candidates.append(candidate[1:candidate.index("]")])
    elif candidate.count(":") == 1:
        address, port = candidate.rsplit(":", 1)
        if port.isdigit():
            candidates.append(address)

    for item in candidates:
        try:
            return str(ipaddress.ip_address(item))
        except ValueError:
            pass

    try:
        from urllib.parse import urlparse
        parsed_host = urlparse(candidate).hostname or ""
        return str(ipaddress.ip_address(parsed_host))
    except ValueError:
        return ""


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
        if not isinstance(info, dict):
            info = {}
        template_id = str(item.get("template-id") or item.get("templateID") or "unknown")
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        classification = info.get("classification") or {}
        if not isinstance(classification, dict):
            classification = {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [tag.strip() for tag in tags.split(",") if tag.strip()]
        elif not isinstance(tags, list):
            tags = []
        severity = str(info.get("severity") or "unknown").lower()
        # CVE identifiers come only from the template ID or structured Nuclei
        # classification metadata. References may mention unrelated historical CVEs.
        cve_ids = extract_explicit_cve_ids(template_id, classification)
        finding_type = classify_nuclei_finding(
            template_id, tags=tags, severity=severity, cve_ids=cve_ids
        )
        raw_host = item.get("host") or item.get("ip") or ""
        matched_at = str(item.get("matched-at") or item.get("matched") or "")[:2048]
        ip_value = (
            _extract_nuclei_ip(item.get("ip"))
            or _extract_nuclei_ip(raw_host)
            or _extract_nuclei_ip(matched_at)
        )
        protocol = str(item.get("type") or item.get("protocol") or "")[:32].lower()
        findings.append({
            "source": "nuclei",
            "template_id": template_id,
            "title": str(info.get("name") or template_id)[:512],
            "severity": severity,
            "finding_type": finding_type,
            "template_tags": [str(tag)[:64] for tag in tags[:50]],
            "template_classification": classification,
            "matched_at": matched_at,
            "host": str(ip_value or raw_host)[:255],
            "ip": ip_value,
            "port": str(item.get("port") or "")[:16],
            "protocol": protocol,
            "type": protocol,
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


def _run_nuclei_phase(
    nuclei_bin: str,
    targets: list[str],
    *,
    phase: str,
    timeout: int,
    network_template_paths: list[str] | None = None,
    network_template_tags: list[str] | None = None,
    http_template_paths: list[str] | None = None,
    http_severity: str | None = None,
) -> tuple[list[dict[str, Any]], str, str | None]:
    """Run one isolated Nuclei phase and return findings, status and warning."""
    if not targets:
        status = "skipped_no_http_targets" if phase == "http" else "skipped_no_tcp_targets"
        return [], status, None

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
        handle.write("\n".join(targets) + "\n")
        targets_file = handle.name

    try:
        command = [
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
            "-exclude-tags", "dos,intrusive,bruteforce,fuzz,headless",
        ]
        if phase == "http":
            if http_template_paths is None:
                # Legacy broad HTTP scan.
                command.extend([
                    "-severity", "medium,high,critical",
                    "-tags", "cve,misconfig",
                ])
            else:
                # Service-aware HTTP scan.
                command.extend(["-type", "http"])

                for template_path in http_template_paths:
                    command.extend(["-t", template_path])

                command.extend([
                    "-severity",
                    http_severity
                    or "info,low,medium,high,critical,unknown",
                ])

        else:
            if network_template_tags:
                command.extend(["-tags", ",".join(network_template_tags)])

            for template_path in network_template_paths or []:
                command.extend(["-t", template_path])

            command.extend([
                "-type", os.getenv("CVE_NUCLEI_NETWORK_TYPES", "tcp,ssl"),
                "-severity", os.getenv(
                    "CVE_NUCLEI_NETWORK_SEVERITY",
                    "info,low,medium,high,critical,unknown",
                ),
            ])

        try:
            result = _run(command, timeout=timeout)
            findings = parse_nuclei_jsonl(result.stdout)
            if result.returncode == 0:
                return findings, "completed", None
            detail = (result.stderr or result.stdout or "Nuclei failed")[-1000:]
            return findings, "failed", (
                f"Nuclei {phase} phase exited with code {result.returncode}: {detail}"
            )
        except subprocess.TimeoutExpired as exc:
            partial_output = exc.stdout or ""
            if isinstance(partial_output, bytes):
                partial_output = partial_output.decode("utf-8", errors="replace")
            findings = parse_nuclei_jsonl(str(partial_output))
            return findings, "timeout", f"Nuclei {phase} phase timed out"
    finally:
        try:
            os.unlink(targets_file)
        except OSError:
            pass


def run_network_scan(target: str) -> dict[str, Any]:
    """Run bounded Nmap discovery and profile-scoped HTTP + TCP/SSL Nuclei checks."""
    network = validate_scan_target(target)
    target_text = network.with_prefixlen
    nmap_bin = shutil.which(os.getenv("CVE_NMAP_BIN", "nmap"))
    if not nmap_bin:
        raise FileNotFoundError("nmap is not installed or CVE_NMAP_BIN is invalid")

    started_at = utc_now()

    # Phase 1: discover responsive hosts before scanning their ports.
    discovery_ports = os.getenv(
        "CVE_NMAP_DISCOVERY_TCP_PORTS",
        "22,80,443,445,5432,8000,8080",
    ).strip()

    if discovery_ports:
        ports = [item.strip() for item in discovery_ports.split(",") if item.strip()]
        if any(not item.isdigit() or not 1 <= int(item) <= 65535 for item in ports):
            raise ValueError("CVE_NMAP_DISCOVERY_TCP_PORTS contains invalid TCP ports")
        discovery_ports = ",".join(sorted(set(ports), key=int))

    discovery_cmd = [
        nmap_bin,
        "-n",
        "-sn",
        "-PE",
        "-T3",
        "--max-retries", "1",
    ]
    if discovery_ports:
        discovery_cmd.extend([
            f"-PS{discovery_ports}",
            f"-PA{discovery_ports}",
        ])
    discovery_cmd.extend(["-oX", "-", target_text])

    discovery_result = _run(
        discovery_cmd,
        timeout=int(os.getenv("CVE_NMAP_DISCOVERY_TIMEOUT", "120")),
    )
    if discovery_result.returncode not in (0, 1):
        message = (
            discovery_result.stderr or discovery_result.stdout or "Nmap discovery failed"
        )[-2000:]
        raise RuntimeError(
            f"Nmap discovery failed ({discovery_result.returncode}): {message}"
        )

    try:
        discovery_hosts = parse_nmap_xml(discovery_result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap discovery returned invalid XML output") from exc

    discovered_addresses: set[str] = set()
    for host in discovery_hosts:
        if str(host.get("status") or "").lower() != "up":
            continue
        try:
            address = str(ipaddress.ip_address(host["address"]))
        except (KeyError, ValueError):
            continue
        discovered_addresses.add(address)

    discovered_addresses_list = sorted(discovered_addresses)
    discovery_status = (
        "completed" if discovered_addresses_list else "completed_no_hosts"
    )

    warnings: list[str] = []

    # Phase 2: scan services only on hosts confirmed by discovery.
    hosts: list[dict[str, Any]] = []

    if discovered_addresses_list:
        nmap_cmd = [
            nmap_bin,
            "-n",
            "-Pn",
            "-sT",
            "-sV",
            "--version-light",
            "-T3",
            "--top-ports", os.getenv("CVE_NMAP_TOP_PORTS", "100"),
            "--max-retries", "1",
            "--host-timeout", "5m",
            "-oX", "-",
            *discovered_addresses_list,
        ]

        nmap_result = _run(
            nmap_cmd,
            timeout=int(os.getenv("CVE_NMAP_TIMEOUT", "900")),
        )
        if nmap_result.returncode not in (0, 1):
            message = (nmap_result.stderr or nmap_result.stdout or "Nmap failed")[-2000:]
            raise RuntimeError(f"Nmap failed ({nmap_result.returncode}): {message}")

        try:
            hosts = parse_nmap_xml(nmap_result.stdout)
        except ET.ParseError as exc:
            raise RuntimeError("Nmap returned invalid XML output") from exc

        service_scan_status = "completed"
    else:
        service_scan_status = "skipped_no_hosts"
        warnings.append(
            "Nmap discovery found no active hosts; service and Nuclei scans were skipped"
        )

    nuclei_bin = shutil.which(os.getenv("CVE_NUCLEI_BIN", "nuclei"))
    discovered_http_targets = _http_targets(hosts)
    http_targets = list(discovered_http_targets)

    http_service_mode, http_service_template_profiles, missing_http_templates = (
        _load_service_template_profiles(
            "CVE_NUCLEI_HTTP_SERVICE_TEMPLATES_JSON"
        )
    )

    for missing in missing_http_templates:
        warnings.append(
            f"Configured HTTP Nuclei service template is missing: {missing}"
        )

    http_groups: dict[tuple[str, ...], list[str]] = {}
    http_target_profiles: dict[str, dict[str, Any]] = {}
    skipped_http_targets: list[dict[str, str]] = []
    truncated_http_targets = 0

    http_template_paths: list[str] = []
    http_template_tags = ["cve", "misconfig"]
    http_severity = "medium,high,critical"

    if http_service_mode:
        if not discovered_http_targets:
            http_status = "skipped_no_http_targets"

        elif http_groups:
            group_statuses: list[str] = []

            for template_key, grouped_targets in sorted(http_groups.items()):
                findings, status, warning = _run_nuclei_phase(
                    nuclei_bin,
                    grouped_targets,
                    phase="http",
                    timeout=nuclei_timeout,
                    http_template_paths=list(template_key),
                    http_severity=http_severity,
                )

                http_findings.extend(findings)
                group_statuses.append(status)

                if warning:
                    warnings.append(warning)

            http_status = _combine_nuclei_phase_statuses(group_statuses)

        else:
            http_status = "skipped_no_templates"
            warnings.append(
                "No discovered HTTP endpoint has a configured, existing "
                "Nuclei HTTP service profile"
            )

    elif http_targets:
        http_findings, http_status, warning = _run_nuclei_phase(
            nuclei_bin,
            http_targets,
            phase="http",
            timeout=nuclei_timeout,
        )

        if warning:
            warnings.append(warning)

    else:
        http_status = "skipped_no_http_targets"
        warnings.append(
            "No HTTP(S) endpoints were discovered; HTTP Nuclei phase was skipped"
        )
    discovered_tcp_targets = _tcp_targets(hosts)

    try:
        network_target_limit = int(os.getenv("CVE_NUCLEI_NETWORK_MAX_TARGETS", "2048"))
        if network_target_limit < 1:
            raise ValueError("CVE_NUCLEI_NETWORK_MAX_TARGETS must be a positive integer")
    except ValueError as exc:
        raise ValueError("CVE_NUCLEI_NETWORK_MAX_TARGETS must be a positive integer") from exc

    service_mode, service_template_profiles, missing_service_templates = (
        _load_service_template_profiles()
    )
    for missing in missing_service_templates:
        warnings.append(f"Configured Nuclei service template is missing: {missing}")

    network_types = [
        item.strip()
        for item in os.getenv("CVE_NUCLEI_NETWORK_TYPES", "tcp,ssl").split(",")
        if item.strip()
    ]
    network_severity = os.getenv(
        "CVE_NUCLEI_NETWORK_SEVERITY",
        "info,low,medium,high,critical,unknown",
    )

    network_groups: dict[tuple[str, ...], list[str]] = {}
    target_profiles: dict[str, dict[str, Any]] = {}
    skipped_service_targets: list[dict[str, str]] = []
    truncated_service_targets = 0

    if service_mode:
        network_groups, target_profiles, skipped_service_targets, truncated_service_targets = (
            _build_service_scan_plan(
                hosts,
                service_template_profiles,
                network_target_limit,
            )
        )
        network_targets = sorted(target_profiles)
        network_template_paths = sorted({
            path
            for profile in service_template_profiles.values()
            for path in profile
        })
        network_template_tags: list[str] = []
        for profile in target_profiles.values():
            profile["types"] = network_types
            profile["severity"] = network_severity

        if skipped_service_targets:
            examples = ", ".join(
                f"{item['target']} ({item['service']})"
                for item in skipped_service_targets[:8]
            )
            warnings.append(
                f"Skipped {len(skipped_service_targets)} TCP services without a configured "
                f"service template profile; examples: {examples}"
            )
        if truncated_service_targets:
            warnings.append(
                f"TCP/SSL Nuclei target limit reached: scanning {network_target_limit} "
                f"of {network_target_limit + truncated_service_targets} eligible services"
            )
    else:
        # Backward compatibility for existing deployments. New configurations
        # should use CVE_NUCLEI_SERVICE_TEMPLATES_JSON instead of broad tag scans.
        network_targets = discovered_tcp_targets[:network_target_limit]
        if len(discovered_tcp_targets) > len(network_targets):
            warnings.append(
                f"TCP/SSL Nuclei target limit reached: scanning {len(network_targets)} of "
                f"{len(discovered_tcp_targets)} discovered TCP services"
            )
        configured_network_templates = os.getenv("CVE_NUCLEI_NETWORK_TEMPLATES", "")
        network_template_paths = [
            item.strip()
            for item in configured_network_templates.split(",")
            if item.strip()
        ]
        configured_network_tags = os.getenv("CVE_NUCLEI_NETWORK_TAGS", "")
        network_template_tags = [
            item.strip()
            for item in configured_network_tags.split(",")
            if item.strip()
        ]

    http_findings: list[dict[str, Any]] = []
    network_findings: list[dict[str, Any]] = []
    nuclei_timeout = int(os.getenv("CVE_NUCLEI_TIMEOUT", "900"))

    if not nuclei_bin:
        http_status = "unavailable"
        network_status = "unavailable"
        warnings.append(
            "Nuclei executable is unavailable; HTTP and TCP/SSL template checks were skipped"
        )
    else:
        if http_service_mode:
            if not discovered_http_targets:
                http_status = "skipped_no_http_targets"
            elif http_groups:
                group_statuses: list[str] = []

                for template_key, grouped_targets in sorted(http_groups.items()):
                    findings, status, warning = _run_nuclei_phase(
                        nuclei_bin,
                        grouped_targets,
                        phase="http",
                        timeout=nuclei_timeout,
                        http_template_paths=list(template_key),
                        http_severity=http_severity,
                    )

                    http_findings.extend(findings)
                    group_statuses.append(status)

                    if warning:
                        warnings.append(warning)

                http_status = _combine_nuclei_phase_statuses(group_statuses)
            else:
                http_status = "skipped_no_templates"
                warnings.append(
                    "No discovered HTTP endpoint has a configured, existing "
                    "Nuclei HTTP service profile"
                )

        elif http_targets:
            http_findings, http_status, warning = _run_nuclei_phase(
                nuclei_bin,
                http_targets,
                phase="http",
                timeout=nuclei_timeout,
            )
            if warning:
                warnings.append(warning)

        else:
            http_status = "skipped_no_http_targets"
            warnings.append(
                "No HTTP(S) endpoints were discovered; HTTP Nuclei phase was skipped"
            )
            if warning:
                warnings.append(warning)
            else:
                http_status = "skipped_no_http_targets"
                warnings.append("No HTTP(S) endpoints were discovered; HTTP Nuclei phase was skipped")

        if service_mode:
            if network_groups:
                group_statuses: list[str] = []
                for template_key, grouped_targets in sorted(network_groups.items()):
                    findings, status, warning = _run_nuclei_phase(
                        nuclei_bin,
                        grouped_targets,
                        phase="network",
                        timeout=nuclei_timeout,
                        network_template_paths=list(template_key),
                        network_template_tags=[],
                    )
                    network_findings.extend(findings)
                    group_statuses.append(status)
                    if warning:
                        warnings.append(warning)
                network_status = _combine_nuclei_phase_statuses(group_statuses)
            else:
                network_status = "skipped_no_templates"
                warnings.append(
                    "No discovered TCP service has a configured, existing Nuclei service profile"
                )
        elif network_targets and (network_template_tags or network_template_paths):
            network_findings, network_status, warning = _run_nuclei_phase(
                nuclei_bin,
                network_targets,
                phase="network",
                timeout=nuclei_timeout,
                network_template_paths=network_template_paths,
                network_template_tags=network_template_tags,
            )
            if warning:
                warnings.append(warning)
        elif network_targets:
            network_status = "skipped_no_templates"
            warnings.append(
                "CVE_NUCLEI_NETWORK_TAGS and CVE_NUCLEI_NETWORK_TEMPLATES are empty; "
                "TCP/SSL Nuclei phase was skipped"
            )
        else:
            network_status = "skipped_no_tcp_targets"
            warnings.append("No open TCP services were discovered; TCP/SSL Nuclei phase was skipped")

    attempted_statuses = [
        value for value in (http_status, network_status)
        if value not in {
            "unavailable",
            "skipped_no_http_targets",
            "skipped_no_tcp_targets",
            "skipped_no_templates",
        }
    ]
    if not nuclei_bin:
        nuclei_status = "unavailable"
    elif not attempted_statuses:
        nuclei_status = "skipped_no_targets"
    elif all(value == "completed" for value in attempted_statuses):
        nuclei_status = "completed"
    elif any(value in {"completed", "partial"} for value in attempted_statuses):
        nuclei_status = "partial"
    elif "timeout" in attempted_statuses:
        nuclei_status = "timeout"
    else:
        nuclei_status = "failed"

    nuclei_findings = http_findings + network_findings
    service_profiles_used = sorted({
        str(profile.get("service_profile") or "")
        for profile in target_profiles.values()
        if profile.get("service_profile")
    })
    return {
        "scan_type": "external",
        "target": target_text,
        "started_at": started_at,
        "finished_at": utc_now(),
        "scanner": {
            "nmap": "nmap",
            "nuclei": "nuclei" if nuclei_bin else None,
            "nuclei_status": nuclei_status,
            "nuclei_http_status": http_status,
            "nuclei_network_status": network_status,
            "nuclei_target_count": len(http_targets),
            "nuclei_http_target_count": len(http_targets),
            "nuclei_network_target_count": len(network_targets),
            "nuclei_tcp_target_count": len(network_targets),
            "nuclei_network_discovered_tcp_services": len(discovered_tcp_targets),
            "nuclei_network_skipped_tcp_services": len(skipped_service_targets),
            "nuclei_network_service_mode": service_mode,
            "nuclei_network_service_profiles": service_profiles_used,
            "nuclei_template_scope": ["cve", "misconfig"],
            "nuclei_network_template_types": network_types,
            "nuclei_network_template_paths": network_template_paths,
            "nuclei_network_template_tags": network_template_tags,
            "nuclei_network_severity": network_severity,
            "nuclei_network_max_targets": network_target_limit,
            "nuclei_http_service_mode": http_service_mode,
            "nuclei_http_service_profiles": sorted({
                str(profile.get("service_profile") or "")
                for profile in http_target_profiles.values()
                if profile.get("service_profile")
            }),
            "nuclei_http_template_paths": http_template_paths,
            "nuclei_http_discovered_target_count": len(discovered_http_targets),
            "nuclei_http_skipped_target_count": len(skipped_http_targets),
            "intrusive_templates_excluded": True,
            "nmap_discovery_status": discovery_status,
            "nmap_discovery_host_count": len(discovered_addresses_list),
            "nmap_service_scan_status": service_scan_status,
        },
        "summary": {
            "hosts_discovered": len(discovered_addresses_list),
            "open_services": sum(len(host["services"]) for host in hosts),
            "nuclei_targets": len(http_targets),
            "nuclei_http_targets": len(http_targets),
            "nuclei_network_targets": len(network_targets),
            "nuclei_tcp_targets": len(network_targets),
            "nuclei_network_discovered_tcp_services": len(discovered_tcp_targets),
            "nuclei_network_skipped_tcp_services": len(skipped_service_targets),
            "nuclei_findings": len(nuclei_findings),
            "nuclei_http_findings": len(http_findings),
            "nuclei_network_findings": len(network_findings),
            "nuclei_tcp_findings": len(network_findings),
            "nuclei_http_discovered_targets": len(discovered_http_targets),
            "nuclei_http_skipped_targets": len(skipped_http_targets),
        },
        "hosts": hosts,
        "findings": nuclei_findings,
        "scan_coverage": {
            "http": {
                "status": http_status,
                "targets": http_targets,
                "discovered_targets": discovered_http_targets,
                "tags": http_template_tags,
                "severity": http_severity,
                "template_paths": http_template_paths,
                "target_profiles": http_target_profiles,
                "service_mode": http_service_mode,
                "skipped_targets": skipped_http_targets,
            },
            "discovery": {
                "status": discovery_status,
                "target": target_text,
                "targets": discovered_addresses_list,
                "tcp_probe_ports": discovery_ports.split(",") if discovery_ports else [],
            },
            "network": {
                "status": network_status,
                "targets": network_targets,
                "tags": network_template_tags,
                "template_paths": network_template_paths,
                "target_profiles": target_profiles,
                "types": network_types,
                "severity": network_severity,
                "service_mode": service_mode,
                "skipped_targets": skipped_service_targets,
            },
        },
        "warnings": warnings,
    }
