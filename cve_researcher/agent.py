"""Run Grype locally and submit the host vulnerability report to Linktelligence.

Example:
  LINKTELLIGENCE_SERVER_URL=https://linktelligence.example \
  LINKTELLIGENCE_CVE_API_KEY='...' \
  python -m cve_researcher.agent
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__

DEFAULT_TIMEOUT = 1800


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_os_release(root: str = "/") -> dict[str, str]:
    release_file = Path(root) / "etc/os-release"
    if not release_file.exists():
        return {}
    values: dict[str, str] = {}
    for line in release_file.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _os_release(root: str = "/") -> tuple[str, str]:
    values = _read_os_release(root)
    return (
        values.get("PRETTY_NAME") or values.get("NAME", platform.system()),
        values.get("VERSION_ID", "unknown"),
    )


def _canonical_architecture(value: str) -> str:
    architecture = str(value or "").strip().lower()
    aliases = {
        "aarch64": "arm64",
        "armv8l": "arm64",
        "x86_64": "amd64",
        "x64": "amd64",
        "i386": "i386",
        "i486": "i386",
        "i586": "i386",
        "i686": "i386",
        "armv7l": "armhf",
        "armv6l": "armel",
        "ppc64le": "ppc64el",
    }
    return aliases.get(architecture, architecture[:64] or "unknown")


def _machine_id(root: str = "/") -> str:
    for candidate in (Path(root) / "etc/machine-id", Path(root) / "var/lib/dbus/machine-id"):
        try:
            value = candidate.read_text(encoding="utf-8").strip().lower()
        except OSError:
            continue
        if value and len(value) <= 128:
            return value
    return ""


def _network_identity() -> tuple[list[str], list[str]]:
    """Read host network addresses; best results when run with host networking."""
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return [], []
    try:
        result = subprocess.run(
            [ip_bin, "-j", "address", "show"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        interfaces = json.loads(result.stdout) if result.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return [], []
    ips: set[str] = set()
    macs: set[str] = set()
    for interface in interfaces:
        if interface.get("ifname") == "lo":
            continue
        address = interface.get("address")
        if address and address.lower() != "00:00:00:00:00:00":
            macs.add(address.lower())
        for item in interface.get("addr_info", []):
            local = item.get("local")
            if local and not str(local).startswith(("127.", "169.254.")):
                ips.add(str(local).split("%", 1)[0])
    return sorted(ips), sorted(macs)


def _listening_ports() -> list[int]:
    """Collect listening TCP ports on Linux without capturing process command lines."""
    ss = shutil.which("ss")
    if not ss:
        return []
    try:
        result = subprocess.run(
            [ss, "-H", "-lnt"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    ports: set[int] = set()
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        endpoint = columns[3].rsplit(":", 1)
        if len(endpoint) == 2 and endpoint[1].isdigit():
            ports.add(int(endpoint[1]))
    return sorted(ports)



_APT_PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.:~_-]{0,255}$")


def _parse_apt_policy_output(
    output: str,
    packages: list[str],
) -> dict[str, dict[str, str]]:
    """Parse apt-cache policy output for explicitly requested package names."""
    requested = set(packages)
    parsed: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if line and not line[0].isspace() and stripped.endswith(":"):
            header = stripped[:-1]
            current = header if header in requested else None
            if current:
                parsed.setdefault(current, {"installed_version": "", "candidate_version": ""})
            continue
        if not current:
            continue
        match = re.match(r"^(Installed|Candidate):\s*(.*?)\s*$", stripped)
        if not match:
            continue
        value = match.group(2).strip()
        if value == "(none)":
            value = ""
        key = "installed_version" if match.group(1) == "Installed" else "candidate_version"
        parsed[current][key] = value[:128]
    return parsed


def _apt_policy_for_packages(
    packages: list[str],
    *,
    host_root: str,
    os_id: str,
    architecture: str,
) -> dict[str, Any]:
    """Read candidate versions from the target host's APT cache without changing it."""
    checked_at = _now()
    if os_id not in {"debian", "ubuntu"}:
        return {
            "status": "unsupported_os",
            "source": "apt-cache",
            "checked_at": checked_at,
            "architecture": architecture,
            "packages": {},
        }

    apt_cache = shutil.which("apt-cache")
    if not apt_cache:
        return {
            "status": "unavailable",
            "source": "apt-cache",
            "checked_at": checked_at,
            "architecture": architecture,
            "packages": {},
            "detail": "apt-cache executable is unavailable in the agent container",
        }

    root = Path(host_root).resolve()
    status_file = root / "var/lib/dpkg/status"
    lists_dir = root / "var/lib/apt/lists"
    if not status_file.is_file() or not lists_dir.is_dir():
        return {
            "status": "unavailable",
            "source": "apt-cache",
            "checked_at": checked_at,
            "architecture": architecture,
            "packages": {},
            "detail": "Target host dpkg status or cached APT lists are not mounted",
        }

    safe_packages = sorted({
        str(package).strip()
        for package in packages
        if _APT_PACKAGE_RE.fullmatch(str(package).strip())
    })[:128]
    if not safe_packages:
        return {
            "status": "not_needed",
            "source": "apt-cache",
            "checked_at": checked_at,
            "architecture": architecture,
            "packages": {},
        }

    # Dir points every relative APT path at the read-only host-root bind mount.
    # No apt-get update/install command is invoked.
    options = [
        f"Dir={root}",
        "Dir::Etc::sourcelist=etc/apt/sources.list",
        "Dir::Etc::sourceparts=etc/apt/sources.list.d",
        "Dir::Etc::main=etc/apt/apt.conf",
        "Dir::Etc::parts=etc/apt/apt.conf.d",
        "Dir::State::status=var/lib/dpkg/status",
        "Dir::State::lists=var/lib/apt/lists",
        "Dir::Cache::pkgcache=",
        "Dir::Cache::srcpkgcache=",
        f"APT::Architecture={architecture}",
    ]
    command = [apt_cache]
    for option in options:
        command.extend(["-o", option])
    command.extend(["policy", *safe_packages])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": "error",
            "source": "apt-cache",
            "checked_at": checked_at,
            "architecture": architecture,
            "packages": {},
            "detail": str(exc)[:500],
        }

    parsed = _parse_apt_policy_output(result.stdout or "", safe_packages)
    package_results: dict[str, dict[str, str]] = {}
    for package in safe_packages:
        versions = parsed.get(package, {})
        installed = versions.get("installed_version", "")
        candidate = versions.get("candidate_version", "")
        if not versions:
            status = "not_found"
        elif not candidate:
            status = "no_candidate"
        elif installed and candidate == installed:
            status = "current"
        else:
            status = "candidate_available"
        package_results[package] = {
            "installed_version": installed,
            "candidate_version": candidate,
            "status": status,
        }

    return {
        "status": "checked" if result.returncode == 0 else "error",
        "source": "apt-cache",
        "checked_at": checked_at,
        "architecture": architecture,
        "packages": package_results,
        "detail": (result.stderr or "")[-1000:] if result.returncode else "",
        "truncated": len(set(packages)) > len(safe_packages),
    }


def _normalize_grype_match(match: dict[str, Any]) -> dict[str, Any] | None:
    vulnerability = match.get("vulnerability") or {}
    artifact = match.get("artifact") or {}
    vulnerability_id = vulnerability.get("id")
    package = artifact.get("name")
    if not vulnerability_id or not package:
        return None
    fix = vulnerability.get("fix") or {}
    urls = vulnerability.get("urls") or []
    return {
        "vulnerability_id": str(vulnerability_id)[:128],
        "severity": str(vulnerability.get("severity") or "unknown").lower()[:32],
        "package": str(package)[:512],
        "installed_version": str(artifact.get("version") or "unknown")[:128],
        "fixed_versions": [str(value)[:128] for value in (fix.get("versions") or [])[:100]],
        "fix_state": str(fix.get("state") or "unknown").lower()[:32],
        "description": str(vulnerability.get("description") or "")[:12000],
        "data_source": str(vulnerability.get("dataSource") or "")[:2048],
        "urls": [str(value)[:2048] for value in urls[:30]],
    }


def build_report(
    grype_json: dict[str, Any],
    grype_version: str,
    started_at: str,
    host_root: str = "/",
    hostname: str | None = None,
    scan_root: str = "/",
) -> dict[str, Any]:
    matches = grype_json.get("matches") or []
    # Grype emits one match per package occurrence (one per docker layer under
    # /var/lib/docker/overlay2), so the same (vuln, package, version) triple
    # appears many times. Dedupe on that key to keep the vulnerability register
    # meaningful and stay under the server-side max_length=20000.
    seen: set[tuple[str, str, str]] = set()
    findings: list[dict[str, Any]] = []
    for match in matches:
        if not isinstance(match, dict):
            continue
        normalized = _normalize_grype_match(match)
        if normalized is None:
            continue
        key = (normalized["vulnerability_id"], normalized["package"], normalized["installed_version"])
        if key in seen:
            continue
        seen.add(key)
        findings.append(normalized)
    vulnerable_packages = {
        (item["package"], item["installed_version"]) for item in findings
    }
    os_name, os_version = _os_release() if host_root == "/" else _os_release(host_root)
    os_values = _read_os_release(host_root)
    os_id = str(os_values.get("ID") or "").strip().lower()[:64]
    os_codename = str(
        os_values.get("VERSION_CODENAME") or os_values.get("UBUNTU_CODENAME") or ""
    ).strip().lower()[:64]
    architecture = _canonical_architecture(platform.machine())
    package_manager = "apt" if os_id in {"debian", "ubuntu"} else ""
    apt_policy = _apt_policy_for_packages(
        [item["package"] for item in findings],
        host_root=host_root,
        os_id=os_id,
        architecture=architecture,
    )
    ip_addresses, mac_addresses = _network_identity()
    host_name = hostname or socket.gethostname()
    if host_root != "/" and not hostname:
        try:
            host_name = (Path(host_root) / "etc/hostname").read_text(encoding="utf-8").strip() or host_name
        except OSError:
            pass
    return {
        "hostname": host_name[:255],
        "machine_id": _machine_id(host_root),
        "ip_addresses": ip_addresses,
        "mac_addresses": mac_addresses,
        "os_name": os_name[:255],
        "os_version": os_version[:255],
        "os_id": os_id,
        "os_codename": os_codename,
        "architecture": architecture,
        "package_manager": package_manager,
        "apt_policy": apt_policy,
        "agent_version": __version__,
        "grype_version": grype_version[:128],
        "scan_root": str(Path(scan_root).resolve())[:1024],
        "scan_is_full_host": (
            Path(scan_root).resolve() == Path(host_root).resolve()
            or Path(scan_root).resolve() == Path("/").resolve()
        ),
        "scan_started_at": started_at,
        "scan_finished_at": _now(),
        "vulnerable_package_count": len(vulnerable_packages),
        "listening_ports": _listening_ports(),
        "findings": findings,
    }


def scan_local_host(root: str = "/", grype_bin: str = "grype", timeout: int = DEFAULT_TIMEOUT, host_root: str = "/", hostname: str | None = None) -> dict[str, Any]:
    executable = shutil.which(grype_bin)
    if not executable:
        raise FileNotFoundError(f"Grype executable not found: {grype_bin}")
    started_at = _now()
    command = [executable, f"dir:{root}", "-o", "json"]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "Grype failed")[-2000:]
        raise RuntimeError(f"Grype failed ({result.returncode}): {details}")
    try:
        grype_json = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Grype returned invalid JSON") from exc

    version_result = subprocess.run(
        [executable, "version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    grype_version = (version_result.stdout or version_result.stderr or "unknown").strip()
    return build_report(
        grype_json,
        grype_version,
        started_at,
        host_root=host_root,
        hostname=hostname,
        scan_root=root,
    )


def submit_report(server_url: str, api_key: str, report: dict[str, Any], timeout: int = 60) -> dict[str, Any]:
    parsed = urlparse(server_url)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RuntimeError("HTTPS is required for agent uploads except to loopback addresses")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError("LINKTELLIGENCE_SERVER_URL must be an absolute HTTP(S) URL")
    url = server_url.rstrip("/") + "/api/v1/cve/agent-reports"
    body = json.dumps(report, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": api_key,
            "User-Agent": f"Linktelligence-CVE-Agent/{__version__}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(2_000_000)
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace")
        raise RuntimeError(f"Server rejected report ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach Linktelligence server: {exc.reason}") from exc
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Server returned invalid JSON") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan this host with Grype and report to Linktelligence")
    parser.add_argument("--root", default="/", help="Filesystem target for Grype (default: /)")
    parser.add_argument("--host-root", default="/", help="Host root mount for identity data, e.g. /host")
    parser.add_argument("--hostname", default=None, help="Override reported hostname")
    parser.add_argument("--grype", default=os.getenv("GRYPE_BIN", "grype"), help="Grype executable")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Scan timeout in seconds")
    parser.add_argument("--server-url", default=os.getenv("LINKTELLIGENCE_SERVER_URL"))
    parser.add_argument("--api-key", default=os.getenv("LINKTELLIGENCE_CVE_API_KEY"))
    parser.add_argument("--no-upload", action="store_true", help="Print report locally without uploading")
    args = parser.parse_args(argv)

    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if not args.no_upload and (not args.server_url or not args.api_key):
        parser.error("Set LINKTELLIGENCE_SERVER_URL and LINKTELLIGENCE_CVE_API_KEY or use --no-upload")

    try:
        report = scan_local_host(args.root, args.grype, args.timeout, host_root=args.host_root, hostname=args.hostname)
        if args.no_upload:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            response = submit_report(args.server_url, args.api_key, report)
            print(json.dumps(response, ensure_ascii=False, indent=2))
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"[cve-agent] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
