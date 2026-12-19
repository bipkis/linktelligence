"""Native, simulation-only host executor for Debian and Ubuntu on amd64 and arm64.

This worker has no installation or package-writing code path. It reads local
package state, inspects downloaded APT index targets, and uses apt-get simulation
mode for package transaction planning.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import fcntl
import ipaddress
import json
import logging
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence


if __package__:
    from .apt_platform import APT_POLICY, apt_platform
else:  # Simulation-only systemd service runs this file directly.
    from apt_platform import APT_POLICY, apt_platform


LOG = logging.getLogger("linktelligence.host_executor")
MAX_HTTP_RESPONSE_BYTES = 1_000_000
MAX_COMMAND_OUTPUT_BYTES = 4_000_000
MAX_CONFIG_BYTES = 16_384
MAX_PACKAGES_PER_JOB = 20
MAX_TRANSACTION_ENTRIES = 100
DEFAULT_COMMAND_TIMEOUT_SECONDS = 300
DEFAULT_APT_LIST_MAX_AGE_SECONDS = 30 * 86400
PACKAGE_MANAGER_LOCK_PATHS = (
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
)

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$")
VERSION_RE = re.compile(r"^[0-9A-Za-z.+:~_-]+$")
INST_RE = re.compile(r"^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\((\S+)")
REMV_RE = re.compile(r"^(?:Remv|Purg)\s+(\S+)(?:\s+\[([^\]]+)\])?")


class ExecutorError(RuntimeError):
    """Base error for a local executor failure."""


class ExecutorBlocked(ExecutorError):
    """The host or proposed transaction does not satisfy execution policy."""


class ExecutorCommandError(ExecutorError):
    """A fixed local inspection/simulation command failed."""


class ExecutorAPIError(ExecutorError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code


@dataclass(frozen=True)
class CommandPaths:
    dpkg: str = "/usr/bin/dpkg"
    dpkg_query: str = "/usr/bin/dpkg-query"
    apt_cache: str = "/usr/bin/apt-cache"
    apt_mark: str = "/usr/bin/apt-mark"
    apt_get: str = "/usr/bin/apt-get"


@dataclass(frozen=True)
class ExecutorConfig:
    server_url: str
    token: str
    poll_interval_seconds: float = 15.0
    request_timeout_seconds: float = 15.0
    command_timeout_seconds: int = DEFAULT_COMMAND_TIMEOUT_SECONDS
    apt_list_max_age_seconds: int = DEFAULT_APT_LIST_MAX_AGE_SECONDS
    allow_package_installation: bool = False


@dataclass
class SimulationResult:
    result_status: str
    transaction: list[dict[str, str]] = field(default_factory=list)
    blocked_reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


def _validate_server_url(value: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(str(value or "").strip())
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ExecutorError("server_url is malformed") from exc
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ExecutorError("server_url must be an absolute HTTP(S) URL")
    if port == 0:
        raise ExecutorError("server_url port must be between 1 and 65535")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ExecutorError("server_url must not contain credentials, query or fragment")
    if parsed.path not in {"", "/"}:
        raise ExecutorError("server_url must be the API origin without a path prefix")
    if parsed.scheme == "http":
        hostname = parsed.hostname.lower()
        loopback = hostname == "localhost"
        try:
            loopback = loopback or ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            pass
        if not loopback:
            raise ExecutorError("Plain HTTP is allowed only for a loopback API address")
    return f"{parsed.scheme}://{parsed.netloc}"


def load_config(path: str | Path) -> ExecutorConfig:
    config_path = Path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(config_path, flags)
    except OSError as exc:
        raise ExecutorError(f"Cannot safely open executor config: {exc}") from exc

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutorError("Executor config must be a regular, non-symlink file")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise ExecutorError("Executor config permissions must be 0600 or stricter")
            if os.geteuid() == 0:
                if info.st_uid != 0:
                    raise ExecutorError("Root-run executor config must be owned by root")
                try:
                    parent_info = config_path.parent.lstat()
                except OSError as exc:
                    raise ExecutorError("Cannot verify executor config directory") from exc
                if (
                    not stat.S_ISDIR(parent_info.st_mode)
                    or stat.S_ISLNK(parent_info.st_mode)
                    or parent_info.st_uid != 0
                    or stat.S_IMODE(parent_info.st_mode) & 0o022
                ):
                    raise ExecutorError(
                        "Root-run executor config directory must be root-owned and not group/world-writable"
                    )

        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as stream:
            raw_text = stream.read(MAX_CONFIG_BYTES + 1)
        if len(raw_text.encode("utf-8")) > MAX_CONFIG_BYTES:
            raise ExecutorError("Executor config exceeds the size limit")
    except Exception:
        os.close(fd)
        raise
    else:
        os.close(fd)

    try:
        raw = json.loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExecutorError(f"Cannot parse executor config: {exc}") from exc
    if not isinstance(raw, dict):
        raise ExecutorError("Executor config must be a JSON object")
    allowed = {
        "server_url",
        "token",
        "poll_interval_seconds",
        "request_timeout_seconds",
        "command_timeout_seconds",
        "apt_list_max_age_seconds",
        "allow_package_installation",
    }
    unexpected = set(raw) - allowed
    if unexpected:
        raise ExecutorError(f"Unexpected executor config field(s): {sorted(unexpected)}")

    token = str(raw.get("token") or "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
        raise ExecutorError("Executor token has an invalid format or length")
    allow_package_installation = raw.get("allow_package_installation", False)
    if not isinstance(allow_package_installation, bool):
        raise ExecutorError("allow_package_installation must be a JSON boolean")

    try:
        poll_interval = float(raw.get("poll_interval_seconds", 15))
        request_timeout = float(raw.get("request_timeout_seconds", 15))
        command_timeout = int(raw.get("command_timeout_seconds", DEFAULT_COMMAND_TIMEOUT_SECONDS))
        apt_list_age = int(raw.get("apt_list_max_age_seconds", DEFAULT_APT_LIST_MAX_AGE_SECONDS))
    except (TypeError, ValueError) as exc:
        raise ExecutorError("Executor timeout settings must be numeric") from exc
    if not 2 <= poll_interval <= 300:
        raise ExecutorError("poll_interval_seconds must be between 2 and 300")
    if not 3 <= request_timeout <= 120:
        raise ExecutorError("request_timeout_seconds must be between 3 and 120")
    if not 10 <= command_timeout <= 900:
        raise ExecutorError("command_timeout_seconds must be between 10 and 900")
    if not 60 <= apt_list_age <= 30 * 86400:
        raise ExecutorError("apt_list_max_age_seconds must be between 60 and 2592000")

    return ExecutorConfig(
        server_url=_validate_server_url(str(raw.get("server_url") or "")),
        token=token,
        poll_interval_seconds=poll_interval,
        request_timeout_seconds=request_timeout,
        command_timeout_seconds=command_timeout,
        apt_list_max_age_seconds=apt_list_age,
        allow_package_installation=allow_package_installation,
    )

def read_machine_id(path: str | Path = "/etc/machine-id") -> str:
    try:
        value = Path(path).read_text(encoding="ascii").strip().lower()
    except OSError as exc:
        raise ExecutorBlocked(f"Cannot read local machine-id: {exc}") from exc
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise ExecutorBlocked("Local /etc/machine-id is missing or malformed")
    return value


def read_os_release(path: str | Path = "/etc/os-release") -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ExecutorBlocked(f"Cannot read /etc/os-release: {exc}") from exc
    for line in lines:
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        if not re.fullmatch(r"[A-Z0-9_]+", key):
            continue
        try:
            parsed = shlex.split(raw_value, posix=True)
        except ValueError as exc:
            raise ExecutorBlocked("Malformed value in /etc/os-release") from exc
        result[key] = parsed[0] if parsed else ""
    return result


def _command_env() -> dict[str, str]:
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        # ProtectHome hides /root. Avoid dpkg warnings about an unreadable
        # ~/.dpkg.cfg for every inspection command, including --audit.
        "HOME": "/",
        "DEBIAN_FRONTEND": "noninteractive",
    }


def _run_command(
    executable: str,
    arguments: Sequence[str],
    *,
    timeout: int,
    accepted_returncodes: set[int] | None = None,
    stdout_only: bool = False,
) -> CommandResult:
    if not executable.startswith("/") or not Path(executable).is_file():
        raise ExecutorCommandError(f"Required system executable is unavailable: {executable}")
    if any("\x00" in str(arg) for arg in arguments):
        raise ExecutorCommandError("NUL byte in command argument")
    try:
        completed = subprocess.run(
            [executable, *[str(arg) for arg in arguments]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
            close_fds=True,
            cwd="/",
            env=_command_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ExecutorCommandError(f"{Path(executable).name} timed out") from exc
    except OSError as exc:
        raise ExecutorCommandError(f"Cannot run {Path(executable).name}: {exc}") from exc

    output = (completed.stdout or "") + (completed.stderr or "")
    encoded_size = len(output.encode("utf-8", errors="replace"))
    if encoded_size > MAX_COMMAND_OUTPUT_BYTES:
        raise ExecutorCommandError(
            f"{Path(executable).name} output exceeded {MAX_COMMAND_OUTPUT_BYTES} bytes"
        )
    accepted = accepted_returncodes if accepted_returncodes is not None else {0}
    if completed.returncode not in accepted:
        detail = output.strip()[:1000]
        raise ExecutorCommandError(
            f"{Path(executable).name} exited with status {completed.returncode}: {detail}"
        )
    return CommandResult(completed.returncode, completed.stdout if stdout_only else output)


def _validate_package_target(item: Any) -> dict[str, str]:
    if not isinstance(item, dict):
        raise ExecutorBlocked("A package target is not an object")
    package = str(item.get("package") or "").strip().lower()
    installed = str(item.get("installed_version") or "").strip()
    target = str(item.get("target_version") or "").strip()
    if not PACKAGE_RE.fullmatch(package):
        raise ExecutorBlocked(f"Invalid Debian package name in job: {package[:80]!r}")
    if not VERSION_RE.fullmatch(installed) or not VERSION_RE.fullmatch(target):
        raise ExecutorBlocked(f"Invalid package version syntax for {package}")
    if installed == target:
        raise ExecutorBlocked(f"Target version for {package} is identical to installed version")
    return {
        "package": package,
        "installed_version": installed,
        "target_version": target,
    }


def _base_package_name(package: str, architecture: str) -> str:
    for suffix in (f":{architecture}", ":all"):
        if package.endswith(suffix):
            return package[:-len(suffix)]
    return package


def _compare_versions(
    dpkg: str,
    left: str,
    operator: str,
    right: str,
    timeout: int,
) -> bool:
    if operator not in {"lt", "gt", "eq"}:
        raise ExecutorCommandError("Unsupported Debian version comparison operator")
    result = _run_command(
        dpkg,
        ["--compare-versions", left, operator, right],
        timeout=min(timeout, 2),
        accepted_returncodes={0, 1},
    )
    return result.returncode == 0


def _acquire_package_manager_read_locks(
    lock_paths: Sequence[str | Path] = PACKAGE_MANAGER_LOCK_PATHS,
) -> list[int]:
    """Hold POSIX shared locks so APT/DPKG writers cannot change host state mid-simulation."""
    descriptors: list[int] = []
    try:
        for raw_path in lock_paths:
            lock_path = Path(raw_path)
            try:
                fd = os.open(
                    lock_path,
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                )
            except OSError as exc:
                raise ExecutorBlocked(
                    f"Cannot safely open package-manager lock {lock_path}: {exc}"
                ) from exc
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ExecutorBlocked(f"Package-manager lock is not a regular file: {lock_path}")
                fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise ExecutorBlocked(
                    f"Another APT/DPKG operation holds {lock_path}"
                ) from exc
            except OSError as exc:
                os.close(fd)
                raise ExecutorBlocked(
                    f"Cannot acquire read lock for {lock_path}: {exc}"
                ) from exc
            descriptors.append(fd)
        return descriptors
    except Exception:
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _release_package_manager_read_locks(descriptors: Sequence[int]) -> None:
    for fd in reversed(descriptors):
        try:
            os.close(fd)
        except OSError:
            LOG.warning("Could not close a package-manager lock descriptor")


def _check_supported_host(
    paths: CommandPaths,
    machine_id_path: str | Path,
    os_release_path: str | Path,
    timeout: int,
    expected_platform: dict[str, str] | None = None,
) -> tuple[str, str]:
    machine_id = read_machine_id(machine_id_path)
    release = read_os_release(os_release_path)
    architecture_values = _run_command(
        paths.dpkg,
        ["--print-architecture"],
        stdout_only=True,
        timeout=min(timeout, 10),
    ).output.strip().splitlines()
    if len(architecture_values) != 1:
        raise ExecutorBlocked("dpkg --print-architecture must return exactly one line on stdout")
    if architecture_values[0] not in {"amd64", "arm64"}:
        raise ExecutorBlocked("Native APT execution supports amd64 and arm64 only")
    try:
        actual = apt_platform(
            release.get("ID"), release.get("VERSION_ID"),
            release.get("VERSION_CODENAME") or release.get("UBUNTU_CODENAME"),
            architecture_values[0],
        )
    except ValueError as exc:
        raise ExecutorBlocked(str(exc)) from exc
    if expected_platform is not None and actual != expected_platform:
        raise ExecutorBlocked("Local operating system or architecture differs from the plan")
    return machine_id, architecture_values[0]


def _parse_apt_release_date(value: str, field_name: str, path: Path) -> float:
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        # A few repositories emit the asctime form instead of RFC 2822.
        try:
            parsed = datetime.strptime(value, "%a %b %d %H:%M:%S %Y")
        except ValueError as exc:
            raise ExecutorBlocked(
                f"APT Release metadata has an invalid {field_name} field: {path.name}"
            ) from exc
    if parsed.tzinfo is None:
        # APT repository Date fields are UTC; tolerate legacy asctime dates as UTC too.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _apt_release_fields(path: Path) -> dict[str, str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ExecutorBlocked(
            f"Cannot read APT Release metadata: {path.name}"
        ) from exc

    # InRelease is an OpenPGP clear-signed file. Its Release payload ends before
    # the signature block; detached Release files contain the payload directly.
    payload = raw.split("-----BEGIN PGP SIGNATURE-----", 1)[0]
    fields: dict[str, str] = {}
    for line in payload.splitlines():
        if not line or line[0].isspace() or ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if key in {"date", "valid-until", "origin", "suite", "codename"}:
            if key in fields:
                raise ExecutorBlocked(
                    f"APT Release metadata contains duplicate {name} fields: {path.name}"
                )
            fields[key] = value.strip()
    return fields


def _check_apt_lists_fresh(
    lists_dir: str | Path,
    max_age_seconds: int,
    now: float | None = None,
    *,
    apt_get: str = "/usr/bin/apt-get",
    platform: dict[str, str] | None = None,
    timeout: int = 20,
) -> None:
    root = Path(lists_dir)
    if not root.is_dir():
        raise ExecutorBlocked("APT package-list directory is unavailable")

    # Ask APT which binary Package indexes are actually active/downloaded. Do not
    # infer their state from filenames or mtimes: unchanged signed indexes can
    # legitimately remain untouched across successful apt-get update runs.
    target_output = _run_command(
        apt_get,
        [
            "indextargets",
            "--format",
            "$(FILENAME)|$(TRUSTED)|$(IDENTIFIER)",
            "Identifier: Packages",
        ],
        timeout=min(timeout, 20),
    ).output
    targets: list[Path] = []
    root_resolved = root.resolve()
    for line in target_output.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) != 3:
            raise ExecutorBlocked("APT returned a malformed binary Package index target")
        filename, trusted, identifier = (part.strip() for part in parts)
        if identifier.lower() != "packages":
            continue
        if trusted.lower() != "yes":
            raise ExecutorBlocked(
                f"APT Package index is not authenticated by a trusted key: {filename}"
            )
        target = Path(filename)
        try:
            resolved = target.resolve(strict=True)
            resolved.relative_to(root_resolved)
        except (OSError, ValueError) as exc:
            raise ExecutorBlocked(
                f"APT Package index is missing or outside the package-list directory: {filename}"
            ) from exc
        if not resolved.is_file():
            raise ExecutorBlocked(f"APT Package index is not a regular file: {filename}")
        targets.append(resolved)

    if not targets:
        raise ExecutorBlocked(
            "APT has no downloaded binary Package indexes; refresh package metadata"
        )

    release_files = sorted(
        path for path in root.iterdir()
        if path.is_file()
        and (path.name.endswith("_InRelease") or path.name.endswith("_Release"))
    )
    if not release_files:
        raise ExecutorBlocked("APT Release metadata is missing; refresh package metadata")

    timestamp = time.time() if now is None else now
    # Stable distribution archives can retain their original publication date.
    # A static base is usable only alongside a fresh, trusted security index.
    platform = platform or {}
    distro = platform.get("os_id")
    codename = platform.get("os_codename")
    static_base = False
    fresh_security = False
    for release_path in release_files:
        fields = _apt_release_fields(release_path)
        raw_date = fields.get("date")
        if not raw_date:
            raise ExecutorBlocked(
                f"APT Release metadata has no Date field: {release_path.name}"
            )
        release_date = _parse_apt_release_date(raw_date, "Date", release_path)
        if release_date > timestamp + 10:
            raise ExecutorBlocked(
                f"APT Release metadata Date is in the future: {release_path.name}"
            )

        # APT's Valid-Until is authoritative when present. For repositories that
        # omit it, this worker applies an explicit 30-day maximum-age policy to
        # reduce long-lived replay risk (stricter than APT's default Max-ValidTime=0).
        expiry = release_date + max_age_seconds
        raw_valid_until = fields.get("valid-until")
        if raw_valid_until:
            valid_until = _parse_apt_release_date(
                raw_valid_until, "Valid-Until", release_path
            )
            if valid_until < release_date:
                raise ExecutorBlocked(
                    f"APT Release metadata Valid-Until precedes Date: {release_path.name}"
                )
            expiry = min(expiry, valid_until)

        prefix = release_path.name.rsplit("_", 1)[0] + "_"
        active = any(target.name.startswith(prefix) for target in targets)
        official = active and distro in {"ubuntu", "debian"} and (
            fields.get("origin", "").lower() == distro
        )
        suite = fields.get("suite", "")
        name = fields.get("codename", "")
        if official and codename and timestamp <= expiry:
            if distro == "ubuntu" and name == codename and suite == codename + "-security":
                fresh_security = True
            if distro == "debian" and name == codename + "-security" and suite.endswith("-security"):
                fresh_security = True

        if timestamp > expiry:
            if (
                official and codename and name == codename and "valid-until" not in fields
                and (
                    (distro == "ubuntu" and suite == codename)
                    or (distro == "debian" and suite in {"stable", "oldstable", "oldoldstable"})
                )
            ):
                static_base = True
                continue
            reason = "Valid-Until has expired" if raw_valid_until and expiry == valid_until else (
                f"Release Date exceeds the {max_age_seconds}-second maximum age"
            )
            raise ExecutorBlocked(
                f"APT Release metadata is stale ({reason}): {release_path.name}"
            )

    if static_base and not fresh_security:
        raise ExecutorBlocked("An old base archive requires a fresh matching security index")


def _installed_package(
    paths: CommandPaths,
    package: str,
    timeout: int,
) -> tuple[str, str]:
    format_string = r"${db:Status-Abbrev}\t${Version}\t${Architecture}\n"
    result = _run_command(
        paths.dpkg_query,
        ["-W", f"-f={format_string}", "--", package],
        timeout=min(timeout, 10),
    )
    lines = [line for line in result.output.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ExecutorBlocked(f"Cannot resolve a unique installed package record for {package}")
    fields = lines[0].split("\t")
    if len(fields) != 3 or not fields[0].startswith("ii"):
        raise ExecutorBlocked(f"Package {package} is not in the installed dpkg state")
    installed_version = fields[1].strip()
    architecture = fields[2].strip().lower()
    if not VERSION_RE.fullmatch(installed_version):
        raise ExecutorBlocked(f"dpkg returned an invalid installed version for {package}")
    return installed_version, architecture


def _apt_candidate(paths: CommandPaths, package: str, timeout: int) -> str:
    result = _run_command(
        paths.apt_cache,
        [
            "-o", "Dir::Cache::pkgcache=",
            "-o", "Dir::Cache::srcpkgcache=",
            "policy",
            package,
        ],
        timeout=min(timeout, 15),
    )
    candidate = ""
    for line in result.output.splitlines():
        match = re.match(r"^\s*Candidate:\s*(\S+)\s*$", line)
        if match:
            candidate = match.group(1)
            break
    if not candidate or candidate == "(none)" or not VERSION_RE.fullmatch(candidate):
        raise ExecutorBlocked(f"APT has no valid candidate version for {package}")
    return candidate


def _held_packages(paths: CommandPaths, timeout: int) -> set[str]:
    result = _run_command(
        paths.apt_mark,
        ["showhold"],
        timeout=min(timeout, 10),
    )
    return {line.strip().lower() for line in result.output.splitlines() if line.strip()}


def _is_essential(paths: CommandPaths, package: str, timeout: int) -> bool:
    format_string = r"${Essential}\n"
    result = _run_command(
        paths.dpkg_query,
        ["-W", f"-f={format_string}", "--", package],
        timeout=min(timeout, 5),
    )
    value = result.output.strip().lower()
    if value not in {"", "yes", "no"}:
        raise ExecutorBlocked(f"dpkg returned an unknown Essential status for {package}")
    return value == "yes"


def parse_apt_simulation(
    output: str,
    *,
    architecture: str,
    dpkg: str,
    timeout: int = DEFAULT_COMMAND_TIMEOUT_SECONDS,
) -> tuple[list[dict[str, str]], list[str]]:
    transaction: list[dict[str, str]] = []
    reasons: list[str] = []
    seen: set[str] = set()

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("Inst ", "Remv ", "Purg ")):
            if len(transaction) >= MAX_TRANSACTION_ENTRIES:
                reasons.append(
                    f"APT transaction exceeds the {MAX_TRANSACTION_ENTRIES}-entry simulation limit"
                )
                break
        if line.startswith("Inst "):
            match = INST_RE.match(line)
            if not match:
                reasons.append("APT emitted an unrecognized Inst operation record")
                continue
            raw_package, old_version, new_version = match.groups()
            package = _base_package_name(raw_package.lower(), architecture)
            if not PACKAGE_RE.fullmatch(package) or not VERSION_RE.fullmatch(new_version):
                reasons.append("APT emitted an invalid package name or target version")
                continue
            if package in seen:
                reasons.append(f"APT emitted duplicate transaction records for {package}")
                continue
            seen.add(package)
            current = (old_version or "").strip()
            if current and not VERSION_RE.fullmatch(current):
                reasons.append(f"APT emitted an invalid current version for {package}")
                continue
            if not current:
                action = "install"
                reasons.append(f"APT proposed installing a new package: {package}")
            elif _compare_versions(dpkg, current, "lt", new_version, timeout):
                action = "upgrade"
            elif _compare_versions(dpkg, current, "gt", new_version, timeout):
                action = "downgrade"
                reasons.append(f"APT proposed downgrading {package}")
            else:
                action = "unknown"
                reasons.append(f"APT proposed a non-increasing version for {package}")
            transaction.append({
                "package": package,
                "action": action,
                "current_version": current,
                "target_version": new_version,
            })
        elif line.startswith(("Remv ", "Purg ")):
            match = REMV_RE.match(line)
            if not match:
                reasons.append("APT emitted an unrecognized removal operation record")
                continue
            raw_package, old_version = match.groups()
            package = _base_package_name(raw_package.lower(), architecture)
            if not PACKAGE_RE.fullmatch(package):
                reasons.append("APT emitted an invalid package name in a removal record")
                continue
            transaction.append({
                "package": package,
                "action": "remove",
                "current_version": (old_version or "").strip(),
                "target_version": "",
            })
            reasons.append(f"APT proposed removing {package}")
        elif line.startswith("Conf "):
            # Conf is the configure step for an Inst operation, not a separate package change.
            continue
        elif line.startswith(("Inst", "Remv", "Purg", "Conf")):
            reasons.append("APT emitted a malformed package operation record")

    return sorted(transaction, key=lambda row: row["package"]), list(dict.fromkeys(reasons))


class AptSimulator:
    def __init__(
        self,
        *,
        paths: CommandPaths | None = None,
        machine_id_path: str | Path = "/etc/machine-id",
        os_release_path: str | Path = "/etc/os-release",
        apt_lists_dir: str | Path = "/var/lib/apt/lists",
        command_timeout_seconds: int = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        apt_list_max_age_seconds: int = DEFAULT_APT_LIST_MAX_AGE_SECONDS,
        package_manager_lock_paths: Sequence[str | Path] = PACKAGE_MANAGER_LOCK_PATHS,
    ) -> None:
        self.paths = paths or CommandPaths()
        self.machine_id_path = machine_id_path
        self.os_release_path = os_release_path
        self.apt_lists_dir = apt_lists_dir
        self.command_timeout_seconds = command_timeout_seconds
        self.apt_list_max_age_seconds = apt_list_max_age_seconds
        self.package_manager_lock_paths = tuple(package_manager_lock_paths)

    def simulate(self, request: dict[str, Any], expected_machine_id: str) -> SimulationResult:
        lock_descriptors: list[int] = []
        try:
            lock_descriptors = _acquire_package_manager_read_locks(
                self.package_manager_lock_paths
            )
            if request.get("policy_version") != APT_POLICY or not request.get("platform"):
                raise ExecutorBlocked("A new platform-bound simulation request is required")
            machine_id, architecture = _check_supported_host(
                self.paths,
                self.machine_id_path,
                self.os_release_path,
                self.command_timeout_seconds,
                request["platform"],
            )
            if machine_id != str(expected_machine_id or "").strip().lower():
                raise ExecutorBlocked("Local machine-id does not match the enrolled asset")
            dpkg_audit = _run_command(
                self.paths.dpkg,
                ["--audit"],
                timeout=min(self.command_timeout_seconds, 20),
            )
            if dpkg_audit.output.strip():
                raise ExecutorBlocked(
                    "dpkg reports incomplete package state; repair it through normal maintenance"
                )
            _check_apt_lists_fresh(
                self.apt_lists_dir,
                self.apt_list_max_age_seconds,
                apt_get=self.paths.apt_get,
                platform=request["platform"],
                timeout=self.command_timeout_seconds,
            )

            packages_raw = request.get("packages")
            if not isinstance(packages_raw, list) or not packages_raw:
                raise ExecutorBlocked("Simulation job has no package targets")
            if len(packages_raw) > MAX_PACKAGES_PER_JOB:
                raise ExecutorBlocked("Simulation job exceeds the package limit")
            packages = [_validate_package_target(item) for item in packages_raw]
            package_names = [item["package"] for item in packages]
            if len(package_names) != len(set(package_names)):
                raise ExecutorBlocked("Simulation job contains duplicate package targets")

            held = _held_packages(self.paths, self.command_timeout_seconds)
            for item in packages:
                package = item["package"]
                if package in held or f"{package}:{architecture}" in held:
                    raise ExecutorBlocked(f"Package {package} is held")
                installed, installed_arch = _installed_package(
                    self.paths,
                    package,
                    self.command_timeout_seconds,
                )
                if installed != item["installed_version"]:
                    raise ExecutorBlocked(
                        f"Installed version changed for {package}: expected "
                        f"{item['installed_version']}, observed {installed}"
                    )
                if installed_arch not in {architecture, "all"}:
                    raise ExecutorBlocked(
                        f"Installed architecture for {package} does not match the host"
                    )
                candidate = _apt_candidate(
                    self.paths,
                    package,
                    self.command_timeout_seconds,
                )
                if candidate != item["target_version"]:
                    raise ExecutorBlocked(
                        f"APT candidate changed for {package}: expected "
                        f"{item['target_version']}, observed {candidate}"
                    )

            arguments = [
                "-s",
                "--only-upgrade",
                "--no-remove",
                "--no-install-recommends",
                "-V",
                "-o", "Dir::Cache::pkgcache=",
                "-o", "Dir::Cache::srcpkgcache=",
                "install",
                *[
                    f"{item['package']}={item['target_version']}"
                    for item in sorted(packages, key=lambda value: value["package"])
                ],
            ]
            completed = _run_command(
                self.paths.apt_get,
                arguments,
                timeout=self.command_timeout_seconds,
            )
            transaction, parse_reasons = parse_apt_simulation(
                completed.output,
                architecture=architecture,
                dpkg=self.paths.dpkg,
                timeout=self.command_timeout_seconds,
            )
            reasons = list(parse_reasons)
            for change in transaction:
                package = change["package"]
                if package in held or f"{package}:{architecture}" in held:
                    reasons.append(f"APT transaction includes held package {package}")
                if (
                    change["action"] == "upgrade"
                    and _is_essential(self.paths, package, self.command_timeout_seconds)
                ):
                    reasons.append(f"APT transaction includes Essential package {package}")
            by_package = {item["package"]: item for item in transaction}
            for target in packages:
                change = by_package.get(target["package"])
                if change is None:
                    reasons.append(
                        f"APT simulation did not include requested package {target['package']}"
                    )
                    continue
                if (
                    change["action"] != "upgrade"
                    or change["current_version"] != target["installed_version"]
                    or change["target_version"] != target["target_version"]
                ):
                    reasons.append(
                        f"APT simulation did not propose the exact requested upgrade for {target['package']}"
                    )
            if not transaction:
                reasons.append("APT simulation produced an empty transaction")
            if len(transaction) > 500:
                reasons.append("APT transaction exceeds the API limit of 500 package changes")
                transaction = []
            return SimulationResult(
                result_status="blocked" if reasons else "passed",
                transaction=transaction,
                blocked_reasons=list(dict.fromkeys(reasons)),
            )
        except ExecutorBlocked as exc:
            return SimulationResult(
                result_status="blocked",
                blocked_reasons=[str(exc)[:1000]],
            )
        except ExecutorCommandError as exc:
            LOG.warning("Local APT inspection/simulation failed: %s", exc)
            return SimulationResult(
                result_status="failed",
                blocked_reasons=[str(exc)[:1000]],
            )
        finally:
            _release_package_manager_read_locks(lock_descriptors)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ExecutorAPI:
    def __init__(self, config: ExecutorConfig):
        self.config = config
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.config.server_url}{path}"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Executor-Token": self.config.token,
                "X-APT-Refresh": "1",
            },
            method="POST",
        )
        try:
            with self.opener.open(
                request,
                timeout=self.config.request_timeout_seconds,
            ) as response:
                raw = response.read(MAX_HTTP_RESPONSE_BYTES + 1)
                if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                    raise ExecutorAPIError(response.status, "API response exceeded the size limit")
                data = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                raw_error = exc.read(2000).decode("utf-8", errors="replace")
            except OSError:
                raw_error = ""
            raise ExecutorAPIError(exc.code, f"API returned HTTP {exc.code}: {raw_error[:1000]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ExecutorAPIError(0, f"API request failed: {exc}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ExecutorAPIError(0, "API returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ExecutorAPIError(0, "API returned an unexpected response object")
        return data

    def submit_refresh(self, refresh_id, payload):
        return self._post(f"/api/v1/executor/apt-refresh/{refresh_id}/result", payload)

    def claim(self, machine_id: str) -> dict[str, Any] | None:
        payload = self._post("/api/v1/executor/jobs/claim", {"machine_id": machine_id})
        if payload.get("execution_enabled") is not False:
            raise ExecutorAPIError(0, "API did not affirm the disabled execution state")
        job = payload.get("job")
        if job is None:
            return None
        if not isinstance(job, dict):
            raise ExecutorAPIError(0, "API returned a malformed job")
        return job

    def submit(self, simulation_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post(
            f"/api/v1/executor/jobs/{urllib.parse.quote(simulation_id, safe='')}/simulation-result",
            payload,
        )


    def claim_execution(
        self,
        machine_id: str,
        claim_id: str,
        worker_version: str,
    ) -> dict[str, Any] | None:
        payload = self._post(
            "/api/v1/executor/execution-jobs/claim",
            {
                "machine_id": machine_id,
                "claim_id": claim_id,
                "worker_version": worker_version,
                "execution_requested": True,
            },
        )
        if payload.get("execution_enabled") is not True:
            raise ExecutorAPIError(0, "API did not affirm the server-side APT execution gate")
        job = payload.get("job")
        if job is None:
            return None
        if not isinstance(job, dict):
            raise ExecutorAPIError(0, "API returned a malformed execution job")
        return job

    def execution_phase(self, job: dict[str, Any], phase: str) -> dict[str, Any]:
        execution_id = urllib.parse.quote(str(job.get("execution_id") or ""), safe="")
        payload = self._post(
            f"/api/v1/executor/execution-jobs/{execution_id}/phase",
            {
                "machine_id": job.get("machine_id"),
                "claim_id": job.get("claim_id"),
                "phase": phase,
            },
        )
        if payload.get("phase_accepted") is not True or not isinstance(payload.get("job"), dict):
            raise ExecutorAPIError(0, "API did not acknowledge the execution phase")
        updated = payload["job"]
        if (
            updated.get("status") != phase
            or any(updated.get(key) != job.get(key) for key in (
                "execution_id", "claim_id", "machine_id", "transaction_digest"
            ))
            or (phase == "running" and payload.get("execution_enabled") is not True)
        ):
            raise ExecutorAPIError(0, "Execution phase response did not match the authorized job")
        return updated

    def heartbeat_execution(self, job: dict[str, Any]) -> dict[str, Any]:
        execution_id = urllib.parse.quote(str(job.get("execution_id") or ""), safe="")
        payload = self._post(
            f"/api/v1/executor/execution-jobs/{execution_id}/heartbeat",
            {
                "machine_id": job.get("machine_id"),
                "claim_id": job.get("claim_id"),
            },
        )
        updated = payload.get("job")
        if not isinstance(updated, dict):
            raise ExecutorAPIError(0, "API returned a malformed execution heartbeat")
        return updated

    def submit_execution_result(
        self,
        job: dict[str, Any],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        execution_id = urllib.parse.quote(str(job.get("execution_id") or ""), safe="")
        response = self._post(
            f"/api/v1/executor/execution-jobs/{execution_id}/result",
            {
                "machine_id": job.get("machine_id"),
                "claim_id": job.get("claim_id"),
                **payload,
            },
        )
        updated = response.get("job")
        if not isinstance(updated, dict):
            raise ExecutorAPIError(0, "API returned a malformed execution result response")
        return updated


def _read_known_packages(paths, names, timeout):
    """Read installed and candidate versions only for the explicit request."""
    if (not isinstance(names, list) or not 1 <= len(names) <= 3000
            or any(not isinstance(n, str) or len(n) > 255 or not PACKAGE_RE.fullmatch(n)
                   for n in names) or len(set(names)) != len(names)):
        raise ExecutorBlocked("Invalid APT package list")
    result = {}
    deadline = time.monotonic() + timeout
    for start in range(0, len(names), 128):
        batch = names[start:start + 128]
        remaining = int(deadline - time.monotonic())
        if remaining < 1:
            raise ExecutorBlocked("APT refresh timed out")
        output = _run_command(
            paths.apt_cache,
            ["-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy", *batch],
            timeout=min(remaining, 30), stdout_only=True,
        ).output
        current = None
        for line in output.splitlines():
            if line and not line[0].isspace():
                name = line.rstrip().removesuffix(":")
                current = name if name in batch else None
                if current:
                    result[current] = {}
            elif current:
                match = re.fullmatch(r"\s*(Installed|Candidate):\s*(\S+)\s*", line)
                if match:
                    value = match[2]
                    if value == "(none)":
                        value = ""
                    elif len(value) > 128 or not VERSION_RE.fullmatch(value):
                        raise ExecutorBlocked("Invalid APT version")
                    result[current][match[1].lower() + "_version"] = value
        for name in batch:
            if name not in result:
                # APT omits names absent from both dpkg and available indexes.
                result[name] = {"installed_version": "", "candidate_version": ""}
            elif len(result[name]) != 2:
                raise ExecutorBlocked("Incomplete APT policy output")
    return result


class HostExecutor:
    def __init__(
        self,
        config: ExecutorConfig,
        *,
        simulator: AptSimulator | None = None,
        api: ExecutorAPI | None = None,
        machine_id_path: str | Path = "/etc/machine-id",
    ) -> None:
        self.config = config
        self.simulator = simulator or AptSimulator(
            command_timeout_seconds=config.command_timeout_seconds,
            apt_list_max_age_seconds=config.apt_list_max_age_seconds,
        )
        self.api = api or ExecutorAPI(config)
        self.machine_id_path = machine_id_path

    def _refresh(self, job, machine_id):
        rid = job.get("refresh_id")
        if not isinstance(rid, str) or not re.fullmatch(r"[a-f0-9-]{36}", rid):
            raise ExecutorAPIError(0, "Invalid APT refresh identifier")
        sim = self.simulator
        error = "platform"
        payload = {"machine_id": machine_id}
        try:
            if not isinstance(job.get("platform"), dict):
                raise ExecutorBlocked("Missing platform")
            _check_supported_host(sim.paths, self.machine_id_path, sim.os_release_path,
                                  10, job["platform"])
            error = "index_check"
            _check_apt_lists_fresh(sim.apt_lists_dir, sim.apt_list_max_age_seconds,
                                   apt_get=sim.paths.apt_get, platform=job["platform"],
                                   timeout=sim.command_timeout_seconds)
            error = "policy_query"
            payload["packages"] = _read_known_packages(
                sim.paths, job.get("packages"), sim.command_timeout_seconds,
            )
        except ExecutorError as exc:
            LOG.warning("APT refresh failed: %s", exc)
            payload["error"] = error
        self.api.submit_refresh(rid, payload)

    def run_once(self) -> bool:
        machine_id, architecture = _check_supported_host(
            self.simulator.paths,
            self.machine_id_path,
            self.simulator.os_release_path,
            min(self.config.command_timeout_seconds, 10),
        )
        if architecture not in {"amd64", "arm64"}:
            raise ExecutorBlocked("Native APT execution supports amd64 and arm64 only")
        job = self.api.claim(machine_id)
        if job is None:
            return False
        if job.get("executor_mode") != "apt_simulation":
            raise ExecutorAPIError(0, "Executor refuses a job that is not apt_simulation mode")
        if job.get("execution_enabled") is not False:
            raise ExecutorAPIError(0, "Executor refuses a job with execution enabled")
        if job.get("machine_id") != machine_id:
            raise ExecutorAPIError(0, "Claimed job machine identity does not match this host")
        if job.get("kind") == "apt_refresh":
            self._refresh(job, machine_id)
            return True
        simulation_id = str(job.get("simulation_id") or "")
        plan_digest = str(job.get("plan_digest") or "")
        request = job.get("request")
        if not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            simulation_id,
        ):
            raise ExecutorAPIError(0, "Claimed job has an invalid simulation ID")
        if job.get("job_id") != simulation_id or job.get("status") != "running":
            raise ExecutorAPIError(0, "Claimed job envelope is inconsistent")
        if not re.fullmatch(r"[0-9a-f]{64}", plan_digest):
            raise ExecutorAPIError(0, "Claimed job has an invalid plan digest")
        if (
            not isinstance(request, dict)
            or request.get("machine_id") != machine_id
            or request.get("asset_key") != job.get("asset_key")
            or request.get("executor_mode") != "apt_simulation"
        ):
            raise ExecutorAPIError(0, "Claimed job request is not bound to this host and executor mode")

        result = self.simulator.simulate(request, machine_id)
        response = self.api.submit(
            simulation_id,
            {
                "machine_id": machine_id,
                "plan_digest": plan_digest,
                "executor_mode": "apt_simulation",
                "result_status": result.result_status,
                "blocked_reasons": result.blocked_reasons[:20],
                "transaction": result.transaction,
            },
        )
        LOG.info(
            "Simulation %s completed with status=%s transaction_items=%d",
            simulation_id,
            response.get("status", "unknown"),
            len(result.transaction),
        )
        return True

    def run_forever(self) -> None:
        LOG.info("Linktelligence Host Executor started in simulation-only mode")
        while True:
            try:
                handled = self.run_once()
                if not handled:
                    time.sleep(self.config.poll_interval_seconds)
            except ExecutorAPIError as exc:
                LOG.warning("Executor API operation failed (HTTP %s): %s", exc.status_code, exc)
                if exc.status_code in {401, 403}:
                    raise
                time.sleep(min(self.config.poll_interval_seconds * 2, 300))
            except ExecutorError as exc:
                LOG.error("Executor job was not processed: %s", exc)
                time.sleep(min(self.config.poll_interval_seconds * 2, 300))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Linktelligence Debian/Ubuntu amd64/arm64 APT simulation-only host executor"
    )
    parser.add_argument(
        "--config",
        default="/etc/linktelligence-executor/credentials.json",
        help="Path to the root-owned 0600 executor credential file",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Claim and process at most one job, then exit",
    )
    parser.add_argument(
        "--execution-only",
        action="store_true",
        help=(
            "Run the separately gated package execution worker. Requires "
            "allow_package_installation=true in the root-owned config."
        ),
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=os.getenv("LINKTELLIGENCE_EXECUTOR_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        config = load_config(args.config)
        if args.execution_only:
            from cve_researcher.execution_worker import ExecutionHostWorker
            worker = ExecutionHostWorker(config)
        else:
            worker = HostExecutor(config)
        if args.once:
            worker.run_once()
        else:
            worker.run_forever()
    except ExecutorAPIError as exc:
        LOG.error("Executor API error (HTTP %s): %s", exc.status_code, exc)
        return 2
    except ExecutorError as exc:
        LOG.error("Executor configuration/host error: %s", exc)
        return 2
    return 0


if __name__ == "__main__":
    # The execution worker imports the shared API and exception classes by
    # package name. Reuse this module when launched with python -m.
    if __spec__ is not None:
        sys.modules[__spec__.name] = sys.modules[__name__]
    raise SystemExit(main())
