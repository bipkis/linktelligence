"""Guarded APT package installer invoked only by the separate execution-only worker.

The installer requires independent server and root-owned local opt-ins, a fresh
host-bound claim, current approval evidence, and an identical re-simulated APT
transaction. The normal simulation-only worker never imports or invokes it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from cve_researcher.apt_platform import APT_POLICY
from cve_researcher.host_executor import (
    AptSimulator,
    CommandResult,
    ExecutorBlocked,
    ExecutorCommandError,
    MAX_COMMAND_OUTPUT_BYTES,
    PACKAGE_RE,
    VERSION_RE,
    _check_supported_host,
    _command_env,
    _installed_package,
    _run_command,
)


MAX_EXECUTION_PACKAGES = 100
MAX_REQUESTED_PACKAGES = 20
MAX_RESULT_OUTPUT_CHARS = 8000
URL_CREDENTIALS_RE = re.compile(r"(?i)\b(https?://)([^/\s:@]+)(?::([^/\s@]*))?@")
FORBIDDEN_APT_ARGUMENTS = {
    "--allow-unauthenticated",
    "--allow-downgrades",
    "--allow-remove-essential",
    "--allow-change-held-packages",
    "--force-yes",
    "--fix-broken",
    "dist-upgrade",
    "full-upgrade",
    "autoremove",
    "purge",
}


@dataclass
class AptInstallResult:
    status: str
    transaction_digest: str = ""
    packages: list[dict[str, str]] = field(default_factory=list)
    blocked_reasons: list[str] = field(default_factory=list)
    error_summary: str = ""
    apt_exit_code: int | None = None
    apt_output: str = ""
    dpkg_audit: str = ""


def _canonical_digest(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _redact_apt_output(value: Any) -> str:
    """Remove inline HTTP(S) URL userinfo before package-manager output is persisted."""
    return URL_CREDENTIALS_RE.sub(r"\1[REDACTED]@", str(value or ""))


def _parse_aware_datetime(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _normalize_approved_transaction(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or not value or len(value) > MAX_EXECUTION_PACKAGES:
        raise ExecutorBlocked("Approved transaction is empty or exceeds the package limit")

    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ExecutorBlocked("Approved transaction contains a malformed package entry")
        package = str(item.get("package") or "").strip().lower()
        action = str(item.get("action") or "")
        current_version = str(item.get("current_version") or "").strip()
        target_version = str(item.get("target_version") or "").strip()
        if not PACKAGE_RE.fullmatch(package):
            raise ExecutorBlocked("Approved transaction contains an invalid package name")
        if action != "upgrade":
            raise ExecutorBlocked(
                f"Approved transaction contains a non-upgrade operation for {package}"
            )
        if (
            not VERSION_RE.fullmatch(current_version)
            or not VERSION_RE.fullmatch(target_version)
            or current_version == target_version
        ):
            raise ExecutorBlocked(f"Approved transaction contains invalid versions for {package}")
        if package in seen:
            raise ExecutorBlocked(f"Approved transaction contains duplicate package {package}")
        seen.add(package)
        normalized.append({
            "package": package,
            "action": "upgrade",
            "current_version": current_version,
            "target_version": target_version,
        })
    return sorted(normalized, key=lambda row: row["package"])


def _normalize_requested_packages(value: Any, approved: list[dict[str, str]]) -> list[dict[str, str]]:
    if not isinstance(value, list) or not value or len(value) > MAX_REQUESTED_PACKAGES:
        raise ExecutorBlocked("Original package selection is missing or exceeds the package limit")

    approved_by_name = {item["package"]: item for item in approved}
    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ExecutorBlocked("Original package selection contains a malformed entry")
        package = str(item.get("package") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        target = str(item.get("target_version") or "").strip()
        if not PACKAGE_RE.fullmatch(package):
            raise ExecutorBlocked("Original package selection contains an invalid package name")
        if not VERSION_RE.fullmatch(installed) or not VERSION_RE.fullmatch(target):
            raise ExecutorBlocked(f"Original package selection contains invalid versions for {package}")
        if package in seen:
            raise ExecutorBlocked(f"Original package selection contains duplicate package {package}")
        seen.add(package)
        approved_target = approved_by_name.get(package)
        if (
            approved_target is None
            or approved_target["current_version"] != installed
            or approved_target["target_version"] != target
        ):
            raise ExecutorBlocked(
                f"Original package selection is not bound to the approved transaction: {package}"
            )
        normalized.append({
            "package": package,
            "installed_version": installed,
            "target_version": target,
        })
    return sorted(normalized, key=lambda row: row["package"])


def _run_non_interrupting_install(
    executable: str,
    arguments: Sequence[str],
) -> CommandResult:
    """Run APT without a timeout that could kill dpkg during a package transaction.

    Output is drained continuously but retained only up to the configured cap.
    The caller must keep the executor lease alive while this call is running.
    """
    if not executable.startswith("/") or not Path(executable).is_file():
        raise ExecutorCommandError(f"Required system executable is unavailable: {executable}")
    if any("\x00" in str(arg) for arg in arguments):
        raise ExecutorCommandError("NUL byte in command argument")

    captured = bytearray()
    try:
        process = subprocess.Popen(
            [executable, *[str(arg) for arg in arguments]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd="/",
            env=_command_env(),
            shell=False,
            close_fds=True,
            bufsize=0,
        )
    except OSError as exc:
        raise ExecutorCommandError(f"Cannot start {Path(executable).name}: {exc}") from exc

    assert process.stdout is not None
    while True:
        chunk = process.stdout.read(65536)
        if not chunk:
            break
        remaining = MAX_COMMAND_OUTPUT_BYTES - len(captured)
        if remaining > 0:
            captured.extend(chunk[:remaining])
    returncode = process.wait()
    output = captured.decode("utf-8", errors="replace")
    return CommandResult(returncode=returncode, output=output)


class AptInstaller:
    """Apply one complete, unexpired, digest-matching approved APT transaction."""

    def __init__(
        self,
        *,
        simulator: AptSimulator | None = None,
        install_runner: Callable[[str, Sequence[str]], CommandResult] | None = None,
        command_timeout_seconds: int = 300,
        machine_id_path: str | Path = "/etc/machine-id",
        os_release_path: str | Path = "/etc/os-release",
    ) -> None:
        self.simulator = simulator or AptSimulator(
            command_timeout_seconds=command_timeout_seconds
        )
        self.install_runner = install_runner or _run_non_interrupting_install
        self.command_timeout_seconds = command_timeout_seconds
        self.machine_id_path = machine_id_path
        self.os_release_path = os_release_path

    def execute(
        self,
        job: dict[str, Any],
        expected_machine_id: str,
        *,
        server_execution_enabled: bool,
        local_execution_enabled: bool,
        phase_callback: Callable[[str], None] | None = None,
        lease_expires_at_provider: Callable[[], Any] | None = None,
    ) -> AptInstallResult:
        """Execute only after dual opt-in and exact preflight transaction matching."""
        if server_execution_enabled is not True or local_execution_enabled is not True:
            return AptInstallResult(
                status="blocked",
                blocked_reasons=[
                    "Package execution requires independent server-side and local opt-in"
                ],
            )

        try:
            if not isinstance(job, dict):
                raise ExecutorBlocked("Execution job is malformed")
            if job.get("status") != "claimed":
                raise ExecutorBlocked("Only a freshly claimed execution job can be applied")
            try:
                uuid.UUID(str(job.get("execution_id") or ""))
                uuid.UUID(str(job.get("claim_id") or ""))
            except (TypeError, ValueError, AttributeError) as exc:
                raise ExecutorBlocked("Execution or claim ID is malformed") from exc

            machine_id = str(expected_machine_id or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{32}", machine_id):
                raise ExecutorBlocked("Expected machine-id is missing or malformed")
            if str(job.get("machine_id") or "").strip().lower() != machine_id:
                raise ExecutorBlocked("Execution job is not bound to this machine-id")

            now = datetime.now(timezone.utc)
            expires_at = _parse_aware_datetime(job.get("expires_at"))
            lease_expires_at = _parse_aware_datetime(job.get("lease_expires_at"))
            if expires_at is None or expires_at <= now:
                raise ExecutorBlocked("Execution authorization has expired")
            if lease_expires_at is None or lease_expires_at <= now:
                raise ExecutorBlocked("Execution claim lease is missing or has expired")
            if not re.fullmatch(r"[0-9a-f]{64}", str(job.get("plan_digest") or "")):
                raise ExecutorBlocked("Execution job has an invalid plan digest")
            expected_digest = str(job.get("transaction_digest") or "")
            if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
                raise ExecutorBlocked("Execution job has an invalid transaction digest")
            policy_version = str(job.get("policy_version") or "").strip()
            if policy_version != APT_POLICY:
                raise ExecutorBlocked("Execution job uses an unsupported APT execution policy version")

            approved = _normalize_approved_transaction(job.get("transaction"))
            if _canonical_digest(approved) != expected_digest:
                raise ExecutorBlocked("Approved transaction digest does not match the job snapshot")
            requested = _normalize_requested_packages(
                job.get("requested_packages"),
                approved,
            )

            if not job.get("platform"):
                raise ExecutorBlocked("Execution job is missing its platform binding")
            actual_machine_id, architecture = _check_supported_host(
                self.simulator.paths,
                self.machine_id_path,
                self.os_release_path,
                min(self.command_timeout_seconds, 10),
                job["platform"],
            )
            if actual_machine_id.lower() != machine_id:
                raise ExecutorBlocked("Local machine-id does not match the claimed host")
            if architecture not in {"amd64", "arm64"}:
                raise ExecutorBlocked("Package execution supports amd64 and arm64 only")

            # The API must acknowledge preflight before any further work. A lost
            # lease or revoked credential therefore stops the job before APT changes state.
            if phase_callback is not None:
                phase_callback("preflight")

            # Re-run the exact original selection. APT's complete dependency transaction
            # must remain byte-for-byte equivalent at the canonical JSON level.
            preflight = self.simulator.simulate(
                {"machine_id": machine_id, "packages": requested,
                 "platform": job["platform"], "policy_version": policy_version},
                machine_id,
            )
            if preflight.result_status != "passed":
                return AptInstallResult(
                    status="blocked" if preflight.result_status == "blocked" else "failed",
                    transaction_digest=expected_digest,
                    blocked_reasons=list(preflight.blocked_reasons[:20]),
                )
            current_transaction = _normalize_approved_transaction(preflight.transaction)
            current_digest = _canonical_digest(current_transaction)
            if current_digest != expected_digest or current_transaction != approved:
                return AptInstallResult(
                    status="stale",
                    transaction_digest=current_digest,
                    blocked_reasons=[
                        "Current APT simulation differs from the approved transaction; a new approval is required"
                    ],
                )

            # Preflight may take long enough for either the approval or lease to
            # expire. Re-check immediately before starting the package-changing process.
            now = datetime.now(timezone.utc)
            expires_at = _parse_aware_datetime(job.get("expires_at"))
            latest_lease = (
                lease_expires_at_provider()
                if lease_expires_at_provider is not None
                else job.get("lease_expires_at")
            )
            lease_expires_at = _parse_aware_datetime(latest_lease)
            if expires_at is None or expires_at <= now:
                raise ExecutorBlocked("Execution authorization expired during preflight")
            if lease_expires_at is None or lease_expires_at <= now:
                raise ExecutorBlocked("Execution claim lease expired during preflight")

            if os.name == "posix" and os.geteuid() != 0:
                raise ExecutorBlocked("APT package execution requires the native root service")

            arguments = [
                "--yes",
                "--only-upgrade",
                "--no-remove",
                "--no-install-recommends",
                "-V",
                "-o", "Dir::Cache::pkgcache=",
                "-o", "Dir::Cache::srcpkgcache=",
                "install",
                *[
                    f"{item['package']}={item['target_version']}"
                    for item in approved
                ],
            ]
            if FORBIDDEN_APT_ARGUMENTS.intersection(arguments):
                raise ExecutorBlocked("Internal APT argument policy rejected the transaction")

            # Mark the exact package-changing boundary before starting dpkg.
            if phase_callback is not None:
                phase_callback("running")
            now = datetime.now(timezone.utc)
            latest_lease = (
                lease_expires_at_provider()
                if lease_expires_at_provider is not None
                else job.get("lease_expires_at")
            )
            lease_expires_at = _parse_aware_datetime(latest_lease)
            # The running acknowledgement may arrive after authorization expires.
            # The API is already in running, where "blocked" is no longer valid.
            if expires_at <= now or lease_expires_at is None or lease_expires_at <= now:
                return AptInstallResult(
                    status="failed",
                    transaction_digest=expected_digest,
                    error_summary="Authorization or lease expired before APT could start",
                )

        except ExecutorBlocked as exc:
            return AptInstallResult(
                status="blocked",
                blocked_reasons=[str(exc)[:1000]],
            )
        except (TypeError, ValueError, KeyError) as exc:
            return AptInstallResult(
                status="blocked",
                blocked_reasons=[f"Execution job validation failed: {str(exc)[:1000]}"],
            )

        try:
            install_result = self.install_runner(self.simulator.paths.apt_get, arguments)
        except ExecutorCommandError as exc:
            # If process creation failed no package operation started. A timeout is
            # deliberately not used for the real APT process.
            return AptInstallResult(
                status="failed",
                transaction_digest=expected_digest,
                error_summary=str(exc)[:1000],
            )
        except Exception as exc:
            return AptInstallResult(
                status="interrupted_needs_reconciliation",
                transaction_digest=expected_digest,
                error_summary=f"APT process outcome is uncertain: {type(exc).__name__}",
            )

        bounded_output = _redact_apt_output(install_result.output)[:MAX_RESULT_OUTPUT_CHARS]
        phase_error = ""
        if phase_callback is not None:
            try:
                phase_callback("verifying")
            except Exception as exc:
                # APT may already have changed packages. Continue local verification,
                # but never report success if the control plane did not accept the phase.
                phase_error = f"Could not record verifying phase: {type(exc).__name__}"

        if install_result.returncode != 0:
            return AptInstallResult(
                status="interrupted_needs_reconciliation",
                transaction_digest=expected_digest,
                apt_exit_code=install_result.returncode,
                apt_output=bounded_output,
                error_summary=(
                    "APT returned a non-zero status after the package transaction started; "
                    "inspect dpkg state before any retry"
                ) + (f"; {phase_error}" if phase_error else ""),
            )

        try:
            audit = _run_command(
                self.simulator.paths.dpkg,
                ["--audit"],
                timeout=min(self.command_timeout_seconds, 30),
            ).output.strip()
            if audit:
                return AptInstallResult(
                    status="interrupted_needs_reconciliation",
                    transaction_digest=expected_digest,
                    apt_exit_code=install_result.returncode,
                    apt_output=bounded_output,
                    dpkg_audit=audit[:MAX_RESULT_OUTPUT_CHARS],
                    error_summary="DPKG reports incomplete package state after APT",
                )

            verified: list[dict[str, str]] = []
            for item in approved:
                observed_version, observed_architecture = _installed_package(
                    self.simulator.paths,
                    item["package"],
                    self.command_timeout_seconds,
                )
                if observed_architecture not in {architecture, "all"}:
                    raise ExecutorBlocked(
                        f"Installed architecture changed unexpectedly for {item['package']}"
                    )
                if observed_version != item["target_version"]:
                    raise ExecutorBlocked(
                        f"Installed version verification failed for {item['package']}: "
                        f"expected {item['target_version']}, observed {observed_version}"
                    )
                verified.append({
                    "package": item["package"],
                    "expected_version": item["target_version"],
                    "observed_version": observed_version,
                    "status": "updated",
                })

            if phase_error:
                return AptInstallResult(
                    status="interrupted_needs_reconciliation",
                    transaction_digest=expected_digest,
                    packages=verified,
                    apt_exit_code=install_result.returncode,
                    apt_output=bounded_output,
                    dpkg_audit="clean",
                    error_summary=phase_error,
                )
            return AptInstallResult(
                status="succeeded",
                transaction_digest=expected_digest,
                packages=verified,
                apt_exit_code=install_result.returncode,
                apt_output=bounded_output,
                dpkg_audit="clean",
            )
        except Exception as exc:
            return AptInstallResult(
                status="interrupted_needs_reconciliation",
                transaction_digest=expected_digest,
                apt_exit_code=install_result.returncode,
                apt_output=bounded_output,
                error_summary=f"Post-install verification requires reconciliation: {str(exc)[:900]}",
            )
