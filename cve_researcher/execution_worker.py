"""Opt-in native host worker for approved APT execution jobs.

This worker is separate from the existing simulation-only polling loop. It
requires a root-owned local config opt-in and an independent server-side
REMEDIATION_APT_INSTALL_ENABLED=true gate before it can claim executable work.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from cve_researcher.apt_installer import AptInstaller
from cve_researcher.host_executor import (
    AptSimulator,
    ExecutorAPI,
    ExecutorAPIError,
    ExecutorBlocked,
    ExecutorConfig,
    ExecutorError,
    _check_supported_host,
)

LOG = logging.getLogger("linktelligence.execution_worker")
WORKER_VERSION = "linktelligence-execution-worker/0.1"


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


class ExecutionHostWorker:
    """Claim, preflight, execute and report one approved execution job at a time."""

    def __init__(
        self,
        config: ExecutorConfig,
        *,
        simulator: AptSimulator | None = None,
        api: ExecutorAPI | None = None,
        machine_id_path: str = "/etc/machine-id",
    ) -> None:
        if config.allow_package_installation is not True:
            raise ExecutorError(
                "Execution worker requires allow_package_installation=true in its local config"
            )
        self.config = config
        self.simulator = simulator or AptSimulator(
            command_timeout_seconds=config.command_timeout_seconds,
            apt_list_max_age_seconds=config.apt_list_max_age_seconds,
        )
        self.api = api or ExecutorAPI(config)
        self.machine_id_path = machine_id_path
        # Reuse the same UUID after an ambiguous claim HTTP failure. Rotate it
        # only after the server confirms either a claim or an empty queue.
        self._pending_claim_id: str | None = None

    def _heartbeat_interval(self, job: dict[str, Any]) -> float:
        lease = _parse_time(job.get("lease_expires_at"))
        remaining = (lease - datetime.now(timezone.utc)).total_seconds() if lease else 15.0
        return max(2.0, min(15.0, remaining / 3.0))

    def run_once(self) -> bool:
        machine_id, architecture = _check_supported_host(
            self.simulator.paths,
            self.machine_id_path,
            self.simulator.os_release_path,
            min(self.config.command_timeout_seconds, 10),
        )
        if architecture not in {"amd64", "arm64"}:
            raise ExecutorBlocked("Package execution supports Debian 13 amd64 and arm64 only")

        claim_id = self._pending_claim_id or str(uuid.uuid4())
        self._pending_claim_id = claim_id
        job = self.api.claim_execution(machine_id, claim_id, WORKER_VERSION)
        if job is None:
            self._pending_claim_id = None
            return False
        self._pending_claim_id = None

        if (
            job.get("status") != "claimed"
            or job.get("machine_id") != machine_id
            or job.get("claim_id") != claim_id
        ):
            raise ExecutorAPIError(0, "Claimed execution job is not bound to this worker and host")

        state = dict(job)
        state_lock = threading.Lock()
        stop_heartbeat = threading.Event()
        heartbeat_lost = threading.Event()

        def current_job() -> dict[str, Any]:
            with state_lock:
                return dict(state)

        def update_job(updated: dict[str, Any]) -> None:
            with state_lock:
                state.update(updated)

        def heartbeat_loop() -> None:
            interval = self._heartbeat_interval(job)
            while not stop_heartbeat.wait(interval):
                try:
                    updated = self.api.heartbeat_execution(current_job())
                    # An in-flight heartbeat may describe an earlier phase.
                    update_job({"lease_expires_at": updated.get("lease_expires_at")})
                    interval = self._heartbeat_interval(updated)
                except ExecutorAPIError as exc:
                    LOG.warning(
                        "Execution heartbeat failed for %s (HTTP %s): %s",
                        job["execution_id"],
                        exc.status_code,
                        exc,
                    )
                    if exc.status_code in {401, 403, 409}:
                        heartbeat_lost.set()
                        return
                    # A transient network or 5xx failure may recover before lease expiry.
                except Exception:
                    LOG.exception("Unexpected execution heartbeat failure")
                if stop_heartbeat.is_set():
                    return

        heartbeat_thread = threading.Thread(
            target=heartbeat_loop,
            name=f"linktelligence-lease-{job['execution_id'][:8]}",
            daemon=True,
        )
        heartbeat_thread.start()

        def phase_callback(phase: str) -> None:
            updated = self.api.execution_phase(current_job(), phase)
            update_job(updated)

        def lease_provider() -> Any:
            return None if heartbeat_lost.is_set() else current_job().get("lease_expires_at")

        try:
            installer = AptInstaller(
                simulator=self.simulator,
                command_timeout_seconds=self.config.command_timeout_seconds,
            )
            result = installer.execute(
                job,
                machine_id,
                server_execution_enabled=True,
                local_execution_enabled=self.config.allow_package_installation,
                phase_callback=phase_callback,
                lease_expires_at_provider=lease_provider,
            )

            result_payload = {
                "status": result.status,
                "transaction_digest": result.transaction_digest or str(job.get("transaction_digest") or ""),
                "packages": result.packages,
                "blocked_reasons": result.blocked_reasons[:20],
                "error_summary": result.error_summary[:1000],
                "apt_exit_code": result.apt_exit_code,
                "apt_output": result.apt_output[:8000],
                "dpkg_audit": result.dpkg_audit[:8000],
            }

            # Keep the lease-renewal thread alive while posting the terminal or
            # interrupted result. A repeated result post is safe server-side.
            last_error: Exception | None = None
            for attempt in range(3):
                try:
                    updated = self.api.submit_execution_result(
                        current_job(),
                        result_payload,
                    )
                    update_job(updated)
                    LOG.info(
                        "Execution job %s finished with status=%s",
                        job["execution_id"],
                        updated.get("status", "unknown"),
                    )
                    last_error = None
                    break
                except ExecutorAPIError as exc:
                    last_error = exc
                    if exc.status_code in {400, 401, 403, 409, 422}:
                        break
                    stop_heartbeat.wait(min(2 ** attempt, 4))
            if last_error is not None:
                LOG.error(
                    "Could not submit execution result for %s: %s",
                    job["execution_id"],
                    last_error,
                )
            if heartbeat_lost.is_set():
                LOG.error(
                    "Execution lease was lost for %s; administrator reconciliation may be required",
                    job["execution_id"],
                )
            return True
        finally:
            stop_heartbeat.set()
            heartbeat_thread.join(timeout=5)

    def run_forever(self) -> None:
        LOG.warning(
            "Opt-in package execution worker started. Verify this is a disposable Debian 13 host."
        )
        while True:
            try:
                handled = self.run_once()
                if not handled:
                    time.sleep(self.config.poll_interval_seconds)
            except ExecutorAPIError as exc:
                LOG.error("Execution API operation failed (HTTP %s): %s", exc.status_code, exc)
                if exc.status_code in {401, 403}:
                    raise
                time.sleep(min(self.config.poll_interval_seconds * 2, 300))
            except ExecutorError as exc:
                LOG.error("Execution job was not processed: %s", exc)
                time.sleep(min(self.config.poll_interval_seconds * 2, 300))
