from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

import cve_researcher.execution_worker as worker_module
from cve_researcher.apt_installer import AptInstallResult
from cve_researcher.host_executor import CommandPaths, ExecutorConfig, ExecutorError


MACHINE_ID = "a" * 32
TRANSACTION_DIGEST = "b" * 64


def _config(*, allow_install: bool) -> ExecutorConfig:
    return ExecutorConfig(
        server_url="https://linktelligence.example",
        token="x" * 43,
        allow_package_installation=allow_install,
    )


class FakeSimulator:
    paths = CommandPaths()
    os_release_path = "/tmp/fake-os-release"


def _job():
    now = datetime.now(timezone.utc)
    return {
        "execution_id": str(uuid.uuid4()),
        "claim_id": str(uuid.uuid4()),
        "machine_id": MACHINE_ID,
        "status": "claimed",
        "transaction_digest": TRANSACTION_DIGEST,
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
        "lease_expires_at": (now + timedelta(seconds=60)).isoformat(),
    }


def test_execution_worker_requires_local_install_opt_in():
    with pytest.raises(ExecutorError, match="allow_package_installation=true"):
        worker_module.ExecutionHostWorker(
            _config(allow_install=False),
            simulator=FakeSimulator(),
            api=object(),
        )


def test_execution_worker_advances_phases_and_submits_verified_result(monkeypatch):
    job = _job()

    class FakeAPI:
        phases = []
        submitted = None

        def claim_execution(self, machine_id, claim_id, worker_version):
            assert machine_id == MACHINE_ID
            assert worker_version.startswith("linktelligence-execution-worker/")
            return {
                **job,
                "machine_id": machine_id,
                "claim_id": claim_id,
                "status": "claimed",
            }

        def execution_phase(self, current, phase):
            self.phases.append(phase)
            next_job = {
                **current,
                "status": phase,
                "lease_expires_at": (
                    datetime.now(timezone.utc) + timedelta(seconds=60)
                ).isoformat(),
            }
            return next_job

        def heartbeat_execution(self, current):
            return {
                **current,
                "lease_expires_at": (
                    datetime.now(timezone.utc) + timedelta(seconds=60)
                ).isoformat(),
            }

        def submit_execution_result(self, current, payload):
            self.submitted = (dict(current), dict(payload))
            return {**current, "status": payload["status"]}

    class FakeInstaller:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def execute(
            self,
            current_job,
            expected_machine_id,
            *,
            server_execution_enabled,
            local_execution_enabled,
            phase_callback,
            lease_expires_at_provider,
        ):
            assert current_job["status"] == "claimed"
            assert expected_machine_id == MACHINE_ID
            assert server_execution_enabled is True
            assert local_execution_enabled is True
            phase_callback("preflight")
            assert lease_expires_at_provider()
            phase_callback("running")
            phase_callback("verifying")
            return AptInstallResult(
                status="succeeded",
                transaction_digest=TRANSACTION_DIGEST,
                packages=[{
                    "package": "openssl",
                    "expected_version": "2.0-1",
                    "observed_version": "2.0-1",
                    "status": "updated",
                }],
                apt_exit_code=0,
                apt_output="APT completed",
                dpkg_audit="clean",
            )

    api = FakeAPI()
    monkeypatch.setattr(
        worker_module,
        "_check_supported_host",
        lambda *args, **kwargs: (MACHINE_ID, "amd64"),
    )
    monkeypatch.setattr(worker_module, "AptInstaller", FakeInstaller)

    worker = worker_module.ExecutionHostWorker(
        _config(allow_install=True),
        simulator=FakeSimulator(),
        api=api,
    )

    assert worker.run_once() is True
    assert api.phases == ["preflight", "running", "verifying"]
    assert api.submitted is not None
    submitted_job, payload = api.submitted
    assert submitted_job["status"] == "verifying"
    assert payload["status"] == "succeeded"
    assert payload["transaction_digest"] == TRANSACTION_DIGEST
    assert payload["dpkg_audit"] == "clean"


@pytest.mark.parametrize("change", [{"execution_enabled": False}, {"job": {"status": "preflight"}}])
def test_running_requires_matching_enabled_ack(monkeypatch, change):
    api = worker_module.ExecutorAPI(_config(allow_install=True))
    job = {"execution_id": str(uuid.uuid4()), "machine_id": MACHINE_ID,
           "claim_id": str(uuid.uuid4()), "transaction_digest": TRANSACTION_DIGEST}
    response = {"job": {**job, "status": "running"}, "phase_accepted": True,
                "execution_enabled": True, **change}
    monkeypatch.setattr(api, "_post", lambda *args: response)
    with pytest.raises(worker_module.ExecutorAPIError):
        api.execution_phase(job, "running")
