from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import cve_researcher.apt_installer as installer_module
from cve_researcher.apt_installer import AptInstaller
from cve_researcher.host_executor import CommandPaths, CommandResult


MACHINE_ID = "a" * 32
TRANSACTION = [{
    "package": "openssl",
    "action": "upgrade",
    "current_version": "1.0-1",
    "target_version": "2.0-1",
}]
REQUESTED = [{
    "package": "openssl",
    "installed_version": "1.0-1",
    "target_version": "2.0-1",
}]


def _digest(value):
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()


def _job(**overrides):
    now = datetime.now(timezone.utc)
    job = {
        "execution_id": str(uuid.uuid4()),
        "claim_id": str(uuid.uuid4()),
        "machine_id": MACHINE_ID,
        "plan_digest": "a" * 64,
        "transaction_digest": _digest(TRANSACTION),
        "policy_version": "apt-platform-v2",
        "platform": {"os_id": "debian", "os_version": "13",
                     "os_codename": "trixie", "architecture": "amd64"},
        "status": "claimed",
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
        "lease_expires_at": (now + timedelta(minutes=1)).isoformat(),
        "transaction": TRANSACTION,
        "requested_packages": REQUESTED,
    }
    job.update(overrides)
    return job


class FakeSimulator:
    def __init__(self, transaction=None, status="passed", reasons=None):
        self.paths = CommandPaths()
        self.transaction = TRANSACTION if transaction is None else transaction
        self.status = status
        self.reasons = reasons or []
        self.request = None

    def simulate(self, request, expected_machine_id):
        self.request = (request, expected_machine_id)
        return SimpleNamespace(
            result_status=self.status,
            transaction=self.transaction,
            blocked_reasons=self.reasons,
        )


def _patch_host(monkeypatch, *, version="2.0-1"):
    monkeypatch.setattr(
        installer_module,
        "_check_supported_host",
        lambda *args, **kwargs: (MACHINE_ID, "amd64"),
    )
    monkeypatch.setattr(installer_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        installer_module,
        "_run_command",
        lambda *args, **kwargs: CommandResult(0, ""),
    )
    monkeypatch.setattr(
        installer_module,
        "_installed_package",
        lambda *args, **kwargs: (version, "amd64"),
    )


def test_installer_requires_independent_server_and_local_opt_in():
    simulator = FakeSimulator()
    runner_calls = []
    installer = AptInstaller(
        simulator=simulator,
        install_runner=lambda *args: runner_calls.append(args),
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=False,
    )

    assert result.status == "blocked"
    assert "independent server-side and local opt-in" in result.blocked_reasons[0]
    assert simulator.request is None
    assert runner_calls == []


def test_installer_rejects_job_transaction_digest_mismatch():
    simulator = FakeSimulator()
    runner_calls = []
    installer = AptInstaller(
        simulator=simulator,
        install_runner=lambda *args: runner_calls.append(args),
    )
    job = _job(transaction_digest="b" * 64)

    result = installer.execute(
        job,
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "blocked"
    assert "digest does not match" in result.blocked_reasons[0]
    assert simulator.request is None
    assert runner_calls == []


def test_installer_rejects_host_or_approval_expiry_mismatch():
    installer = AptInstaller(simulator=FakeSimulator())
    wrong_host = installer.execute(
        _job(machine_id="b" * 32),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )
    expired = installer.execute(
        _job(expires_at="2000-01-01T00:00:00+00:00"),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert wrong_host.status == "blocked"
    assert "not bound to this machine-id" in wrong_host.blocked_reasons[0]
    assert expired.status == "blocked"
    assert "expired" in expired.blocked_reasons[0]


def test_installer_re_simulates_and_requires_exact_approved_transaction(
    monkeypatch,
):
    changed = [{
        "package": "openssl",
        "action": "upgrade",
        "current_version": "1.0-1",
        "target_version": "2.1-1",
    }]
    simulator = FakeSimulator(transaction=changed)
    runner_calls = []
    installer = AptInstaller(
        simulator=simulator,
        install_runner=lambda *args: runner_calls.append(args),
    )
    _patch_host(monkeypatch)

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "stale"
    assert "differs from the approved transaction" in result.blocked_reasons[0]
    assert runner_calls == []


def test_installer_applies_only_exact_approved_upgrades_and_verifies_state(
    monkeypatch,
):
    simulator = FakeSimulator()
    captured = []

    def install_runner(executable, arguments):
        captured.append((executable, list(arguments)))
        return CommandResult(0, "APT completed")

    _patch_host(monkeypatch)
    installer = AptInstaller(
        simulator=simulator,
        install_runner=install_runner,
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "succeeded"
    assert result.dpkg_audit == "clean"
    assert result.packages == [{
        "package": "openssl",
        "expected_version": "2.0-1",
        "observed_version": "2.0-1",
        "status": "updated",
    }]
    assert simulator.request[0]["packages"] == REQUESTED
    assert captured[0][1][:4] == [
        "--yes",
        "--only-upgrade",
        "--no-remove",
        "--no-install-recommends",
    ]
    assert "openssl=2.0-1" in captured[0][1]
    forbidden = {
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
    assert forbidden.isdisjoint(captured[0][1])


def test_nonzero_apt_exit_requires_reconciliation(monkeypatch):
    _patch_host(monkeypatch)
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: CommandResult(100, "dpkg interrupted"),
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "interrupted_needs_reconciliation"
    assert result.apt_exit_code == 100
    assert "before any retry" in result.error_summary


def test_post_install_version_mismatch_requires_reconciliation(monkeypatch):
    _patch_host(monkeypatch, version="1.0-1")
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: CommandResult(0, "APT completed"),
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "interrupted_needs_reconciliation"
    assert "verification failed" in result.error_summary


def test_installer_rejects_non_upgrade_operations_before_running_apt():
    removal = [{
        "package": "openssl",
        "action": "remove",
        "current_version": "1.0-1",
        "target_version": "",
    }]
    job = _job(
        transaction=removal,
        transaction_digest=_digest(removal),
        requested_packages=REQUESTED,
    )
    runner_calls = []
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: runner_calls.append(args),
    )

    result = installer.execute(
        job,
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "blocked"
    assert "non-upgrade operation" in result.blocked_reasons[0]
    assert runner_calls == []


def test_installer_rejects_expired_claim_lease():
    installer = AptInstaller(simulator=FakeSimulator())
    job = _job(lease_expires_at="2000-01-01T00:00:00+00:00")

    result = installer.execute(
        job,
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )

    assert result.status == "blocked"
    assert "claim lease" in result.blocked_reasons[0]



def test_installer_reports_preflight_running_and_verifying_phases(monkeypatch):
    _patch_host(monkeypatch)
    phases = []
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: CommandResult(0, "APT completed"),
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
        phase_callback=phases.append,
        lease_expires_at_provider=lambda: (
            datetime.now(timezone.utc) + timedelta(seconds=60)
        ).isoformat(),
    )

    assert result.status == "succeeded"
    assert phases == ["preflight", "running", "verifying"]


def test_installer_does_not_start_apt_when_running_phase_is_not_acknowledged(
    monkeypatch,
):
    _patch_host(monkeypatch)
    runner_calls = []

    def phase_callback(phase):
        if phase == "running":
            raise RuntimeError("API did not accept running phase")

    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: runner_calls.append(args),
    )

    with pytest.raises(RuntimeError, match="did not accept running"):
        installer.execute(
            _job(),
            MACHINE_ID,
            server_execution_enabled=True,
            local_execution_enabled=True,
            phase_callback=phase_callback,
        )

    assert runner_calls == []


def test_installer_requires_reconciliation_when_verifying_phase_is_not_acknowledged(
    monkeypatch,
):
    _patch_host(monkeypatch)
    phases = []

    def phase_callback(phase):
        phases.append(phase)
        if phase == "verifying":
            raise RuntimeError("verifying phase API unavailable")

    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: CommandResult(0, "APT completed"),
    )

    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
        phase_callback=phase_callback,
    )

    assert phases == ["preflight", "running", "verifying"]
    assert result.status == "interrupted_needs_reconciliation"
    assert result.dpkg_audit == "clean"
    assert "Could not record verifying phase" in result.error_summary

 
def test_installer_rejects_unknown_execution_policy_before_apt():
    runner_calls = []
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: runner_calls.append(args),
    )
    result = installer.execute(
        _job(policy_version="phase3-unknown-policy"),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )
    assert result.status == "blocked"
    assert "unsupported APT execution policy version" in result.blocked_reasons[0]
    assert runner_calls == []


def test_installer_redacts_url_credentials_from_apt_output(monkeypatch):
    _patch_host(monkeypatch)
    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: CommandResult(
            0,
            "Fetched https://apt-user:top-secret@repo.example/debian package index",
        ),
    )
    result = installer.execute(
        _job(),
        MACHINE_ID,
        server_execution_enabled=True,
        local_execution_enabled=True,
    )
    assert result.status == "succeeded"
    assert "top-secret" not in result.apt_output
    assert "apt-user" not in result.apt_output
    assert "https://[REDACTED]@repo.example" in result.apt_output


def test_expiry_while_waiting_for_running_ack_never_starts_apt(monkeypatch):
    _patch_host(monkeypatch)
    start = datetime.now(timezone.utc)

    class Clock(datetime):
        instant = start

        @classmethod
        def now(cls, tz=None):
            return cls.instant

    job = _job(expires_at=(start + timedelta(seconds=10)).isoformat())
    monkeypatch.setattr(installer_module, "datetime", Clock)

    def advance(phase):
        if phase == "running":
            Clock.instant = start + timedelta(seconds=15)

    installer = AptInstaller(
        simulator=FakeSimulator(),
        install_runner=lambda *args: pytest.fail("APT must not run"),
    )
    result = installer.execute(
        job, MACHINE_ID, server_execution_enabled=True, local_execution_enabled=True,
        phase_callback=advance,
    )
    assert result.status == "failed"
    assert "expired" in result.error_summary
