from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from cve_researcher.host_executor import (
    AptSimulator,
    CommandPaths,
    ExecutorBlocked,
    ExecutorConfig,
    ExecutorError,
    HostExecutor,
    _acquire_package_manager_read_locks,
    _check_apt_lists_fresh,
    _release_package_manager_read_locks,
    load_config,
    parse_apt_simulation,
)


MACHINE_ID = "a" * 32


def _executable(path: Path, source: str) -> str:
    path.write_text(f"#!{sys.executable}\n" + source, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def _fake_host(
    tmp_path: Path,
    *,
    apt_candidate: str = "2.0-1",
    apt_output: str | None = None,
    held_packages: tuple[str, ...] = (),
    essential_packages: tuple[str, ...] = (),
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture = tmp_path / "apt-get-argv.json"

    dpkg = _executable(
        bin_dir / "dpkg",
        """
import re, sys
args = sys.argv[1:]
if args == ["--print-architecture"]:
    print("amd64")
elif args == ["--audit"]:
    pass
elif len(args) == 4 and args[0] == "--compare-versions":
    def key(value):
        return tuple(int(part) for part in re.split(r"[^0-9]+", value) if part)
    left, operation, right = args[1:]
    a, b = key(left), key(right)
    ok = {"lt": a < b, "gt": a > b, "eq": a == b}[operation]
    raise SystemExit(0 if ok else 1)
else:
    raise SystemExit(2)
""",
    )
    dpkg_query = _executable(
        bin_dir / "dpkg-query",
        f"""
import sys
args = sys.argv[1:]
package = args[-1]
if any("Essential" in value for value in args):
    print("yes" if package in {list(essential_packages)!r} else "no")
else:
    print("ii \\t1.0-1\\tamd64")
""",
    )
    apt_cache = _executable(
        bin_dir / "apt-cache",
        f"""
print("openssl:")
print("  Installed: 1.0-1")
print("  Candidate: {apt_candidate}")
print("  Version table:")
""",
    )
    held_output = "\n".join(held_packages)
    apt_mark = _executable(
        bin_dir / "apt-mark",
        f"print({held_output!r})" if held_packages else "pass\n",
    )
    output = apt_output or (
        "Inst openssl [1.0-1] (2.0-1 Debian:testing [amd64])\n"
        "Conf openssl (2.0-1 Debian:testing [amd64])\n"
    )
    apt_get = _executable(
        bin_dir / "apt-get",
        f"""
import json
from pathlib import Path
import sys
Path({str(capture)!r}).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
print({output!r}, end="")
""",
    )

    machine_id_path = tmp_path / "machine-id"
    machine_id_path.write_text(MACHINE_ID + "\n", encoding="ascii")
    os_release_path = tmp_path / "os-release"
    os_release_path.write_text(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n',
        encoding="utf-8",
    )
    lists_dir = tmp_path / "apt-lists"
    lists_dir.mkdir()
    (lists_dir / "deb.debian.org_debian_dists_trixie_InRelease").write_text(
        "fake index metadata", encoding="utf-8"
    )
    lock_dir = tmp_path / "package-manager-locks"
    lock_dir.mkdir()
    lock_paths = []
    for name in (
        "dpkg-lock-frontend",
        "dpkg-lock",
        "apt-lists-lock",
    ):
        lock_path = lock_dir / name
        lock_path.write_text("", encoding="ascii")
        lock_paths.append(lock_path)
    paths = CommandPaths(
        dpkg=dpkg,
        dpkg_query=dpkg_query,
        apt_cache=apt_cache,
        apt_mark=apt_mark,
        apt_get=apt_get,
    )
    simulator = AptSimulator(
        paths=paths,
        machine_id_path=machine_id_path,
        os_release_path=os_release_path,
        apt_lists_dir=lists_dir,
        command_timeout_seconds=30,
        apt_list_max_age_seconds=86400,
        package_manager_lock_paths=lock_paths,
    )
    return simulator, capture, machine_id_path

def _request():
    return {
        "asset_key": "machine:" + MACHINE_ID,
        "machine_id": MACHINE_ID,
        "packages": [{
            "package": "openssl",
            "installed_version": "1.0-1",
            "target_version": "2.0-1",
            "finding_keys": ["finding-1"],
        }],
    }


def test_apt_simulator_runs_fixed_read_only_command_and_parses_upgrade(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path)
    result = simulator.simulate(_request(), MACHINE_ID)

    assert result.result_status == "passed"
    assert result.blocked_reasons == []
    assert result.transaction == [{
        "package": "openssl",
        "action": "upgrade",
        "current_version": "1.0-1",
        "target_version": "2.0-1",
    }]

    argv = json.loads(capture.read_text(encoding="utf-8"))
    assert argv[:3] == ["-s", "--only-upgrade", "--no-remove"]
    assert "--no-install-recommends" in argv
    assert "-V" in argv
    assert "install" in argv
    assert "openssl=2.0-1" in argv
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
    assert forbidden.isdisjoint(argv)


def test_apt_simulator_blocks_when_candidate_changed(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path, apt_candidate="2.1-1")
    result = simulator.simulate(_request(), MACHINE_ID)

    assert result.result_status == "blocked"
    assert any("APT candidate changed" in reason for reason in result.blocked_reasons)
    assert not capture.exists()


@pytest.mark.parametrize(
    ("output", "expected_actions"),
    [
        (
            "Inst openssl [1.0-1] (2.0-1 Debian:stable [amd64])\n",
            ["upgrade"],
        ),
        (
            "Inst new-helper (1.0-1 Debian:stable [amd64])\n",
            ["install"],
        ),
        (
            "Remv openssl [1.0-1]\n",
            ["remove"],
        ),
        (
            "Inst openssl [2.0-1] (1.0-1 Debian:stable [amd64])\n",
            ["downgrade"],
        ),
    ],
)
def test_parser_classifies_apt_operations_fail_closed(tmp_path, output, expected_actions):
    simulator, _, _ = _fake_host(tmp_path)
    transaction, reasons = parse_apt_simulation(
        output,
        architecture="amd64",
        dpkg=simulator.paths.dpkg,
    )
    assert [row["action"] for row in transaction] == expected_actions
    if expected_actions != ["upgrade"]:
        assert reasons


def test_apt_lists_must_be_present_and_fresh(tmp_path):
    with pytest.raises(ExecutorBlocked, match="unavailable"):
        _check_apt_lists_fresh(tmp_path / "missing", 3600)

    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ExecutorBlocked, match="empty"):
        _check_apt_lists_fresh(empty, 3600)

    lists = tmp_path / "lists"
    lists.mkdir()
    stale = lists / "old_InRelease"
    stale.write_text("stale", encoding="utf-8")
    old_time = time.time() - 7200
    os.utime(stale, (old_time, old_time))
    with pytest.raises(ExecutorBlocked, match="stale"):
        _check_apt_lists_fresh(lists, 3600)


def test_apt_simulator_rejects_wrong_machine_id(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path)
    result = simulator.simulate(_request(), "b" * 32)
    assert result.result_status == "blocked"
    assert any("machine-id" in reason for reason in result.blocked_reasons)
    assert not capture.exists()


def test_executor_config_requires_private_file_and_tls_for_remote_hosts(tmp_path):
    config_path = tmp_path / "executor.json"
    config_path.write_text(
        json.dumps({
            "server_url": "https://linktelligence.example",
            "token": "x" * 43,
        }),
        encoding="utf-8",
    )
    config_path.chmod(0o644)
    with pytest.raises(ExecutorError, match="0600"):
        load_config(config_path)

    config_path.chmod(0o600)
    config_path.write_text(
        json.dumps({
            "server_url": "http://192.0.2.10:8000",
            "token": "x" * 43,
        }),
        encoding="utf-8",
    )
    with pytest.raises(ExecutorError, match="loopback"):
        load_config(config_path)


def test_host_executor_refuses_mock_or_execution_enabled_jobs(tmp_path):
    simulator, _, machine_id_path = _fake_host(tmp_path)

    class FakeAPI:
        def claim(self, machine_id):
            return {
                "simulation_id": "11111111-1111-4111-8111-111111111111",
                "machine_id": machine_id,
                "executor_mode": "mock",
                "execution_enabled": False,
                "plan_digest": "a" * 64,
                "request": _request(),
            }

        def submit(self, simulation_id, payload):
            raise AssertionError("A mock job must not be submitted by the native APT worker")

    config = ExecutorConfig(
        server_url="http://127.0.0.1:8000",
        token="x" * 43,
    )
    worker = HostExecutor(
        config,
        simulator=simulator,
        api=FakeAPI(),
        machine_id_path=machine_id_path,
    )
    from cve_researcher.host_executor import ExecutorAPIError

    with pytest.raises(ExecutorAPIError, match="not apt_simulation"):
        worker.run_once()

def test_apt_simulator_blocks_essential_package_changes(tmp_path):
    simulator, _, _ = _fake_host(tmp_path, essential_packages=("openssl",))
    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == "blocked"
    assert any("Essential package openssl" in reason for reason in result.blocked_reasons)


def test_apt_simulator_blocks_held_dependency_upgrade(tmp_path):
    output = (
        "Inst openssl [1.0-1] (2.0-1 Debian:testing [amd64])\n"
        "Inst curl [1.0-1] (2.0-1 Debian:testing [amd64])\n"
    )
    simulator, _, _ = _fake_host(
        tmp_path,
        apt_output=output,
        held_packages=("curl",),
    )
    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == "blocked"
    assert any("held package curl" in reason for reason in result.blocked_reasons)

def test_apt_simulator_refuses_to_run_while_package_manager_lock_is_held(tmp_path):
    lock_path = tmp_path / "dpkg-lock"
    lock_path.write_text("", encoding="ascii")
    lock_process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, os, sys; "
                "fd=os.open(sys.argv[1], os.O_RDWR); "
                "fcntl.lockf(fd, fcntl.LOCK_EX); "
                "print('locked', flush=True); "
                "sys.stdin.readline(); os.close(fd)"
            ),
            str(lock_path),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert lock_process.stdout is not None
        assert lock_process.stdout.readline().strip() == "locked"
        with pytest.raises(ExecutorBlocked, match="Another APT/DPKG operation"):
            _acquire_package_manager_read_locks([lock_path])
    finally:
        if lock_process.stdin is not None:
            lock_process.stdin.write("stop\n")
            lock_process.stdin.flush()
        lock_process.wait(timeout=5)


def test_apt_simulator_holds_package_manager_read_locks_during_command(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path)
    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == "passed"
    assert capture.exists()

def test_apt_simulation_keeps_shared_lock_while_apt_runs(tmp_path):
    simulator, _, _ = _fake_host(tmp_path)
    lock_path = simulator.package_manager_lock_paths[0]
    apt_get = _executable(
        tmp_path / "apt-get-check-lock",
        f"""
import fcntl, os, sys
fd = os.open({str(lock_path)!r}, os.O_RDWR)
try:
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("Inst openssl [1.0-1] (2.0-1 Debian:testing [amd64])")
    print("Conf openssl (2.0-1 Debian:testing [amd64])")
else:
    print("worker did not hold the package-manager lock")
    raise SystemExit(99)
""",
    )
    simulator.paths = CommandPaths(
        dpkg=simulator.paths.dpkg,
        dpkg_query=simulator.paths.dpkg_query,
        apt_cache=simulator.paths.apt_cache,
        apt_mark=simulator.paths.apt_mark,
        apt_get=apt_get,
    )

    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == "passed"
    assert result.transaction[0]["package"] == "openssl"

def test_host_executor_rejects_unsupported_host_before_claiming(tmp_path):
    simulator, _, machine_id_path = _fake_host(tmp_path)
    simulator.os_release_path.write_text(
        "\n".join([
            "ID=debian",
            'VERSION_ID="12"',
            "VERSION_CODENAME=bookworm",
        ]) + "\n",
        encoding="utf-8",
    )

    class FakeAPI:
        claim_called = False

        def claim(self, machine_id):
            self.claim_called = True
            return None

    api = FakeAPI()
    worker = HostExecutor(
        ExecutorConfig(
            server_url="http://127.0.0.1:8000",
            token="x" * 43,
        ),
        simulator=simulator,
        api=api,
        machine_id_path=machine_id_path,
    )
    with pytest.raises(ExecutorBlocked, match="Debian 13 only"):
        worker.run_once()
    assert api.claim_called is False


def test_parser_caps_transaction_entries(tmp_path):
    simulator, _, _ = _fake_host(tmp_path)
    output = "".join(
        f"Inst pkg{index} [1.0-1] (2.0-1 Debian:testing [amd64])\n"
        for index in range(101)
    )
    transaction, reasons = parse_apt_simulation(
        output,
        architecture="amd64",
        dpkg=simulator.paths.dpkg,
    )
    assert len(transaction) == 100
    assert any("100-entry simulation limit" in reason for reason in reasons)


def test_executor_rejects_command_timeout_beyond_job_ttl_budget(tmp_path):
    config_path = tmp_path / "executor.json"
    config_path.write_text(
        json.dumps({
            "server_url": "https://linktelligence.example",
            "token": "x" * 43,
            "command_timeout_seconds": 901,
        }),
        encoding="utf-8",
    )
    config_path.chmod(0o600)
    with pytest.raises(ExecutorError, match="between 10 and 900"):
        load_config(config_path)

def test_host_executor_submits_native_simulation_result(tmp_path):
    simulator, capture, machine_id_path = _fake_host(tmp_path)

    class FakeAPI:
        submitted = None

        def claim(self, machine_id):
            return {
                "job_id": "11111111-1111-4111-8111-111111111111",
                "simulation_id": "11111111-1111-4111-8111-111111111111",
                "asset_key": _request()["asset_key"],
                "machine_id": machine_id,
                "simulation_mode": "mock",
                "executor_mode": "apt_simulation",
                "execution_enabled": False,
                "plan_digest": "a" * 64,
                "status": "running",
                "request": {
                    **_request(),
                    "executor_mode": "apt_simulation",
                },
            }

        def submit(self, simulation_id, payload):
            self.submitted = (simulation_id, payload)
            return {"status": payload["result_status"]}

    api = FakeAPI()
    worker = HostExecutor(
        ExecutorConfig(
            server_url="http://127.0.0.1:8000",
            token="x" * 43,
        ),
        simulator=simulator,
        api=api,
        machine_id_path=machine_id_path,
    )

    assert worker.run_once() is True
    assert capture.exists()
    assert api.submitted is not None
    simulation_id, payload = api.submitted
    assert simulation_id == "11111111-1111-4111-8111-111111111111"
    assert payload["executor_mode"] == "apt_simulation"
    assert payload["result_status"] == "passed"
    assert payload["transaction"] == [{
        "package": "openssl",
        "action": "upgrade",
        "current_version": "1.0-1",
        "target_version": "2.0-1",
    }]
