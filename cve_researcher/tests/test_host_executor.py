from __future__ import annotations

import json
import os
from email.utils import formatdate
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
    _check_supported_host,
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
    architecture: str = "amd64",
    apt_candidate: str = "2.0-1",
    apt_output: str | None = None,
    target_suites: tuple[str, ...] = (),
    held_packages: tuple[str, ...] = (),
    essential_packages: tuple[str, ...] = (),
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture = tmp_path / "apt-get-argv.json"

    dpkg = _executable(
        bin_dir / "dpkg",
        f"""
import re, sys
args = sys.argv[1:]
if args == ["--print-architecture"]:
    print({architecture!r})
elif args == ["--audit"]:
    pass
elif len(args) == 4 and args[0] == "--compare-versions":
    def key(value):
        return tuple(int(part) for part in re.split(r"[^0-9]+", value) if part)
    left, operation, right = args[1:]
    a, b = key(left), key(right)
    ok = {{"lt": a < b, "gt": a > b, "eq": a == b}}[operation]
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
    print(f"ii \\t1.0-1\\t{architecture}")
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
        f"Inst openssl [1.0-1] (2.0-1 Debian:testing [{architecture}])\n"
        f"Conf openssl (2.0-1 Debian:testing [{architecture}])\n"
    )
    lists_dir = tmp_path / "apt-lists"
    index_file = lists_dir / f"deb.debian.org_debian_dists_trixie_main_binary-{architecture}_Packages"
    indexes = [lists_dir / f"{suite}_main_binary-{architecture}_Packages"
               for suite in target_suites] or [index_file]
    target_output = "\n".join(f"{index}|yes|Packages" for index in indexes)
    apt_get = _executable(
        bin_dir / "apt-get",
        f"""
import json
from pathlib import Path
import sys
args = sys.argv[1:]
if args and args[0] == "indextargets":
    print({target_output!r})
else:
    Path({str(capture)!r}).write_text(json.dumps(args), encoding="utf-8")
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
    lists_dir.mkdir()
    index_file.write_text("Package: openssl\nVersion: 2.0-1\n", encoding="utf-8")
    (lists_dir / "deb.debian.org_debian_dists_trixie_InRelease").write_text(
        f"Date: {formatdate(time.time() - 60, usegmt=True)}\n"
        f"Valid-Until: {formatdate(time.time() + 86400, usegmt=True)}\n",
        encoding="utf-8",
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

def _request(architecture="amd64"):
    return {
        "policy_version": "apt-platform-v2",
        "platform": {"os_id": "debian", "os_version": "13",
                     "os_codename": "trixie", "architecture": architecture},
        "asset_key": "machine:" + MACHINE_ID,
        "machine_id": MACHINE_ID,
        "packages": [{
            "package": "openssl",
            "installed_version": "1.0-1",
            "target_version": "2.0-1",
            "finding_keys": ["finding-1"],
        }],
    }


@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
def test_apt_simulator_runs_fixed_read_only_command_and_parses_upgrade(
    tmp_path, architecture
):
    simulator, capture, _ = _fake_host(tmp_path, architecture=architecture)
    result = simulator.simulate(_request(architecture), MACHINE_ID)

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


def _fake_indextargets_command(
    tmp_path: Path,
    *,
    filename: Path | None,
    trusted: str = "yes",
) -> str:
    output_path = tmp_path / f"indextargets-{trusted}-{bool(filename)}.py"
    output = (
        f"print({str(filename)!r} + '|{trusted}|Packages')"
        if filename is not None
        else "pass"
    )
    return _executable(output_path, output)


def _write_release(
    lists: Path,
    *,
    date: float,
    valid_until: float | None = None,
    name: str = "repo_InRelease",
) -> Path:
    fields = [f"Date: {formatdate(date, usegmt=True)}"]
    if valid_until is not None:
        fields.append(f"Valid-Until: {formatdate(valid_until, usegmt=True)}")
    path = lists / name
    path.write_text("\n".join(fields) + "\n", encoding="utf-8")
    return path


def test_apt_lists_must_be_present_and_release_metadata_valid(tmp_path):
    with pytest.raises(ExecutorBlocked, match="unavailable"):
        _check_apt_lists_fresh(tmp_path / "missing", 3600)

    empty = tmp_path / "empty"
    empty.mkdir()
    no_targets = _fake_indextargets_command(tmp_path, filename=None)
    with pytest.raises(ExecutorBlocked, match="no downloaded binary Package indexes"):
        _check_apt_lists_fresh(empty, 3600, apt_get=no_targets)

    lists = tmp_path / "lists"
    lists.mkdir()
    package_index = lists / "repo_main_binary-amd64_Packages"
    package_index.write_text("Package: example\n", encoding="utf-8")
    apt_get = _fake_indextargets_command(tmp_path, filename=package_index)
    now = time.time()
    _write_release(lists, date=now - 7200)

    with pytest.raises(ExecutorBlocked, match="maximum age"):
        _check_apt_lists_fresh(lists, 3600, now=now, apt_get=apt_get)


def test_apt_release_valid_until_overrides_package_index_mtime(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    package_index = lists / "repo_main_binary-amd64_Packages"
    package_index.write_text("Package: example\n", encoding="utf-8")
    now = time.time()
    old_mtime = now - 20 * 86400
    os.utime(package_index, (old_mtime, old_mtime))
    _write_release(
        lists,
        date=now - 2 * 86400,
        valid_until=now + 5 * 86400,
    )
    apt_get = _fake_indextargets_command(tmp_path, filename=package_index)

    _check_apt_lists_fresh(lists, 30 * 86400, now=now, apt_get=apt_get)


def test_apt_release_metadata_rejects_expired_valid_until(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    package_index = lists / "repo_main_binary-amd64_Packages"
    package_index.write_text("Package: example\n", encoding="utf-8")
    now = time.time()
    _write_release(
        lists,
        date=now - 10 * 86400,
        valid_until=now - 60,
    )
    apt_get = _fake_indextargets_command(tmp_path, filename=package_index)

    with pytest.raises(ExecutorBlocked, match="Valid-Until has expired"):
        _check_apt_lists_fresh(lists, 30 * 86400, now=now, apt_get=apt_get)


def test_apt_lists_reject_untrusted_package_indexes(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    package_index = lists / "repo_main_binary-amd64_Packages"
    package_index.write_text("Package: example\n", encoding="utf-8")
    now = time.time()
    _write_release(
        lists,
        date=now - 60,
        valid_until=now + 86400,
    )
    apt_get = _fake_indextargets_command(
        tmp_path, filename=package_index, trusted="no"
    )

    with pytest.raises(ExecutorBlocked, match="not authenticated by a trusted key"):
        _check_apt_lists_fresh(lists, 30 * 86400, now=now, apt_get=apt_get)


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
args = sys.argv[1:]
if args and args[0] == "indextargets":
    print({str(simulator.apt_lists_dir / "deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages")!r} + "|yes|Packages")
    raise SystemExit(0)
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

def test_apt_simulator_rejects_unsupported_architecture_before_apt(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path, architecture="armhf")

    result = simulator.simulate(_request(), MACHINE_ID)

    assert result.result_status == "blocked"
    assert any("amd64 and arm64 only" in reason for reason in result.blocked_reasons)
    assert not capture.exists()


def test_host_executor_rejects_unsupported_host_before_claiming(tmp_path):
    simulator, _, machine_id_path = _fake_host(tmp_path)
    simulator.os_release_path.write_text(
        "\n".join([
            "ID=debian",
            'VERSION_ID="9"',
            "VERSION_CODENAME=stretch",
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
    with pytest.raises(ExecutorBlocked, match="Unsupported APT release"):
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

@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
def test_host_executor_submits_native_simulation_result(tmp_path, architecture):
    simulator, capture, machine_id_path = _fake_host(
        tmp_path, architecture=architecture
    )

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
                    **_request(architecture),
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


def test_executor_config_install_opt_in_must_be_boolean(tmp_path):
    config_path = tmp_path / "executor-install.json"
    config_path.write_text(
        json.dumps({
            "server_url": "https://linktelligence.example",
            "token": "x" * 43,
            "allow_package_installation": "true",
        }),
        encoding="utf-8",
    )
    config_path.chmod(0o600)
    with pytest.raises(ExecutorError, match="JSON boolean"):
        load_config(config_path)

    config_path.write_text(
        json.dumps({
            "server_url": "https://linktelligence.example",
            "token": "x" * 43,
            "allow_package_installation": True,
        }),
        encoding="utf-8",
    )
    config = load_config(config_path)
    assert config.allow_package_installation is True


@pytest.mark.parametrize("distro,version,name", [
    ("debian", "10", "buster"), ("debian", "11", "bullseye"),
    ("debian", "12", "bookworm"), ("debian", "13", "trixie"),
    ("ubuntu", "22.04", "jammy"), ("ubuntu", "24.04", "noble"),
])
@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
def test_release_matrix(tmp_path, distro, version, name, architecture):
    simulator, _, _ = _fake_host(tmp_path, architecture=architecture)
    simulator.os_release_path.write_text(
        f'ID={distro}\nVERSION_ID="{version}"\nVERSION_CODENAME={name}\n'
    )
    request = _request(architecture)
    request["platform"].update(os_id=distro, os_version=version, os_codename=name)
    result = simulator.simulate(request, MACHINE_ID)
    assert result.result_status == "passed", result.blocked_reasons


@pytest.mark.parametrize("release", [
    "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble",
    "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=bookworm",
    "ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID=22.04",
    "ID=ubuntu\nVERSION_ID=24.10",
])
def test_wrong_release_blocked_before_apt(tmp_path, release):
    simulator, capture, _ = _fake_host(tmp_path)
    simulator.os_release_path.write_text(release)
    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == "blocked"
    assert not capture.exists()


@pytest.mark.parametrize("security,age,expected", [
    ("jammy-security", 60, "passed"),
    ("noble-security", 60, "blocked"),
    ("jammy-updates", 60, "blocked"),
    ("jammy-security", 90000, "blocked"),
])
def test_ubuntu_static_base_requires_current_security(tmp_path, security, age, expected):
    simulator, capture, _ = _fake_host(tmp_path, target_suites=("jammy", security))
    simulator.os_release_path.write_text("ID=ubuntu\nVERSION_ID=22.04\nVERSION_CODENAME=jammy")
    request = _request()
    request["platform"].update(os_id="ubuntu", os_version="22.04", os_codename="jammy")
    lists = simulator.apt_lists_dir
    next(lists.glob("*_InRelease")).unlink()
    for suite, seconds in [("jammy", 86400 * 365), (security, age)]:
        path = _write_release(lists, date=time.time() - seconds, name=suite + "_InRelease")
        with path.open("a") as stream:
            stream.write(f"Origin: Ubuntu\nSuite: {suite}\nCodename: {suite.split('-')[0]}\n")
        target = lists / (suite + "_main_binary-amd64_Packages")
        target.touch()
    result = simulator.simulate(request, MACHINE_ID)
    assert result.result_status == expected, result.blocked_reasons
    assert capture.exists() == (expected == "passed")

@pytest.mark.parametrize("expired", [False, True])
def test_debian_base_never_ignores_explicit_expiry(tmp_path, expired):
    simulator, _, _ = _fake_host(tmp_path, target_suites=("trixie", "trixie-security"))
    lists = simulator.apt_lists_dir
    next(lists.glob("*_InRelease")).unlink()
    now = time.time()
    for name, suite, age in [("trixie", "stable", 90000),
                             ("trixie-security", "stable-security", 60)]:
        path = _write_release(lists, date=now - age, name=name + "_InRelease",
                              valid_until=now - 10 if expired and name == "trixie" else None)
        with path.open("a") as stream:
            stream.write(f"Origin: Debian\nSuite: {suite}\nCodename: {name}\n")
        (lists / (name + "_main_binary-amd64_Packages")).touch()
    result = simulator.simulate(_request(), MACHINE_ID)
    assert result.result_status == ("blocked" if expired else "passed"), result.blocked_reasons


def test_legacy_unbound_simulation_is_blocked(tmp_path):
    simulator, capture, _ = _fake_host(tmp_path)
    request = _request()
    request.pop("platform")
    request["policy_version"] = "phase2-apt-simulation-v1"
    result = simulator.simulate(request, MACHINE_ID)
    assert result.result_status == "blocked"
    assert not capture.exists()

@pytest.mark.parametrize("arch", ["amd64", "arm64", "", "amd64\narm64", "armhf"])
def test_dpkg_architecture_uses_only_stdout_under_protect_home(tmp_path, arch):
    simulator, _, machine_id = _fake_host(tmp_path)
    _executable(Path(simulator.paths.dpkg), f"""
import os, sys
assert os.environ["HOME"] == "/"
assert sys.argv[1:] == ["--print-architecture"]
print("dpkg: warning: configuration file inaccessible", file=sys.stderr)
print({arch!r})
""")
    args = (simulator.paths, machine_id, simulator.os_release_path, 10)
    if arch in {"amd64", "arm64"}:
        assert _check_supported_host(*args) == (MACHINE_ID, arch)
    else:
        with pytest.raises(ExecutorBlocked):
            _check_supported_host(*args)


@pytest.mark.parametrize("names", [["openssl"], ["-bad"], ["openssl", "openssl"]])
def test_refresh_is_read_only_and_validates_requested_names(tmp_path, names):
    simulator, capture, mid = _fake_host(tmp_path)

    class API:
        def claim(self, machine_id):
            return {"kind": "apt_refresh", "refresh_id": "11111111-1111-4111-8111-111111111111",
                    "platform": _request()["platform"], "machine_id": machine_id,
                    "executor_mode": "apt_simulation", "execution_enabled": False, "packages": names}

        def submit_refresh(self, rid, payload):
            self.payload = payload

    api = API()
    worker = HostExecutor(ExecutorConfig("http://127.0.0.1:8000", "x" * 43),
                          simulator=simulator, api=api, machine_id_path=mid)
    assert worker.run_once()
    assert not capture.exists()
    if names == ["openssl"]:
        assert api.payload["packages"]["openssl"] == {"installed_version": "1.0-1", "candidate_version": "2.0-1"}
    else:
        assert api.payload["error"] == "policy_query"


def test_refresh_policy_reads_540_packages_and_stops_on_failed_batch(monkeypatch):
    from cve_researcher import host_executor as worker
    names = [f"pkg{i:03}" for i in range(540)]
    batches = []

    def read(executable, args, **kwargs):
        assert executable == CommandPaths().apt_cache
        assert kwargs["stdout_only"]
        batch = args[args.index("policy") + 1:]
        batches.append(len(batch))
        if fail and len(batches) == 2:
            raise worker.ExecutorCommandError("failed")
        text = "".join(f"{n}:\n  Installed: 1\n  Candidate: 2\n" for n in batch)
        return worker.CommandResult(0, text)

    monkeypatch.setattr(worker, "_run_command", read)
    fail = False
    result = worker._read_known_packages(CommandPaths(), names, 300)
    assert batches == [128, 128, 128, 128, 28]
    assert len(result) == 540 and result["pkg539"]["candidate_version"] == "2"
    fail = True
    batches.clear()
    with pytest.raises(worker.ExecutorCommandError):
        worker._read_known_packages(CommandPaths(), names, 300)
    assert batches == [128, 128]
