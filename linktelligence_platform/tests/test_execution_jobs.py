from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from linktelligence_platform.execution_jobs import (
    ExecutionJobError,
    cancel_execution_job,
    create_execution_job,
    get_execution_job,
    list_execution_jobs,
    transition_execution_job,
)
from linktelligence_platform.execution_models import ExecutionPackage
from linktelligence_platform.remediation import create_draft_plan
from linktelligence_platform.remediation_jobs import (
    approve_simulation,
    authenticate_executor,
    claim_simulation,
    create_simulation,
    enroll_executor,
    reject_simulation,
    submit_simulation_result,
)
from linktelligence_platform.storage import (
    _connect,
    list_findings_page,
    record_agent_report,
    utc_now,
)


def _prepare_native_decision(tmp_path, monkeypatch, *, decision: str = "approved"):
    db = tmp_path / "execution-jobs.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    monkeypatch.setenv("REMEDIATION_ADMIN_PRINCIPAL", "execution-test-admin")

    asset_key = record_agent_report(
        f"execution-host-{decision}",
        {
            "hostname": "execution-test-host",
            "machine_id": "execution-test-machine-id",
            "ip_addresses": ["192.0.2.90"],
            "os_name": "Debian GNU/Linux",
            "os_version": "13",
            "os_id": "debian",
            "os_codename": "trixie",
            "architecture": "amd64",
            "apt_policy": {
                "status": "checked",
                "source": "apt-cache",
                "checked_at": utc_now(),
                "architecture": "amd64",
                "packages": {
                    "openssl": {
                        "installed_version": "3.0.14-1",
                        "candidate_version": "3.0.16-1",
                        "status": "candidate_available",
                    }
                },
            },
            "findings": [{
                "vulnerability_id": "CVE-2025-1111",
                "severity": "Critical",
                "package": "openssl",
                "package_type": "deb",
                "purl": "pkg:deb/debian/openssl@3.0.14-1?arch=amd64",
                "installed_version": "3.0.14-1",
                "fixed_versions": ["3.0.15-1"],
                "fix_state": "fixed",
            }],
        },
    )
    findings, total = list_findings_page(
        asset_key=asset_key,
        source="grype",
        status="open",
        limit=10,
    )
    assert total == 1
    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    assert plan["items"][0]["proposed_operation"] == "apt_package_upgrade"

    enrollment = enroll_executor(asset_key)
    authenticated = authenticate_executor(enrollment["token"])
    assert authenticated is not None

    simulation = create_simulation(plan["plan_id"], "execution-sim-key-0001")
    claimed = claim_simulation(authenticated, "execution-test-machine-id")
    assert claimed is not None

    submitted = submit_simulation_result(
        authenticated,
        simulation["simulation_id"],
        {
            "machine_id": "execution-test-machine-id",
            "plan_digest": claimed["plan_digest"],
            "executor_mode": "apt_simulation",
            "result_status": "passed",
            "blocked_reasons": [],
            "transaction": [{
                "package": "openssl",
                "action": "upgrade",
                "current_version": "3.0.14-1",
                "target_version": "3.0.16-1",
            }],
        },
    )
    assert submitted["status"] == "passed"

    decision_fn = approve_simulation if decision == "approved" else reject_simulation
    approval_result = decision_fn(
        simulation["simulation_id"],
        f"execution-approval-{decision}-0001",
        "execution-test-admin",
        "Reviewed test transaction",
    )
    return db, asset_key, plan, approval_result["approval"]


def test_v5_migration_creates_execution_tables_without_changing_legacy_schema(tmp_path, monkeypatch):
    db = tmp_path / "schema-v5.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    with _connect() as conn:
        versions = [
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
        ]
        assert versions == [1, 2, 3, 4, 5]

        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "remediation_execution_authorizations" in tables
        assert "remediation_execution_jobs" in tables
        assert "remediation_executions" in tables
        assert "remediation_native_approvals" in tables

        legacy_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(remediation_executions)")
        }
        assert "execution_enabled" in legacy_columns
        legacy_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='remediation_executions'"
        ).fetchone()["sql"]
        assert "execution_enabled=0" in legacy_sql
        assert "status='not_enabled'" in legacy_sql


def test_execution_job_requires_approved_native_simulation(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(
        tmp_path, monkeypatch, decision="rejected"
    )

    with pytest.raises(ExecutionJobError, match="Only an approved native simulation"):
        create_execution_job(
            approval["approval_id"],
            "execution-create-key-0001",
            "execution-test-admin",
        )


def test_create_execution_job_is_host_bound_immutable_and_idempotent(tmp_path, monkeypatch):
    db, asset_key, plan, approval = _prepare_native_decision(tmp_path, monkeypatch)

    job = create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
        "Approved for controlled execution",
    )
    assert job["status"] == "queued"
    assert job["asset_key"] == asset_key
    assert job["plan_id"] == plan["plan_id"]
    assert job["machine_id"] == "execution-test-machine-id"
    assert job["plan_digest"] == approval["plan_digest"]
    assert job["transaction_digest"] == approval["transaction_digest"]
    assert job["transaction"] == [{
        "package": "openssl",
        "action": "upgrade",
        "current_version": "3.0.14-1",
        "target_version": "3.0.16-1",
    }]

    replay = create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
    )
    assert replay["execution_id"] == job["execution_id"]

    assert len(list_execution_jobs(asset_key=asset_key)) == 1
    assert get_execution_job(job["execution_id"])["status"] == "queued"

    with _connect() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="execution authorizations are immutable"):
            conn.execute(
                "UPDATE remediation_execution_authorizations "
                "SET actor_id='tampered' WHERE authorization_id=?",
                (job["authorization_id"],),
            )
        conn.rollback()

        with pytest.raises(sqlite3.IntegrityError, match="execution job snapshots are immutable"):
            conn.execute(
                "UPDATE remediation_execution_jobs SET request_json='{}' WHERE execution_id=?",
                (job["execution_id"],),
            )
        conn.rollback()


def test_execution_job_rejects_reused_approval_with_new_idempotency_key(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
    )

    with pytest.raises(ExecutionJobError, match="already has an execution authorization"):
        create_execution_job(
            approval["approval_id"],
            "execution-create-key-0002",
            "execution-test-admin",
        )


def test_execution_job_state_machine_and_write_once_result(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    job = create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
    )

    with pytest.raises(ExecutionJobError, match="Invalid execution job transition"):
        transition_execution_job(
            job["execution_id"],
            "running",
            actor_type="executor",
            actor_id="executor-1",
        )

    for current, next_status in (
        ("queued", "claimed"),
        ("claimed", "preflight"),
        ("preflight", "running"),
        ("running", "verifying"),
    ):
        job = transition_execution_job(
            job["execution_id"],
            next_status,
            actor_type="executor",
            actor_id="executor-1",
            expected_status=current,
        )

    final_result = {
        "packages": [{
            "package": "openssl",
            "actual_version": "3.0.16-1",
            "status": "updated",
        }],
        "dpkg_audit": "clean",
    }
    job = transition_execution_job(
        job["execution_id"],
        "succeeded",
        actor_type="executor",
        actor_id="executor-1",
        expected_status="verifying",
        result=final_result,
    )
    assert job["status"] == "succeeded"
    assert job["result"] == final_result
    assert job["result_digest"]

    with pytest.raises(ExecutionJobError, match="Invalid execution job transition"):
        transition_execution_job(
            job["execution_id"],
            "running",
            actor_type="executor",
            actor_id="executor-1",
        )

    with _connect() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="execution job result is immutable"):
            conn.execute(
                "UPDATE remediation_execution_jobs SET result_json='{}' WHERE execution_id=?",
                (job["execution_id"],),
            )
        conn.rollback()


def test_interrupted_execution_requires_explicit_reconciliation(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    job = create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
    )
    for current, next_status in (
        ("queued", "claimed"),
        ("claimed", "preflight"),
        ("preflight", "running"),
    ):
        job = transition_execution_job(
            job["execution_id"],
            next_status,
            actor_type="executor",
            actor_id="executor-1",
            expected_status=current,
        )

    job = transition_execution_job(
        job["execution_id"],
        "interrupted_needs_reconciliation",
        actor_type="system",
        actor_id="lease-monitor",
        expected_status="running",
        error_summary="Executor heartbeat expired during package operation",
    )
    assert job["status"] == "interrupted_needs_reconciliation"

    with pytest.raises(ExecutionJobError, match="require an explicit reconciliation"):
        transition_execution_job(
            job["execution_id"],
            "succeeded",
            actor_type="executor",
            actor_id="executor-1",
        )

    job = transition_execution_job(
        job["execution_id"],
        "succeeded",
        actor_type="admin",
        actor_id="execution-test-admin",
        reconciliation=True,
        result={"reconciled": True, "dpkg_audit": "clean"},
    )
    assert job["status"] == "succeeded"
    assert job["result"]["reconciled"] is True


def test_only_queued_execution_jobs_can_be_cancelled(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    job = create_execution_job(
        approval["approval_id"],
        "execution-create-key-0001",
        "execution-test-admin",
    )
    cancelled = cancel_execution_job(
        job["execution_id"],
        actor_id="execution-test-admin",
    )
    assert cancelled["status"] == "cancelled"

    with pytest.raises(ExecutionJobError, match="state changed"):
        cancel_execution_job(
            job["execution_id"],
            actor_id="execution-test-admin",
        )


def test_execution_package_rejects_non_upgrade_operations():
    with pytest.raises(ValidationError):
        ExecutionPackage(
            package="openssl",
            action="install",
            current_version="",
            target_version="3.0.16-1",
        )
