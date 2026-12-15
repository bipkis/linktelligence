from __future__ import annotations

import json
import sqlite3
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gnn_prototype"))
import server  # noqa: E402

from linktelligence_platform.execution_jobs import (
    ExecutionJobError,
    cancel_execution_job,
    claim_execution_job,
    create_execution_job,
    get_execution_job,
    heartbeat_execution_job,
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


def _prepare_native_decision(
    tmp_path, monkeypatch, *, decision: str = "approved", return_executor_token: bool = False
):
    db = tmp_path / "execution-jobs.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    monkeypatch.setenv("REMEDIATION_ADMIN_PRINCIPAL", "execution-test-admin")
    monkeypatch.setenv("REMEDIATION_EXECUTION_MODE", "control_plane")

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
    result = (db, asset_key, plan, approval_result["approval"])
    return (*result, enrollment["token"]) if return_executor_token else result


def test_v5_migration_creates_execution_tables_without_changing_legacy_schema(tmp_path, monkeypatch):
    db = tmp_path / "schema-v5.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))

    with _connect() as conn:
        versions = [
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
        ]
        assert versions == [1, 2, 3, 4, 5, 6]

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
    assert job["requested_packages"] == [{
        "package": "openssl",
        "installed_version": "3.0.14-1",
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



def _api_admin_headers():
    return {"X-API-Key": "execution-api-test-admin"}


def test_execution_job_admin_api_create_list_detail_cancel_and_auth(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    _, asset_key, plan, approval = _prepare_native_decision(tmp_path, monkeypatch)

    with TestClient(server.app) as client:
        path = (
            "/api/v1/platform/remediation/approvals/"
            f"{approval['approval_id']}/execution-jobs"
        )
        assert client.post(
            path,
            json={"idempotency_key": "api-execution-create-0001"},
        ).status_code == 401

        created = client.post(
            path,
            headers=_api_admin_headers(),
            json={
                "idempotency_key": "api-execution-create-0001",
                "comment": "Reviewed in integration test",
            },
        )
        assert created.status_code == 201, created.text
        payload = created.json()
        assert payload["execution_enabled"] is False
        assert payload["job"]["status"] == "queued"
        execution_id = payload["job"]["execution_id"]
        assert payload["job"]["asset_key"] == asset_key
        assert payload["job"]["plan_id"] == plan["plan_id"]

        replay = client.post(
            path,
            headers=_api_admin_headers(),
            json={"idempotency_key": "api-execution-create-0001"},
        )
        assert replay.status_code == 201
        assert replay.json()["job"]["execution_id"] == execution_id

        listed = client.get(
            "/api/v1/platform/remediation/execution-jobs",
            headers=_api_admin_headers(),
            params={"asset_key": asset_key},
        )
        assert listed.status_code == 200
        assert listed.json()["count"] == 1

        detail = client.get(
            f"/api/v1/platform/remediation/execution-jobs/{execution_id}",
            headers=_api_admin_headers(),
        )
        assert detail.status_code == 200
        assert detail.json()["job"]["status"] == "queued"
        assert detail.json()["execution_enabled"] is False

        cancelled = client.post(
            f"/api/v1/platform/remediation/execution-jobs/{execution_id}/cancel",
            headers=_api_admin_headers(),
        )
        assert cancelled.status_code == 200
        assert cancelled.json()["job"]["status"] == "cancelled"


def test_execution_job_admin_api_is_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTION_MODE", "disabled")

    with TestClient(server.app) as client:
        response = client.post(
            f"/api/v1/platform/remediation/approvals/{approval['approval_id']}/execution-jobs",
            headers=_api_admin_headers(),
            json={"idempotency_key": "api-execution-disabled-0001"},
        )
    assert response.status_code == 503
    assert "disabled" in response.json()["detail"].lower()


def test_executor_execution_claim_and_heartbeat_are_host_bound_and_idempotent(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    _, asset_key, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "api-execution-claim-create-0001",
        "execution-test-admin",
    )
    claim_id = str(uuid.uuid4())
    claim_path = "/api/v1/executor/execution-jobs/claim"
    executor_headers = {"X-Executor-Token": token}
    claim_body = {
        "machine_id": "execution-test-machine-id",
        "claim_id": claim_id,
        "worker_version": "test-executor/0.1",
    }

    with TestClient(server.app) as client:
        wrong_host = client.post(
            claim_path,
            headers=executor_headers,
            json={**claim_body, "machine_id": "another-machine"},
        )
        assert wrong_host.status_code == 403

        claimed = client.post(claim_path, headers=executor_headers, json=claim_body)
        assert claimed.status_code == 200, claimed.text
        payload = claimed.json()
        assert payload["execution_enabled"] is False
        assert payload["job"]["execution_id"] == job["execution_id"]
        assert payload["job"]["status"] == "claimed"
        assert payload["job"]["claim_id"] == claim_id
        assert payload["job"]["worker_version"] == "test-executor/0.1"
        assert payload["job"]["asset_key"] == asset_key

        replay = client.post(claim_path, headers=executor_headers, json=claim_body)
        assert replay.status_code == 200
        assert replay.json()["job"]["execution_id"] == job["execution_id"]
        assert replay.json()["job"]["claim_id"] == claim_id

        second_worker = client.post(
            claim_path,
            headers=executor_headers,
            json={**claim_body, "claim_id": str(uuid.uuid4())},
        )
        assert second_worker.status_code == 200
        assert second_worker.json()["job"] is None

        heartbeat_path = (
            f"/api/v1/executor/execution-jobs/{job['execution_id']}/heartbeat"
        )
        wrong_claim = client.post(
            heartbeat_path,
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": str(uuid.uuid4()),
            },
        )
        assert wrong_claim.status_code == 403

        heartbeat = client.post(
            heartbeat_path,
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
            },
        )
        assert heartbeat.status_code == 200, heartbeat.text
        assert heartbeat.json()["job"]["status"] == "claimed"
        assert heartbeat.json()["execution_enabled"] is False
        assert heartbeat.json()["job"]["lease_expires_at"]


def test_execution_claim_lease_expiry_requires_reconciliation(tmp_path, monkeypatch):
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-lease-create-0001",
        "execution-test-admin",
    )
    enrollment = authenticate_executor(token)
    assert enrollment is not None

    claimed = claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        str(uuid.uuid4()),
        "test-executor/0.1",
    )
    assert claimed is not None
    with _connect() as conn:
        conn.execute(
            "UPDATE remediation_execution_jobs SET lease_expires_at=? WHERE execution_id=?",
            ("2000-01-01T00:00:00+00:00", job["execution_id"]),
        )
        conn.commit()

    with pytest.raises(ExecutionJobError, match="lease expired"):
        heartbeat_execution_job(
            enrollment,
            job["execution_id"],
            "execution-test-machine-id",
            claimed["claim_id"],
        )
    stored = get_execution_job(job["execution_id"])
    assert stored["status"] == "interrupted_needs_reconciliation"
