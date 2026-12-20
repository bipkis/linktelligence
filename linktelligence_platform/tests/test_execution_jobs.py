from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from linktelligence_platform.api import executor_router, router

import linktelligence_platform.execution_jobs as execution_jobs_module

from linktelligence_platform.execution_jobs import (
    ExecutionJobError,
    advance_execution_job,
    cancel_execution_job,
    claim_execution_job,
    create_execution_job,
    get_execution_job,
    heartbeat_execution_job,
    list_execution_jobs,
    submit_execution_job_result,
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


# Exercise the production routers without loading the unrelated GNN model.
app = FastAPI()
app.include_router(router)
app.include_router(executor_router)


def _prepare_native_decision(
    tmp_path, monkeypatch, *, decision: str = "approved", return_executor_token: bool = False,
    machine_id: str = "execution-test-machine-id",
    release=("debian", "13", "trixie"),
):
    db = tmp_path / "execution-jobs.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    monkeypatch.setenv("REMEDIATION_ADMIN_PRINCIPAL", "execution-test-admin")
    monkeypatch.setenv("REMEDIATION_EXECUTION_MODE", "control_plane")
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "false")

    asset_key = record_agent_report(
        f"execution-host-{decision}",
        {
            "hostname": "execution-test-host",
            "machine_id": machine_id,
            "ip_addresses": ["192.0.2.90"],
            "os_name": release[0],
            "os_version": release[1],
            "os_id": release[0],
            "os_codename": release[2],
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
                "purl": f"pkg:deb/{release[0]}/openssl@3.0.14-1?arch=amd64",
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
    claimed = claim_simulation(authenticated, machine_id)
    assert claimed is not None

    submitted = submit_simulation_result(
        authenticated,
        simulation["simulation_id"],
        {
            "machine_id": machine_id,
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
        assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9]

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
        assert "apt_refreshes" in tables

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


def test_database_allows_prestart_expiry_but_rejects_claimed_cancellation(
    tmp_path, monkeypatch
):
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-db-transition-guard-0001",
        "execution-test-admin",
    )
    enrollment = authenticate_executor(token)
    assert enrollment is not None

    claim = claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        str(uuid.uuid4()),
        "test-executor/0.1",
    )
    assert claim is not None

    with pytest.raises(sqlite3.IntegrityError, match="invalid execution job state transition"):
        with _connect() as conn:
            conn.execute(
                "UPDATE remediation_execution_jobs SET status='cancelled' WHERE execution_id=?",
                (job["execution_id"],),
            )
    with _connect() as conn:
        conn.execute(
            "UPDATE remediation_execution_jobs SET status='expired', finished_at=?, "
            "result_json=?, result_digest=? WHERE execution_id=?",
            (
                utc_now(),
                json.dumps({"status": "expired", "package_transaction_started": False}),
                "f" * 64,
                job["execution_id"],
            ),
        )
        conn.commit()
    assert get_execution_job(job["execution_id"])["status"] == "expired"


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

    with TestClient(app) as client:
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
        for approval_filter, count in [(approval["approval_id"], 1), ("unrelated", 0)]:
            filtered = client.get(
                "/api/v1/platform/remediation/execution-jobs",
                headers=_api_admin_headers(),
                params={"asset_key": asset_key, "approval_id": approval_filter},
            )
            assert filtered.json()["count"] == count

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

    with TestClient(app) as client:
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

    with TestClient(app) as client:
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


def test_execution_claim_lease_expiry_before_package_start_expires_safely(tmp_path, monkeypatch):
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

    with pytest.raises(ExecutionJobError, match="expired before package changes began"):
        heartbeat_execution_job(
            enrollment,
            job["execution_id"],
            "execution-test-machine-id",
            claimed["claim_id"],
        )
    stored = get_execution_job(job["execution_id"])
    assert stored["status"] == "expired"
    assert stored["result"]["package_transaction_started"] is False



def test_execution_worker_api_requires_server_gate_and_accepts_verified_result(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    _, asset_key, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-worker-create-0001",
        "execution-test-admin",
    )
    claim_id = str(uuid.uuid4())
    executor_headers = {"X-Executor-Token": token}
    claim_path = "/api/v1/executor/execution-jobs/claim"
    claim_body = {
        "machine_id": "execution-test-machine-id",
        "claim_id": claim_id,
        "worker_version": "test-execution-worker/0.1",
        "execution_requested": True,
    }

    monkeypatch.delenv("REMEDIATION_APT_INSTALL_ENABLED", raising=False)
    with TestClient(app) as client:
        disabled = client.post(claim_path, headers=executor_headers, json=claim_body)
        assert disabled.status_code == 503
        assert get_execution_job(job["execution_id"])["status"] == "queued"

        monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
        claimed = client.post(claim_path, headers=executor_headers, json=claim_body)
        assert claimed.status_code == 200, claimed.text
        assert claimed.json()["execution_enabled"] is True
        assert claimed.json()["job"]["status"] == "claimed"
        assert claimed.json()["job"]["asset_key"] == asset_key

        phase_base = f"/api/v1/executor/execution-jobs/{job['execution_id']}"
        preflight = client.post(
            f"{phase_base}/phase",
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
                "phase": "preflight",
            },
        )
        assert preflight.status_code == 200, preflight.text
        assert preflight.json()["job"]["status"] == "preflight"

        running = client.post(
            f"{phase_base}/phase",
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
                "phase": "running",
            },
        )
        assert running.status_code == 200, running.text
        assert running.json()["job"]["status"] == "running"

        heartbeat = client.post(
            f"{phase_base}/heartbeat",
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
            },
        )
        assert heartbeat.status_code == 200, heartbeat.text
        assert heartbeat.json()["job"]["status"] == "running"
        assert heartbeat.json()["job"]["lease_expires_at"]

        monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "false")
        verifying = client.post(
            f"{phase_base}/phase",
            headers=executor_headers,
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
                "phase": "verifying",
            },
        )
        assert verifying.status_code == 200, verifying.text
        assert verifying.json()["phase_accepted"] is True
        assert verifying.json()["execution_enabled"] is False
        assert verifying.json()["job"]["status"] == "verifying"

        transaction = job["transaction"]
        result_body = {
            "machine_id": "execution-test-machine-id",
            "claim_id": claim_id,
            "status": "succeeded",
            "transaction_digest": job["transaction_digest"],
            "packages": [
                {
                    "package": item["package"],
                    "expected_version": item["target_version"],
                    "observed_version": item["target_version"],
                    "status": "updated",
                }
                for item in transaction
            ],
            "apt_exit_code": 0,
            "dpkg_audit": "clean",
        }
        result = client.post(
            f"{phase_base}/result",
            headers=executor_headers,
            json=result_body,
        )
        assert result.status_code == 200, result.text
        assert result.json()["job"]["status"] == "succeeded"
        assert result.json()["job"]["result"]["dpkg_audit"] == "clean"

        replay = client.post(
            f"{phase_base}/result",
            headers=executor_headers,
            json=result_body,
        )
        assert replay.status_code == 200
        assert replay.json()["job"]["status"] == "succeeded"


def test_execution_lease_expiry_from_running_requires_admin_reconciliation(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    db, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-running-expiry-0001",
        "execution-test-admin",
    )
    enrollment = authenticate_executor(token)
    assert enrollment is not None
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    claim_id = str(uuid.uuid4())
    claimed = claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        claim_id,
        "test-execution-worker/0.1",
        execution_requested=True,
    )
    assert claimed is not None

    preflight = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "preflight"
    )
    assert preflight["status"] == "preflight"
    running = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "running"
    )
    assert running["status"] == "running"

    with _connect() as conn:
        conn.execute(
            "UPDATE remediation_execution_jobs SET lease_expires_at=? WHERE execution_id=?",
            ("2000-01-01T00:00:00+00:00", job["execution_id"]),
        )
        conn.commit()

    with TestClient(app) as client:
        heartbeat = client.post(
            f"/api/v1/executor/execution-jobs/{job['execution_id']}/heartbeat",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
            },
        )
        assert heartbeat.status_code == 409
        assert get_execution_job(job["execution_id"])["status"] == "interrupted_needs_reconciliation"

        reconciled = client.post(
            f"/api/v1/platform/remediation/execution-jobs/{job['execution_id']}/reconcile",
            headers=_api_admin_headers(),
            json={"status": "failed", "comment": "Reviewed after interrupted test transaction"},
        )
        assert reconciled.status_code == 200, reconciled.text
        assert reconciled.json()["job"]["status"] == "failed"
        assert reconciled.json()["job"]["result"]["reconciled_by_admin"] is True


def test_install_gate_can_be_disabled_after_running_without_stranding_dpkg(
    tmp_path, monkeypatch
):
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-gate-disable-after-running-0001",
        "execution-test-admin",
    )
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    enrollment = authenticate_executor(token)
    assert enrollment is not None
    claim_id = str(uuid.uuid4())
    claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        claim_id,
        "test-execution-worker/0.1",
        execution_requested=True,
    )
    advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "preflight"
    )

    # Disabling the server install gate before running must prevent APT start.
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "false")
    with pytest.raises(ExecutionJobError, match="disabled on the server"):
        advance_execution_job(
            enrollment,
            job["execution_id"],
            "execution-test-machine-id",
            claim_id,
            "running",
        )
    assert get_execution_job(job["execution_id"])["status"] == "preflight"

    # Re-enable the gate and explicitly allow it to enter running.
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    running = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "running"
    )
    assert running["status"] == "running"

    # Once dpkg is running, disabling new installs must not prevent verifying/result.
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "false")
    verifying = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "verifying"
    )
    assert verifying["status"] == "verifying"
    result = submit_execution_job_result(
        enrollment,
        job["execution_id"],
        {
            "machine_id": "execution-test-machine-id",
            "claim_id": claim_id,
            "status": "succeeded",
            "transaction_digest": job["transaction_digest"],
            "packages": [{
                "package": item["package"],
                "expected_version": item["target_version"],
                "observed_version": item["target_version"],
                "status": "updated",
            } for item in job["transaction"]],
            "apt_exit_code": 0,
            "dpkg_audit": "clean",
        },
    )
    assert result["status"] == "succeeded"


def test_approval_expiry_after_running_does_not_interrupt_active_dpkg_job(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-long-dpkg-0001",
        "execution-test-admin",
    )
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    enrollment = authenticate_executor(token)
    assert enrollment is not None
    claim_id = str(uuid.uuid4())
    claimed = claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        claim_id,
        "test-execution-worker/0.1",
        execution_requested=True,
    )
    assert claimed is not None

    advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "preflight"
    )
    advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "running"
    )

    # Fast-forward beyond the immutable authorization expiry while preserving
    # a valid mutable worker lease. Running DPKG must not be interrupted by auth TTL.
    expired_authorization_time = (
        datetime.fromisoformat(job["expires_at"]) + timedelta(seconds=1)
    )
    monkeypatch.setattr(
        execution_jobs_module,
        "_now",
        lambda: expired_authorization_time,
    )
    with _connect() as conn:
        conn.execute(
            "UPDATE remediation_execution_jobs SET lease_expires_at=? WHERE execution_id=?",
            (
                (expired_authorization_time + timedelta(seconds=60)).isoformat(),
                job["execution_id"],
            ),
        )
        conn.commit()

    renewed = heartbeat_execution_job(
        enrollment,
        job["execution_id"],
        "execution-test-machine-id",
        claim_id,
    )
    assert renewed["status"] == "running"

    verifying = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "verifying"
    )
    assert verifying["status"] == "verifying"

    stored = get_execution_job(job["execution_id"])
    transaction = stored["transaction"]
    result = submit_execution_job_result(
        enrollment,
        job["execution_id"],
        {
            "machine_id": "execution-test-machine-id",
            "claim_id": claim_id,
            "status": "succeeded",
            "transaction_digest": job["transaction_digest"],
            "packages": [{
                "package": item["package"],
                "expected_version": item["target_version"],
                "observed_version": item["target_version"],
                "status": "updated",
            } for item in transaction],
            "apt_exit_code": 0,
            "dpkg_audit": "clean",
        },
    )
    assert result["status"] == "succeeded"


def test_execution_revalidates_approval_and_findings_before_running(
    tmp_path, monkeypatch
):
    db, _, plan, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-revalidate-before-running-0001",
        "execution-test-admin",
    )
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    enrollment = authenticate_executor(token)
    assert enrollment is not None
    claim_id = str(uuid.uuid4())
    claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        claim_id,
        "test-execution-worker/0.1",
        execution_requested=True,
    )
    preflight = advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "preflight"
    )
    assert preflight["status"] == "preflight"

    finding_key = plan["items"][0]["finding_keys"][0]
    with _connect() as conn:
        conn.execute(
            "UPDATE platform_findings SET status='closed' WHERE finding_key=?",
            (finding_key,),
        )
        conn.commit()

    with pytest.raises(ExecutionJobError, match="became stale"):
        advance_execution_job(
            enrollment,
            job["execution_id"],
            "execution-test-machine-id",
            claim_id,
            "running",
        )

    stored = get_execution_job(job["execution_id"])
    assert stored["status"] == "stale"
    assert stored["result"]["reapproval_required"] is True



def test_execution_job_rejects_unknown_simulation_policy(tmp_path, monkeypatch):
    _, _, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    original_load_json = execution_jobs_module._load_json

    def load_with_unknown_policy(value, default):
        parsed = original_load_json(value, default)
        if isinstance(parsed, dict) and parsed.get("policy_version") == "apt-platform-v2":
            parsed["policy_version"] = "phase3-unknown-policy"
        return parsed

    monkeypatch.setattr(execution_jobs_module, "_load_json", load_with_unknown_policy)

    with pytest.raises(ExecutionJobError, match="unsupported APT execution policy"):
        create_execution_job(
            approval["approval_id"],
            "execution-unknown-policy-0001",
            "execution-test-admin",
        )



def test_execution_phase_order_and_terminal_result_validation(
    tmp_path, monkeypatch
):
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True
    )
    job = create_execution_job(
        approval["approval_id"],
        "execution-phase-order-0001",
        "execution-test-admin",
    )
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    enrollment = authenticate_executor(token)
    assert enrollment is not None
    claim_id = str(uuid.uuid4())
    claim_execution_job(
        enrollment,
        "execution-test-machine-id",
        claim_id,
        "test-execution-worker/0.1",
        execution_requested=True,
    )

    with pytest.raises(ExecutionJobError, match="out of order"):
        advance_execution_job(
            enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "running"
        )

    advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "preflight"
    )
    advance_execution_job(
        enrollment, job["execution_id"], "execution-test-machine-id", claim_id, "running"
    )
    with pytest.raises(ExecutionJobError, match="not valid"):
        submit_execution_job_result(
            enrollment,
            job["execution_id"],
            {
                "machine_id": "execution-test-machine-id",
                "claim_id": claim_id,
                "status": "succeeded",
                "transaction_digest": job["transaction_digest"],
                "packages": [],
                "apt_exit_code": 0,
                "dpkg_audit": "clean",
            },
        )
    assert get_execution_job(job["execution_id"])["status"] == "running"


@pytest.mark.parametrize("release", [
    ("debian", "10", "buster"), ("debian", "11", "bullseye"),
    ("debian", "12", "bookworm"), ("debian", "13", "trixie"),
    ("ubuntu", "22.04", "jammy"), ("ubuntu", "24.04", "noble"),
])
def test_native_worker_round_trip(tmp_path, monkeypatch, release):
    """Use real job/worker/installer contracts, with no host package commands."""
    from cve_researcher import apt_installer, execution_worker, host_executor

    machine_id = "a" * 32
    _, _, _, approval, token = _prepare_native_decision(
        tmp_path, monkeypatch, return_executor_token=True, machine_id=machine_id, release=release
    )
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "execution-api-test-admin")
    monkeypatch.setenv("REMEDIATION_APT_INSTALL_ENABLED", "true")
    config = host_executor.ExecutorConfig(
        server_url="https://test.example", token=token, allow_package_installation=True
    )
    api = host_executor.ExecutorAPI(config)
    simulator = host_executor.AptSimulator()
    installs = []

    def fake_install(executable, args):
        installs.append(args)
        return host_executor.CommandResult(0, "")

    for module in (execution_worker, apt_installer):
        monkeypatch.setattr(module, "_check_supported_host", lambda *args: (machine_id, "amd64"))
    monkeypatch.setattr(apt_installer.os, "geteuid", lambda: 0)
    monkeypatch.setattr(apt_installer, "_run_non_interrupting_install", fake_install)
    monkeypatch.setattr(apt_installer, "_installed_package", lambda *args: ("3.0.16-1", "amd64"))
    monkeypatch.setattr(
        apt_installer, "_run_command", lambda *args, **kw: host_executor.CommandResult(0, "")
    )
    with TestClient(app) as client:
        def post(path, payload):
            response = client.post(path, headers={"X-Executor-Token": token}, json=payload)
            assert response.status_code == 200, response.text
            return response.json()

        monkeypatch.setattr(api, "_post", post)
        approval_id = approval["approval_id"]
        response = client.post(
            f"/api/v1/platform/remediation/approvals/{approval_id}/execution-jobs",
            headers=_api_admin_headers(), json={"idempotency_key": f"dashboard-{approval_id}"},
        )
        assert response.status_code == 201, response.text
        job = response.json()["job"]

        def simulate(request, expected):
            assert request["platform"] == {
                "os_id": release[0], "os_version": release[1],
                "os_codename": release[2], "architecture": "amd64",
            }
            assert request["packages"] == job["requested_packages"]
            assert expected == machine_id
            return host_executor.SimulationResult("passed", job["transaction"])

        monkeypatch.setattr(simulator, "simulate", simulate)
        worker = execution_worker.ExecutionHostWorker(config, api=api, simulator=simulator)
        assert worker.run_once()
        finished = get_execution_job(job["execution_id"])
        assert finished["status"] == "succeeded", finished["result"]
        assert finished["result"]["packages"][0]["observed_version"] == "3.0.16-1"
        assert not worker.run_once()
        assert len(installs) == 1
        assert installs[0][-1] == "openssl=3.0.16-1"


@pytest.mark.parametrize("release", [
    ("ubuntu", "22.04", "noble"), ("debian", "9", "stretch"),
    ("linuxmint", "22.04", "jammy"), ("ubuntu", "25.10", ""),
])
def test_unsupported_enrollment(tmp_path, monkeypatch, release):
    from linktelligence_platform.remediation_jobs import RemediationJobError

    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "unsupported.sqlite3"))
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    asset_key = record_agent_report("unsupported-host", {
        "hostname": "unsupported-host", "machine_id": "a" * 32,
        "os_id": release[0], "os_version": release[1], "os_codename": release[2],
        "architecture": "amd64", "findings": [],
    })
    with pytest.raises(RemediationJobError, match="Unsupported APT release") as exc:
        enroll_executor(asset_key)
    assert exc.value.status_code == 422


def test_os_upgrade_invalidates_approval(tmp_path, monkeypatch):
    _, asset_key, _, approval = _prepare_native_decision(tmp_path, monkeypatch)
    with _connect() as conn:
        conn.execute(
            """UPDATE assets SET os_version='12',
               metadata_json=json_set(metadata_json, '$.os_codename', 'bookworm')
               WHERE asset_key=?""", (asset_key,),
        )
    with pytest.raises(ExecutionJobError, match="Operating system changed"):
        create_execution_job(approval["approval_id"], "os-changed-001", "admin")
