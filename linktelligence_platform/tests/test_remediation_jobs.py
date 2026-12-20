from __future__ import annotations

import json
import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from linktelligence_platform.api import executor_router, router

from linktelligence_platform.remediation import create_draft_plan
from linktelligence_platform.storage import (
    _connect,
    list_findings_page,
    record_agent_report,
    utc_now,
)


app = FastAPI()
app.include_router(router)
app.include_router(executor_router)

ADMIN_KEY = "phase1-admin-test-key"
def _prepare_plan(
    tmp_path,
    monkeypatch,
    *,
    host_architecture="amd64",
    apt_architecture="amd64",
    purl_architecture="amd64",
):
    db = tmp_path / "remediation-jobs.sqlite3"
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_DB_PATH", str(db))
    monkeypatch.setenv("CVE_ADMIN_API_KEY", ADMIN_KEY)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "mock")

    asset_key = record_agent_report("phase1-executor-report", {
        "hostname": "executor-test-host",
        "machine_id": "phase1-machine-id-01",
        "ip_addresses": ["192.0.2.90"],
        "os_name": "Debian GNU/Linux",
        "os_version": "13",
        "os_id": "debian",
        "os_codename": "trixie",
        "architecture": host_architecture,
        "apt_policy": {
            "status": "checked",
            "source": "apt-cache",
            "checked_at": utc_now(),
            "architecture": apt_architecture,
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
            "purl": f"pkg:deb/debian/openssl@3.0.14-1?arch={purl_architecture}",
            "installed_version": "3.0.14-1",
            "fixed_versions": ["3.0.15-1"],
            "fix_state": "fixed",
        }],
    })
    findings, total = list_findings_page(
        asset_key=asset_key,
        source="grype",
        status="open",
        limit=10,
    )
    assert total == 1
    plan = create_draft_plan(asset_key, [findings[0]["finding_key"]])
    assert plan["items"][0]["proposed_operation"] == "apt_package_upgrade"
    return db, asset_key, plan


def _admin_headers():
    return {"X-API-Key": ADMIN_KEY}


def _enroll(client: TestClient, asset_key: str) -> dict:
    response = client.post(
        "/api/v1/platform/remediation/executors/enrollments",
        headers=_admin_headers(),
        json={"asset_key": asset_key},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _queue_simulation(client: TestClient, plan_id: str, key: str = "simulation-key-0001") -> dict:
    response = client.post(
        f"/api/v1/platform/remediation/plans/{plan_id}/simulate",
        headers=_admin_headers(),
        json={"idempotency_key": key},
    )
    assert response.status_code == 202, response.text
    return response.json()


def _claim(client: TestClient, token: str, machine_id: str = "phase1-machine-id-01"):
    return client.post(
        "/api/v1/executor/jobs/claim",
        headers={"X-Executor-Token": token},
        json={"machine_id": machine_id},
    )


def test_native_arm64_executor_accepts_legacy_aarch64_asset_architecture(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(
        tmp_path,
        monkeypatch,
        host_architecture="aarch64",
        apt_architecture="arm64",
        purl_architecture="arm64",
    )
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")

    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        assert enrollment["status"] == "active"

        # Queueing validates the plan, APT architecture and Grype PURL again.
        simulation = _queue_simulation(
            client, plan["plan_id"], "arm64-simulation-key-0001"
        )
        assert simulation["executor_mode"] == "apt_simulation"
        assert simulation["execution_enabled"] is False
        assert simulation["status"] == "queued"


def test_mock_executor_workflow_is_host_bound_idempotent_and_non_executable(
    tmp_path, monkeypatch
):
    db, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        # Admin and executor credentials are separate trust domains.
        assert client.post(
            "/api/v1/platform/remediation/executors/enrollments",
            json={"asset_key": asset_key},
        ).status_code == 401

        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        executor_id = enrollment["executor_id"]
        assert enrollment["machine_id"] == "phase1-machine-id-01"
        assert "token_sha256" not in enrollment

        assert _claim(client, ADMIN_KEY).status_code == 401
        assert client.get(
            "/api/v1/platform/remediation/plans",
            headers={"X-Executor-Token": token},
        ).status_code == 401

        simulation = _queue_simulation(client, plan["plan_id"])
        simulation_id = simulation["simulation_id"]
        assert simulation["simulation_mode"] == "mock"
        assert simulation["status"] == "queued"
        assert simulation["execution_enabled"] is False

        replay = _queue_simulation(client, plan["plan_id"])
        assert replay["simulation_id"] == simulation_id

        wrong_host = _claim(client, token, machine_id="some-other-machine")
        assert wrong_host.status_code == 403

        claimed = _claim(client, token)
        assert claimed.status_code == 200, claimed.text
        job = claimed.json()["job"]
        assert job["simulation_id"] == simulation_id
        assert job["asset_key"] == asset_key
        assert job["status"] == "running"
        assert job["request"]["packages"] == [{
            "package": "openssl",
            "installed_version": "3.0.14-1",
            "target_version": "3.0.16-1",
            "finding_keys": plan["items"][0]["finding_keys"],
        }]

        result = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": "phase1-machine-id-01",
                "plan_digest": job["plan_digest"],
                "transaction": [{
                    "package": "openssl",
                    "action": "upgrade",
                    "current_version": "3.0.14-1",
                    "target_version": "3.0.16-1",
                }],
            },
        )
        assert result.status_code == 200, result.text
        assert result.json()["status"] == "passed"
        assert result.json()["result"]["mode"] == "mock"
        assert "no APT or DPKG command was executed" in result.json()["result"]["note"]

        approval = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "approval-key-0001"},
        )
        assert approval.status_code == 201, approval.text
        approved = approval.json()
        assert approved["approval"]["decision"] == "approved"
        assert approved["approval"]["approval_scope"] == "mock_only"
        assert approved["approval"]["actor_id"] == "admin_api_key"
        assert approved["execution"]["status"] == "not_enabled"
        assert approved["execution"]["execution_enabled"] is False
        assert approved["execution_enabled"] is False

        execution_id = approved["execution"]["execution_id"]
        detail = client.get(
            f"/api/v1/platform/remediation/executions/{execution_id}",
            headers=_admin_headers(),
        )
        assert detail.status_code == 200
        assert detail.json()["execution"]["status"] == "not_enabled"
        assert detail.json()["execution_enabled"] is False

        audit = client.get(
            "/api/v1/platform/remediation/audit",
            headers=_admin_headers(),
            params={"asset_key": asset_key},
        )
        assert audit.status_code == 200
        event_types = {item["event_type"] for item in audit.json()["items"]}
        assert {
            "executor.enrolled",
            "remediation.simulation.queued",
            "remediation.simulation.claimed",
            "remediation.simulation.passed",
            "remediation.approval.mock_created",
            "remediation.execution.disabled",
        }.issubset(event_types)

        revoke = client.post(
            f"/api/v1/platform/remediation/executors/enrollments/{executor_id}/revoke",
            headers=_admin_headers(),
        )
        assert revoke.status_code == 200
        assert revoke.json()["status"] == "revoked"
        assert _claim(client, token).status_code == 401

    with _connect() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM remediation_simulations WHERE plan_id=?",
            (plan["plan_id"],),
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM remediation_executions WHERE status='not_enabled' "
            "AND execution_enabled=0"
        ).fetchone()[0] == 1
        simulation_row = conn.execute(
            "SELECT simulation_id FROM remediation_simulations WHERE plan_id=?",
            (plan["plan_id"],),
        ).fetchone()
        with pytest.raises(sqlite3.IntegrityError, match="simulation results are immutable"):
            conn.execute(
                "UPDATE remediation_simulations SET result_json='{}' WHERE simulation_id=?",
                (simulation_row["simulation_id"],),
            )
        conn.rollback()
        assert conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version=1"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version=2"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version=3"
        ).fetchone()[0] == 1
        simulation_row = conn.execute(
            "SELECT simulation_id FROM remediation_simulations WHERE plan_id=?",
            (plan["plan_id"],),
        ).fetchone()
        with pytest.raises(sqlite3.IntegrityError, match="executor mode is immutable"):
            conn.execute(
                "UPDATE remediation_simulations SET executor_mode='apt_simulation' WHERE simulation_id=?",
                (simulation_row["simulation_id"],),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE remediation_approvals SET decision='rejected'"
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE remediation_executions SET status='succeeded'"
            )
        conn.rollback()


def test_mock_executor_blocks_removals_and_cannot_approve_blocked_simulation(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        simulation = _queue_simulation(client, plan["plan_id"], "simulation-key-unsafe")
        simulation_id = simulation["simulation_id"]
        claimed = _claim(client, token)
        assert claimed.status_code == 200
        job = claimed.json()["job"]

        result = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"],
                "plan_digest": job["plan_digest"],
                "transaction": [
                    {
                        "package": "openssl",
                        "action": "upgrade",
                        "current_version": "3.0.14-1",
                        "target_version": "3.0.16-1",
                    },
                    {
                        "package": "unrelated-package",
                        "action": "remove",
                        "current_version": "1.0-1",
                        "target_version": "",
                    },
                ],
            },
        )
        assert result.status_code == 200, result.text
        data = result.json()
        assert data["status"] == "blocked"
        assert any("not allowed" in value for value in data["result"]["blocked_reasons"])

        approve = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "approval-key-unsafe"},
        )
        assert approve.status_code == 409


def test_mock_simulation_rejects_stale_apt_policy_snapshot(tmp_path, monkeypatch):
    db, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with _connect() as conn:
        row = conn.execute(
            "SELECT metadata_json FROM assets WHERE asset_key=?", (asset_key,)
        ).fetchone()
        metadata = json.loads(row["metadata_json"])
        metadata["apt_policy"]["packages"]["openssl"]["candidate_version"] = "3.0.17-1"
        metadata["apt_policy"]["checked_at"] = utc_now()
        conn.execute(
            "UPDATE assets SET metadata_json=? WHERE asset_key=?",
            (json.dumps(metadata), asset_key),
        )
        conn.commit()

    with TestClient(app) as client:
        _enroll(client, asset_key)
        response = client.post(
            f"/api/v1/platform/remediation/plans/{plan['plan_id']}/simulate",
            headers=_admin_headers(),
            json={"idempotency_key": "simulation-key-stale"},
        )
        assert response.status_code == 409
        assert "APT metadata changed" in response.json()["detail"]


def test_remediation_audit_events_are_append_only(tmp_path, monkeypatch):
    db, asset_key, _ = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        _enroll(client, asset_key)

    with _connect() as conn:
        event = conn.execute(
            "SELECT event_id FROM remediation_audit_events LIMIT 1"
        ).fetchone()
        assert event is not None
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE remediation_audit_events SET actor_id='tampered' WHERE event_id=?",
                (event["event_id"],),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "DELETE FROM remediation_audit_events WHERE event_id=?",
                (event["event_id"],),
            )
        conn.rollback()


def test_remediation_snapshots_and_simulation_transitions_are_guarded(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        _enroll(client, asset_key)
        simulation = _queue_simulation(
            client, plan["plan_id"], "simulation-key-immutable"
        )

    with _connect() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="plan snapshots are immutable"):
            conn.execute(
                "UPDATE remediation_plans SET plan_json='{}' WHERE plan_id=?",
                (plan["plan_id"],),
            )
        conn.rollback()

        with pytest.raises(sqlite3.IntegrityError, match="request snapshots are immutable"):
            conn.execute(
                "UPDATE remediation_simulations SET request_json='{}' WHERE simulation_id=?",
                (simulation["simulation_id"],),
            )
        conn.rollback()

        with pytest.raises(sqlite3.IntegrityError, match="invalid remediation simulation state transition"):
            conn.execute(
                "UPDATE remediation_simulations SET status='passed' WHERE simulation_id=?",
                (simulation["simulation_id"],),
            )
        conn.rollback()

def test_remediation_mock_workflow_is_disabled_without_explicit_opt_in(
    tmp_path, monkeypatch
):
    _, asset_key, _ = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "disabled")
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/platform/remediation/executors/enrollments",
            headers=_admin_headers(),
            json={"asset_key": asset_key},
        )
        assert response.status_code == 503
        assert "disabled" in response.json()["detail"].lower()


def test_mock_simulation_rejects_changed_grype_fix_state(tmp_path, monkeypatch):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    finding_key = plan["items"][0]["finding_keys"][0]
    with _connect() as conn:
        row = conn.execute(
            "SELECT raw_json FROM platform_findings WHERE finding_key=?",
            (finding_key,),
        ).fetchone()
        raw = json.loads(row["raw_json"])
        raw["fix_state"] = "wont-fix"
        conn.execute(
            "UPDATE platform_findings SET raw_json=? WHERE finding_key=?",
            (json.dumps(raw), finding_key),
        )
        conn.commit()

    with TestClient(app) as client:
        _enroll(client, asset_key)
        response = client.post(
            f"/api/v1/platform/remediation/plans/{plan['plan_id']}/simulate",
            headers=_admin_headers(),
            json={"idempotency_key": "simulation-key-fix-state-changed"},
        )
        assert response.status_code == 409
        assert "Grype fix state changed" in response.json()["detail"]


def test_revoked_executor_cannot_receive_approval_for_a_passed_simulation(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        executor_id = enrollment["executor_id"]
        simulation = _queue_simulation(
            client, plan["plan_id"], "simulation-key-revoke-after-pass"
        )
        simulation_id = simulation["simulation_id"]
        claimed = _claim(client, token)
        assert claimed.status_code == 200
        job = claimed.json()["job"]

        result = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"],
                "plan_digest": job["plan_digest"],
                "transaction": [{
                    "package": "openssl",
                    "action": "upgrade",
                    "current_version": "3.0.14-1",
                    "target_version": "3.0.16-1",
                }],
            },
        )
        assert result.status_code == 200
        assert result.json()["status"] == "passed"

        revoke = client.post(
            f"/api/v1/platform/remediation/executors/enrollments/{executor_id}/revoke",
            headers=_admin_headers(),
        )
        assert revoke.status_code == 200

        approval = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "approval-key-after-revoke"},
        )
        assert approval.status_code == 409
        assert "revoked or inactive" in approval.json()["detail"]

        with _connect() as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM remediation_approvals WHERE simulation_id=?",
                (simulation_id,),
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM remediation_executions WHERE simulation_id=?",
                (simulation_id,),
            ).fetchone()[0] == 0

def test_apt_simulation_mode_supports_simulation_only_approval(
    tmp_path, monkeypatch
):
    # Keep the audit principal assertion independent of the developer's shell/.env.
    monkeypatch.setenv("REMEDIATION_ADMIN_PRINCIPAL", "lab-admin")
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")

    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        simulation = _queue_simulation(
            client, plan["plan_id"], "apt-simulation-key-0001"
        )
        simulation_id = simulation["simulation_id"]
        assert simulation["simulation_mode"] == "mock"
        assert simulation["executor_mode"] == "apt_simulation"
        assert simulation["execution_enabled"] is False

        claimed = _claim(client, token)
        assert claimed.status_code == 200, claimed.text
        job = claimed.json()["job"]
        assert job["executor_mode"] == "apt_simulation"
        assert job["execution_enabled"] is False
        assert job["request"]["executor_mode"] == "apt_simulation"

        submitted = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"],
                "plan_digest": job["plan_digest"],
                "executor_mode": "apt_simulation",
                "result_status": "passed",
                "transaction": [{
                    "package": "openssl",
                    "action": "upgrade",
                    "current_version": "3.0.14-1",
                    "target_version": "3.0.16-1",
                }],
            },
        )
        assert submitted.status_code == 200, submitted.text
        assert submitted.json()["status"] == "passed"
        assert submitted.json()["result"]["mode"] == "apt_simulation"
        assert "no package was downloaded" in submitted.json()["result"]["note"]

        approval = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={
                "idempotency_key": "apt-simulation-approval-0001",
                "comment": "Reviewed requested and dependency upgrades",
            },
        )
        assert approval.status_code == 201, approval.text
        approved = approval.json()
        assert approved["approval"]["decision"] == "approved"
        assert approved["approval"]["approval_scope"] == "simulation_only"
        assert approved["approval"]["plan_digest"] == job["plan_digest"]
        assert approved["approval"]["transaction_digest"]
        assert approved["approval"]["actor_id"] == "lab-admin"
        assert approved["execution_enabled"] is False
        assert "Phase 4 execution is not implemented" in approved["note"]

        # A native approval cannot create a package-execution record.
        with _connect() as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM remediation_executions WHERE simulation_id=?",
                (simulation_id,),
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM remediation_native_approvals WHERE simulation_id=?",
                (simulation_id,),
            ).fetchone()[0] == 1

        replay = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "apt-simulation-approval-0001"},
        )
        assert replay.status_code == 201
        assert replay.json()["approval"]["approval_id"] == approved["approval"]["approval_id"]

        detail = client.get(
            f"/api/v1/platform/remediation/simulations/{simulation_id}",
            headers=_admin_headers(),
        )
        assert detail.status_code == 200
        assert detail.json()["executor_mode"] == "apt_simulation"
        assert detail.json()["execution_enabled"] is False
        assert detail.json()["approval"]["decision"] == "approved"


def test_apt_simulation_worker_blocked_result_can_be_persisted_without_transaction(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")

    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        simulation = _queue_simulation(
            client, plan["plan_id"], "apt-simulation-blocked-0001"
        )
        simulation_id = simulation["simulation_id"]
        claimed = _claim(client, token)
        assert claimed.status_code == 200
        job = claimed.json()["job"]

        submitted = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"],
                "plan_digest": job["plan_digest"],
                "executor_mode": "apt_simulation",
                "result_status": "blocked",
                "blocked_reasons": ["APT package lists are stale"],
                "transaction": [],
            },
        )
        assert submitted.status_code == 200, submitted.text
        assert submitted.json()["status"] == "blocked"
        assert submitted.json()["result"]["transaction"] == []
        assert submitted.json()["result"]["blocked_reasons"] == [
            "APT package lists are stale",
            "requested package openssl is missing from the simulation transaction",
        ]

def test_native_simulation_can_be_rejected_and_decisions_are_exclusive(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        simulation = _queue_simulation(client, plan["plan_id"], "apt-simulation-reject-0001")
        simulation_id = simulation["simulation_id"]
        job = _claim(client, token).json()["job"]
        submitted = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"], "plan_digest": job["plan_digest"],
                "executor_mode": "apt_simulation", "result_status": "passed",
                "transaction": [{
                    "package": "openssl", "action": "upgrade",
                    "current_version": "3.0.14-1", "target_version": "3.0.16-1",
                }],
            },
        )
        assert submitted.status_code == 200, submitted.text
        rejected = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/reject",
            headers=_admin_headers(),
            json={"idempotency_key": "apt-simulation-reject-decision-0001",
                  "comment": "Maintenance window not approved"},
        )
        assert rejected.status_code == 201, rejected.text
        decision = rejected.json()["approval"]
        assert decision["decision"] == "rejected"
        assert decision["approval_scope"] == "simulation_only"
        assert rejected.json()["execution_enabled"] is False

        replay = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/reject",
            headers=_admin_headers(),
            json={"idempotency_key": "apt-simulation-reject-decision-0001"},
        )
        assert replay.status_code == 201
        assert replay.json()["approval"]["approval_id"] == decision["approval_id"]

        conflict = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "apt-simulation-approve-after-reject"},
        )
        assert conflict.status_code == 409
        assert "decision has already been recorded" in conflict.json()["detail"].lower()
        detail = client.get(
            f"/api/v1/platform/remediation/simulations/{simulation_id}",
            headers=_admin_headers(),
        )
        assert detail.json()["approval"]["decision"] == "rejected"


def test_native_approval_is_blocked_when_apt_candidate_changes_after_simulation(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        simulation = _queue_simulation(client, plan["plan_id"], "apt-simulation-stale-approval")
        simulation_id = simulation["simulation_id"]
        job = _claim(client, token).json()["job"]
        submitted = client.post(
            f"/api/v1/executor/jobs/{simulation_id}/simulation-result",
            headers={"X-Executor-Token": token},
            json={
                "machine_id": enrollment["machine_id"], "plan_digest": job["plan_digest"],
                "executor_mode": "apt_simulation", "result_status": "passed",
                "transaction": [{
                    "package": "openssl", "action": "upgrade",
                    "current_version": "3.0.14-1", "target_version": "3.0.16-1",
                }],
            },
        )
        assert submitted.status_code == 200, submitted.text
        with _connect() as conn:
            row = conn.execute(
                "SELECT metadata_json FROM assets WHERE asset_key=?", (asset_key,)
            ).fetchone()
            metadata = json.loads(row["metadata_json"])
            metadata["apt_policy"]["packages"]["openssl"]["candidate_version"] = "3.0.17-1"
            conn.execute(
                "UPDATE assets SET metadata_json=? WHERE asset_key=?",
                (json.dumps(metadata), asset_key),
            )
            conn.commit()
        approval = client.post(
            f"/api/v1/platform/remediation/simulations/{simulation_id}/approve",
            headers=_admin_headers(),
            json={"idempotency_key": "apt-simulation-stale-approval-0001"},
        )
        assert approval.status_code == 409
        assert "APT candidate changed" in approval.json()["detail"]
        with _connect() as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM remediation_native_approvals WHERE simulation_id=?",
                (simulation_id,),
            ).fetchone()[0] == 0


def test_executor_cannot_claim_a_second_job_while_one_is_running(
    tmp_path, monkeypatch
):
    _, asset_key, plan = _prepare_plan(tmp_path, monkeypatch)
    with TestClient(app) as client:
        enrollment = _enroll(client, asset_key)
        token = enrollment["token"]
        first = _queue_simulation(
            client, plan["plan_id"], "simulation-single-flight-0001"
        )
        second = _queue_simulation(
            client, plan["plan_id"], "simulation-single-flight-0002"
        )

        first_claim = _claim(client, token)
        assert first_claim.status_code == 200
        assert first_claim.json()["job"]["simulation_id"] == first["simulation_id"]

        second_claim = _claim(client, token)
        assert second_claim.status_code == 200
        assert second_claim.json()["job"] is None

        with _connect() as conn:
            states = conn.execute(
                "SELECT simulation_id, status FROM remediation_simulations "
                "WHERE simulation_id IN (?, ?)",
                (first["simulation_id"], second["simulation_id"]),
            ).fetchall()
            state_by_id = {row["simulation_id"]: row["status"] for row in states}
            assert state_by_id == {
                first["simulation_id"]: "running",
                second["simulation_id"]: "queued",
            }


def test_asset_readiness_tracks_reports_separately_from_enrollment(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from linktelligence_platform import remediation_jobs as jobs
    db, key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_APT_MAX_AGE_SECONDS", "600")
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(jobs, "_now", lambda: now)
    url = "/api/v1/platform/assets"
    with TestClient(app, headers=_admin_headers()) as client:
        assert client.get(url, headers={"X-API-Key": "wrong"}).status_code in (401, 403)
        status = client.get(url).json()["items"][0]["remediation_readiness"]
        assert status["registration"] == "not_enrolled"
        assert status["agent_freshness"] == status["apt_freshness"] == "fresh"
        assert status["max_age_seconds"] == 600
        assert status["executor_mode"] == "mock"
        enrollment = _enroll(client, key)
        monkeypatch.setattr(jobs, "_now", lambda: now + timedelta(seconds=601))
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE assets SET last_seen=?", (jobs._now_text(),))
        status = client.get(url + "/" + key).json()["remediation_readiness"]
        assert status["registration"] == "enrolled"
        assert status["agent_freshness"] == status["apt_freshness"] == "stale"
        assert enrollment["token"] not in str(status)
        with pytest.raises(jobs.RemediationJobError, match="stale"):
            jobs.create_simulation(plan["plan_id"], "expired-test")
        jobs.revoke_executor(enrollment["executor_id"])
        monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "disabled")
        status = client.get(url).json()["items"][0]["remediation_readiness"]
        assert status["registration"] == "not_enrolled"
        assert status["executor_mode"] == "disabled"


def test_second_apt_batch_reaches_draft_plan(tmp_path, monkeypatch):
    import subprocess
    from cve_researcher.agent import _apt_policy_for_packages

    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "coverage.sqlite3"))
    monkeypatch.setenv("CVE_DB_PATH", str(tmp_path / "coverage.sqlite3"))
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").touch()
    (tmp_path / "var/lib/apt/lists").mkdir(parents=True)
    findings = [{
        "package": f"pkg{i:03}", "package_type": "deb", "severity": "High",
        "vulnerability_id": f"CVE-2099-{1000+i}",
        "installed_version": "1.0-1", "fixed_versions": ["1.0-2"], "fix_state": "fixed",
        "purl": f"pkg:deb/debian/pkg{i:03}@1.0-1?arch=amd64",
    } for i in range(129)]

    def policy_output(cmd, **kwargs):
        names = cmd[cmd.index("policy") + 1:]
        output = "".join(f"{n}:\n  Installed: 1.0-1\n  Candidate: 1.0-2\n" for n in names)
        return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr="")

    with monkeypatch.context() as patch:
        patch.setattr("cve_researcher.agent.shutil.which", lambda _: "/usr/bin/apt-cache")
        patch.setattr("cve_researcher.agent.subprocess.run", policy_output)
        policy = _apt_policy_for_packages(
            findings, host_root=str(tmp_path), os_id="debian", architecture="amd64"
        )
    key = record_agent_report("coverage-report", {
        "hostname": "coverage", "machine_id": "coverage-machine-01",
        "os_name": "Debian GNU/Linux", "os_version": "13", "os_id": "debian",
        "os_codename": "trixie", "architecture": "amd64",
        "apt_policy": policy, "findings": findings,
    })
    rows, _ = list_findings_page(asset_key=key, source="grype", status="open", limit=200)
    finding = next(row for row in rows if row["package"] == "pkg128")
    plan = create_draft_plan(key, [finding["finding_key"]])
    assert plan["items"][0]["remediation_status"] == "fix_available"
    assert plan["items"][0]["proposed_operation"] == "apt_package_upgrade"


def test_idle_heartbeat_and_independent_apt_refresh(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from linktelligence_platform import remediation_jobs as jobs
    db, key, plan = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    # Upgrade a populated database from the previous release.
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE apt_refreshes")
        conn.execute("DELETE FROM schema_migrations WHERE version=9")
    base = datetime.now(timezone.utc) + timedelta(days=2)
    monkeypatch.setattr(jobs, "_now", lambda: base)
    path = "/api/v1/platform/remediation/apt-refresh"
    with TestClient(app) as client:
        def asset():
            return client.get("/api/v1/platform/assets/" + key, headers=_admin_headers()).json()

        def request():
            return client.post(path, headers=_admin_headers(), json={"asset_key": key})

        token = _enroll(client, key)["token"]
        old = asset()
        assert _claim(client, token, "wrong").status_code == 403
        assert asset()["remediation_readiness"]["executor_status"] == "never_connected"
        assert _claim(client, token).json()["job"] is None
        for seconds, expected in [(0, "online"), (60, "delayed"), (180, "delayed"), (181, "offline")]:
            monkeypatch.setattr(jobs, "_now", lambda: base + timedelta(seconds=seconds))
            assert asset()["remediation_readiness"]["executor_status"] == expected
        assert client.post(path, json={"asset_key": key}).status_code in (401, 403)
        queued = request()
        assert queued.status_code == 202, queued.text
        assert request().json() == queued.json()
        assert _claim(client, token).json()["job"] is None  # legacy worker
        headers = {"X-Executor-Token": token, "X-APT-Refresh": "1"}
        identity = {"machine_id": "phase1-machine-id-01"}

        def claim():
            return client.post("/api/v1/executor/jobs/claim", headers=headers, json=identity).json()["job"]

        job = claim()
        assert job["packages"] == ["openssl"] and job["kind"] == "apt_refresh"
        assert claim() is None
        url = "/api/v1/executor/apt-refresh/" + job["refresh_id"] + "/result"
        assert client.post(url, headers=headers, json=identity).status_code == 422
        result = {**identity, "packages": {"openssl": {
            "installed_version": "3.0.14-1", "candidate_version": "3.0.17-1"}}}
        assert client.post(url, headers=headers, json=result).json()["status"] == "completed"
        assert client.post(url, headers=headers, json=result).status_code == 409
        new = asset()
        assert new["last_agent_seen"] == old["last_agent_seen"]
        assert new["remediation_readiness"]["agent_freshness"] == "stale"
        assert new["remediation_readiness"]["apt_freshness"] == "fresh"
        assert new["metadata"]["apt_policy"]["packages"]["openssl"]["candidate_version"] == "3.0.17-1"
        with pytest.raises(jobs.RemediationJobError, match="metadata changed"):
            jobs.create_simulation(plan["plan_id"], "invalidated-plan")
        findings, _ = list_findings_page(asset_key=key, source="grype", status="open", limit=10)
        updated = create_draft_plan(key, [findings[0]["finding_key"]])
        assert updated["items"][0]["apt_candidate_version"] == "3.0.17-1"
        for state in ("failed", "superseded"):
            request()
            rid = claim()["refresh_id"]
            if state == "superseded":
                with sqlite3.connect(db) as conn:
                    conn.execute("UPDATE assets SET last_agent_seen=?", (jobs._now_text(),))
            response = client.post("/api/v1/executor/apt-refresh/" + rid + "/result", headers=headers,
                                   json=result if state == "superseded" else {**identity, "error": "policy_query"})
            assert response.json()["status"] == state
            assert asset()["metadata"]["apt_policy"] == new["metadata"]["apt_policy"]


def test_refresh_expires_and_cannot_cross_enrollments(tmp_path, monkeypatch):
    from datetime import timedelta
    from linktelligence_platform import remediation_jobs as jobs
    _, key, _ = _prepare_plan(tmp_path, monkeypatch)
    monkeypatch.setenv("REMEDIATION_EXECUTOR_MODE", "apt_simulation")
    with TestClient(app) as client:
        enrollment = _enroll(client, key)
        jobs.queue_apt_refresh(key)
        headers = {"X-Executor-Token": enrollment["token"], "X-APT-Refresh": "1"}
        identity = {"machine_id": enrollment["machine_id"]}
        job = client.post("/api/v1/executor/jobs/claim", headers=headers, json=identity).json()["job"]
        path = "/api/v1/executor/apt-refresh/" + job["refresh_id"] + "/result"
        later = jobs._now() + timedelta(seconds=601)
        monkeypatch.setattr(jobs, "_now", lambda: later)
        asset = client.get("/api/v1/platform/assets?compact=true", headers=_admin_headers()).json()["items"][0]
        assert "metadata_json" not in asset and "packages" not in asset["metadata"]["apt_policy"]
        assert asset["remediation_readiness"]["apt_refresh"]["status"] == "expired"
        assert client.post(path, headers=headers, json=identity).status_code == 409
        jobs.revoke_executor(enrollment["executor_id"])
        assert client.post(path, headers=headers, json=identity).status_code == 401
        headers["X-Executor-Token"] = _enroll(client, key)["token"]
        assert client.post(path, headers=headers, json=identity).status_code == 409
