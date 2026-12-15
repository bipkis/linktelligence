"""Persistence and state transitions for remediation execution jobs.

The control-plane model can create and track an execution job after a native
APT simulation has been approved. This module deliberately contains no host
claim endpoint, no worker loop, and no package-install subprocess.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from . import storage
from .execution_models import ExecutionJob, ExecutionStatus


class ExecutionJobError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "queued": {"claimed", "cancelled", "expired", "stale"},
    "claimed": {
        "preflight", "blocked", "failed", "stale", "cancelled",
        "interrupted_needs_reconciliation",
    },
    "preflight": {
        "running", "blocked", "failed", "stale", "cancelled",
        "interrupted_needs_reconciliation",
    },
    "running": {"verifying", "failed", "interrupted_needs_reconciliation"},
    "verifying": {"succeeded", "failed", "interrupted_needs_reconciliation"},
    "interrupted_needs_reconciliation": {"succeeded", "failed"},
}

_FINAL_STATES = {"succeeded", "failed", "blocked", "stale", "cancelled", "expired"}
_ACTIVE_STATES = {
    "queued", "claimed", "preflight", "running", "verifying",
    "interrupted_needs_reconciliation",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_text() -> str:
    return _now().isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _load_json(value: Any, default: Any) -> Any:
    try:
        parsed = json.loads(value or "")
    except (TypeError, json.JSONDecodeError):
        return default
    return parsed


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _append_audit(
    conn: sqlite3.Connection,
    *,
    execution_id: str,
    asset_key: str,
    event_type: str,
    actor_type: str,
    actor_id: str,
    details: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO remediation_audit_events(
            aggregate_type, aggregate_id, asset_key, event_type,
            actor_type, actor_id, details_json, created_at
        ) VALUES ('execution', ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            execution_id,
            asset_key,
            event_type,
            actor_type,
            actor_id,
            _canonical_json(details or {}),
            _now_text(),
        ),
    )


def _public_job(row: sqlite3.Row) -> dict[str, Any]:
    request = _load_json(row["request_json"], {})
    result = _load_json(row["result_json"], {})
    if not isinstance(request, dict) or not isinstance(result, dict):
        raise ExecutionJobError(500, "Stored execution job JSON is malformed")

    payload = {
        "execution_id": row["execution_id"],
        "authorization_id": row["authorization_id"],
        "approval_id": row["approval_id"],
        "simulation_id": row["simulation_id"],
        "plan_id": row["plan_id"],
        "asset_key": row["asset_key"],
        "executor_id": row["executor_id"],
        "machine_id": row["machine_id"],
        "plan_digest": row["plan_digest"],
        "transaction_digest": row["transaction_digest"],
        "policy_version": row["policy_version"],
        "idempotency_key": row["idempotency_key"],
        "status": row["status"],
        "transaction": request.get("transaction") or [],
        "claim_id": row["claim_id"],
        "worker_version": row["worker_version"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "claimed_at": row["claimed_at"],
        "heartbeat_at": row["heartbeat_at"],
        "lease_expires_at": row["lease_expires_at"],
        "expires_at": row["expires_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "result": result,
        "result_digest": row["result_digest"],
        "error_summary": row["error_summary"],
    }
    try:
        return ExecutionJob.model_validate(payload).model_dump(mode="json")
    except ValidationError as exc:
        raise ExecutionJobError(500, f"Stored execution job failed schema validation: {exc}") from exc


def create_execution_job(
    approval_id: str,
    idempotency_key: str,
    actor_id: str,
    comment: str = "",
) -> dict[str, Any]:
    """Create one queued job from a current, approved native APT simulation.

    This operation only persists an immutable execution request. There is no
    route or worker that can claim it in this phase, and no package is changed.
    """
    approval_id = str(approval_id or "").strip()
    idempotency_key = str(idempotency_key or "").strip()
    actor_id = str(actor_id or "").strip()
    comment = str(comment or "").strip()

    if not approval_id:
        raise ExecutionJobError(422, "approval_id is required")
    if not 8 <= len(idempotency_key) <= 128:
        raise ExecutionJobError(422, "A non-empty idempotency key of 8–128 characters is required")
    if not actor_id or len(actor_id) > 128:
        raise ExecutionJobError(422, "actor_id must contain 1–128 characters")
    if len(comment) > 1000:
        raise ExecutionJobError(422, "comment must not exceed 1000 characters")

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            if existing["approval_id"] != approval_id:
                raise ExecutionJobError(
                    409, "Execution idempotency key was already used for another approval"
                )
            conn.commit()
            return _public_job(existing)

        approval = conn.execute(
            "SELECT * FROM remediation_native_approvals WHERE approval_id=?",
            (approval_id,),
        ).fetchone()
        if approval is None:
            raise ExecutionJobError(404, "Native simulation approval not found")
        if approval["decision"] != "approved" or approval["approval_scope"] != "simulation_only":
            raise ExecutionJobError(409, "Only an approved native simulation can authorize an execution job")

        existing_authorization = conn.execute(
            "SELECT authorization_id FROM remediation_execution_authorizations WHERE approval_id=?",
            (approval_id,),
        ).fetchone()
        if existing_authorization is not None:
            raise ExecutionJobError(
                409, "This approval already has an execution authorization"
            )

        simulation = conn.execute(
            "SELECT * FROM remediation_simulations WHERE simulation_id=?",
            (approval["simulation_id"],),
        ).fetchone()
        if simulation is None:
            raise ExecutionJobError(409, "Approved simulation no longer exists")
        if simulation["status"] != "passed" or simulation["executor_mode"] != "apt_simulation":
            raise ExecutionJobError(409, "Execution requires a passed native APT simulation")
        if (
            approval["plan_digest"] != simulation["plan_digest"]
            or approval["transaction_digest"] != simulation["transaction_digest"]
        ):
            raise ExecutionJobError(409, "Approval digests do not match the stored simulation")

        now = _now()
        approval_expiry = _parse_time(approval["expires_at"])
        simulation_expiry = _parse_time(simulation["expires_at"])
        if (
            approval_expiry is None or simulation_expiry is None
            or approval_expiry <= now or simulation_expiry <= now
        ):
            raise ExecutionJobError(409, "Approval or simulation has expired")

        # Reuse the Planner's full validation path: current findings, asset identity,
        # APT evidence, package identity and the complete normalized transaction.
        from .remediation_jobs import (
            APT_SIMULATION_MODE,
            RemediationJobError,
            _validate_simulation_for_decision,
        )

        try:
            _validate_simulation_for_decision(conn, simulation, APT_SIMULATION_MODE)
        except RemediationJobError as exc:
            raise ExecutionJobError(exc.status_code, exc.detail) from exc

        request = _load_json(simulation["request_json"], {})
        result = _load_json(simulation["result_json"], {})
        if not isinstance(request, dict) or not isinstance(result, dict):
            raise ExecutionJobError(409, "Simulation request or result is malformed")
        transaction = result.get("transaction")
        if not isinstance(transaction, list) or not transaction:
            raise ExecutionJobError(409, "Approved simulation has no package transaction")

        machine_id = str(request.get("machine_id") or "")
        policy_version = str(request.get("policy_version") or "")
        if not machine_id or not policy_version:
            raise ExecutionJobError(409, "Simulation is missing host identity or policy version")

        active = conn.execute(
            """
            SELECT 1 FROM remediation_execution_jobs
            WHERE asset_key=? AND status IN (
                'queued', 'claimed', 'preflight', 'running',
                'verifying', 'interrupted_needs_reconciliation'
            )
            LIMIT 1
            """,
            (simulation["asset_key"],),
        ).fetchone()
        if active is not None:
            raise ExecutionJobError(409, "This asset already has an active remediation execution job")

        authorization_id = str(uuid.uuid4())
        execution_id = str(uuid.uuid4())
        created_at = now.isoformat()
        expires_at = min(approval_expiry, simulation_expiry).isoformat()
        job_request = {
            "authorization_id": authorization_id,
            "approval_id": approval_id,
            "simulation_id": simulation["simulation_id"],
            "plan_id": simulation["plan_id"],
            "asset_key": simulation["asset_key"],
            "executor_id": simulation["executor_id"],
            "machine_id": machine_id,
            "plan_digest": simulation["plan_digest"],
            "transaction_digest": simulation["transaction_digest"],
            "policy_version": policy_version,
            "transaction": transaction,
        }

        conn.execute(
            """
            INSERT INTO remediation_execution_authorizations(
                authorization_id, approval_id, simulation_id, plan_id, asset_key,
                executor_id, machine_id, plan_digest, transaction_digest,
                policy_version, idempotency_key, actor_type, actor_id,
                comment, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'admin', ?, ?, ?, ?)
            """,
            (
                authorization_id,
                approval_id,
                simulation["simulation_id"],
                simulation["plan_id"],
                simulation["asset_key"],
                simulation["executor_id"],
                machine_id,
                simulation["plan_digest"],
                simulation["transaction_digest"],
                policy_version,
                idempotency_key,
                actor_id,
                comment,
                created_at,
                expires_at,
            ),
        )
        conn.execute(
            """
            INSERT INTO remediation_execution_jobs(
                execution_id, authorization_id, approval_id, simulation_id,
                plan_id, asset_key, executor_id, machine_id, plan_digest,
                transaction_digest, policy_version, idempotency_key, request_json,
                status, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)
            """,
            (
                execution_id,
                authorization_id,
                approval_id,
                simulation["simulation_id"],
                simulation["plan_id"],
                simulation["asset_key"],
                simulation["executor_id"],
                machine_id,
                simulation["plan_digest"],
                simulation["transaction_digest"],
                policy_version,
                idempotency_key,
                _canonical_json(job_request),
                expires_at,
                created_at,
                created_at,
            ),
        )
        _append_audit(
            conn,
            execution_id=execution_id,
            asset_key=simulation["asset_key"],
            event_type="remediation.execution.queued",
            actor_type="admin",
            actor_id=actor_id,
            details={
                "authorization_id": authorization_id,
                "approval_id": approval_id,
                "simulation_id": simulation["simulation_id"],
                "plan_digest": simulation["plan_digest"],
                "transaction_digest": simulation["transaction_digest"],
                "transaction_entries": len(transaction),
                "expires_at": expires_at,
                "execution_commands_available": False,
            },
        )
        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (execution_id,),
        ).fetchone()
        conn.commit()
        return _public_job(row)
    except ExecutionJobError:
        if conn.in_transaction:
            conn.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        if conn.in_transaction:
            conn.rollback()
        raise ExecutionJobError(409, f"Execution job violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def get_execution_job(execution_id: str) -> dict[str, Any] | None:
    conn = storage._connect()
    try:
        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (str(execution_id or ""),),
        ).fetchone()
        return _public_job(row) if row is not None else None
    finally:
        conn.close()


def list_execution_jobs(
    *,
    asset_key: str = "",
    limit: int = 50,
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    conn = storage._connect()
    try:
        if asset_key:
            rows = conn.execute(
                """
                SELECT * FROM remediation_execution_jobs
                WHERE asset_key=?
                ORDER BY created_at DESC, execution_id DESC
                LIMIT ?
                """,
                (asset_key, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM remediation_execution_jobs
                ORDER BY created_at DESC, execution_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [_public_job(row) for row in rows]
    finally:
        conn.close()


def transition_execution_job(
    execution_id: str,
    next_status: ExecutionStatus,
    *,
    actor_type: str,
    actor_id: str,
    expected_status: str | None = None,
    result: dict[str, Any] | None = None,
    error_summary: str = "",
    reconciliation: bool = False,
) -> dict[str, Any]:
    """Apply one guarded state transition and append an audit event.

    Reconciliation is the only path out of interrupted_needs_reconciliation.
    Terminal results are write-once; an interrupted job may still be reconciled.
    """
    next_status = str(next_status)
    if not actor_type or len(actor_type) > 64 or not actor_id or len(actor_id) > 128:
        raise ExecutionJobError(422, "actor_type and actor_id are required and length-bounded")
    if len(str(error_summary or "")) > 1000:
        raise ExecutionJobError(422, "error_summary must not exceed 1000 characters")
    if result is not None and not isinstance(result, dict):
        raise ExecutionJobError(422, "result must be a JSON object")

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (str(execution_id or ""),),
        ).fetchone()
        if row is None:
            raise ExecutionJobError(404, "Execution job not found")

        current = str(row["status"])
        if expected_status and current != expected_status:
            raise ExecutionJobError(409, f"Execution job state changed: expected {expected_status}, found {current}")
        if current == "interrupted_needs_reconciliation":
            if not reconciliation or next_status not in {"succeeded", "failed"}:
                raise ExecutionJobError(409, "Interrupted jobs require an explicit reconciliation decision")
        elif reconciliation:
            raise ExecutionJobError(409, "Reconciliation is only valid for interrupted jobs")
        elif next_status not in _ALLOWED_TRANSITIONS.get(current, set()):
            raise ExecutionJobError(409, f"Invalid execution job transition: {current} -> {next_status}")

        is_final = next_status in _FINAL_STATES
        if result is not None and not is_final:
            raise ExecutionJobError(422, "A result may only be recorded on a terminal transition")
        final_result = result if result is not None else {"status": next_status}
        result_json = _canonical_json(final_result) if is_final else row["result_json"]
        result_digest = _digest(final_result) if is_final else row["result_digest"]
        now_text = _now_text()
        finished_at = now_text if is_final else row["finished_at"]
        started_at = now_text if next_status == "running" and not row["started_at"] else row["started_at"]
        summary = str(error_summary or row["error_summary"] or "")[:1000]

        conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET status=?, updated_at=?, started_at=?, finished_at=?,
                result_json=?, result_digest=?, error_summary=?
            WHERE execution_id=? AND status=?
            """,
            (
                next_status,
                now_text,
                started_at,
                finished_at,
                result_json,
                result_digest,
                summary,
                execution_id,
                current,
            ),
        )
        _append_audit(
            conn,
            execution_id=execution_id,
            asset_key=row["asset_key"],
            event_type="remediation.execution.status_changed",
            actor_type=actor_type,
            actor_id=actor_id,
            details={
                "from": current,
                "to": next_status,
                "result_digest": result_digest if is_final else "",
                "reconciliation": reconciliation,
                "error_summary": summary,
            },
        )
        updated = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (execution_id,),
        ).fetchone()
        conn.commit()
        return _public_job(updated)
    except ExecutionJobError:
        if conn.in_transaction:
            conn.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        if conn.in_transaction:
            conn.rollback()
        raise ExecutionJobError(409, f"Execution state violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def cancel_execution_job(
    execution_id: str,
    *,
    actor_id: str,
) -> dict[str, Any]:
    """Cancel only a queued job; claimed or running work cannot be force-killed."""
    return transition_execution_job(
        execution_id,
        "cancelled",
        actor_type="admin",
        actor_id=actor_id,
        expected_status="queued",
        result={"status": "cancelled", "reason": "cancelled_by_operator"},
    )
