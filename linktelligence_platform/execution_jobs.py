"""Persistence, authorization and lifecycle transitions for APT execution jobs.

This module contains no package-manager subprocess. The separate native
ExecutionHostWorker invokes the guarded installer only after the control plane
and the host-local configuration independently opt in.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError

from cve_researcher.apt_platform import APT_POLICY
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
        "preflight", "blocked", "failed", "stale", "expired",
        "interrupted_needs_reconciliation",
    },
    "preflight": {
        "running", "blocked", "failed", "stale", "expired",
        "interrupted_needs_reconciliation",
    },
    "running": {"verifying", "failed", "interrupted_needs_reconciliation"},
    "verifying": {"succeeded", "failed", "interrupted_needs_reconciliation"},
    "interrupted_needs_reconciliation": {"succeeded", "failed"},
}

_FINAL_STATES = {"succeeded", "failed", "blocked", "stale", "cancelled", "expired"}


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
        "platform": request.get("platform") or {},
        "requested_packages": request.get("requested_packages") or [],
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


def _require_execution_control_plane() -> None:
    """Enable queue/claim/heartbeat APIs without enabling package installation."""
    mode = os.getenv("REMEDIATION_EXECUTION_MODE", "disabled").strip().lower()
    if mode == "disabled":
        raise ExecutionJobError(503, "Remediation execution control plane is disabled")
    if mode != "control_plane":
        raise ExecutionJobError(
            503,
            "Unsupported REMEDIATION_EXECUTION_MODE; only 'control_plane' is available",
        )


def _execution_install_enabled() -> bool:
    """Return true only when control-plane and the independent install flag are enabled."""
    raw = os.getenv("REMEDIATION_APT_INSTALL_ENABLED", "false").strip().lower()
    if raw in {"", "0", "false", "no", "off"}:
        return False
    if raw not in {"1", "true", "yes", "on"}:
        raise ExecutionJobError(
            503, "REMEDIATION_APT_INSTALL_ENABLED must be a boolean value"
        )
    _require_execution_control_plane()
    return True


def _require_execution_install_enabled() -> None:
    if not _execution_install_enabled():
        raise ExecutionJobError(503, "APT package installation is disabled on the server")


def _execution_lease_seconds() -> int:
    try:
        value = int(os.getenv("REMEDIATION_EXECUTION_LEASE_SECONDS", "60"))
    except ValueError as exc:
        raise ExecutionJobError(503, "REMEDIATION_EXECUTION_LEASE_SECONDS is invalid") from exc
    if not 15 <= value <= 300:
        raise ExecutionJobError(
            503, "REMEDIATION_EXECUTION_LEASE_SECONDS must be between 15 and 300"
        )
    return value


def _handle_execution_lease_expiry_locked(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    now: datetime,
    reason: str,
) -> None:
    """Expire pre-install jobs; require reconciliation only after APT may have started."""
    previous_status = str(row["status"])
    if previous_status not in {"claimed", "preflight", "running", "verifying"}:
        return

    now_text = now.isoformat()
    if previous_status in {"claimed", "preflight"}:
        final_result = {
            "status": "expired",
            "reason": reason[:1000],
            "package_transaction_started": False,
        }
        conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET status='expired', updated_at=?, finished_at=?,
                result_json=?, result_digest=?, error_summary=?
            WHERE execution_id=? AND status=?
            """,
            (
                now_text,
                now_text,
                _canonical_json(final_result),
                _digest(final_result),
                reason[:1000],
                row["execution_id"],
                previous_status,
            ),
        )
        _append_audit(
            conn,
            execution_id=row["execution_id"],
            asset_key=row["asset_key"],
            event_type="remediation.execution.expired",
            actor_type="system",
            actor_id="execution_job_api",
            details={
                "reason": reason[:1000],
                "previous_status": previous_status,
                "package_transaction_started": False,
            },
        )
        return

    conn.execute(
        """
        UPDATE remediation_execution_jobs
        SET status='interrupted_needs_reconciliation',
            updated_at=?, error_summary=?
        WHERE execution_id=? AND status=?
        """,
        (now_text, reason[:1000], row["execution_id"], previous_status),
    )
    _append_audit(
        conn,
        execution_id=row["execution_id"],
        asset_key=row["asset_key"],
        event_type="remediation.execution.lease_expired",
        actor_type="system",
        actor_id="execution_job_api",
        details={
            "reason": reason[:1000],
            "previous_status": previous_status,
            "package_transaction_may_have_started": True,
        },
    )


def create_execution_job(
    approval_id: str,
    idempotency_key: str,
    actor_id: str,
    comment: str = "",
) -> dict[str, Any]:
    """Create one immutable execution authorization from a current native approval.

    Queue creation is a separate administrator action after simulation approval.
    It does not itself execute or schedule a package-manager command.
    """
    _require_execution_control_plane()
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
        simulation_request = _load_json(simulation["request_json"], {})
        if (
            not isinstance(simulation_request, dict)
            or simulation_request.get("policy_version") != APT_POLICY
        ):
            raise ExecutionJobError(409, "Simulation uses an unsupported APT execution policy version")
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

        raw_requested_packages = request.get("packages")
        if (
            not isinstance(raw_requested_packages, list)
            or not raw_requested_packages
            or len(raw_requested_packages) > 20
        ):
            raise ExecutionJobError(409, "Approved simulation has no bounded original package selection")
        requested_packages: list[dict[str, str]] = []
        transaction_by_package = {
            str(item.get("package") or ""): item
            for item in transaction
            if isinstance(item, dict)
        }
        try:
            for item in raw_requested_packages:
                if not isinstance(item, dict):
                    raise ValueError("package target is not an object")
                package = str(item.get("package") or "").strip().lower()
                installed_version = str(item.get("installed_version") or "").strip()
                target_version = str(item.get("target_version") or "").strip()
                from .execution_models import ExecutionTarget
                target = ExecutionTarget.model_validate({
                    "package": package,
                    "installed_version": installed_version,
                    "target_version": target_version,
                })
                approved = transaction_by_package.get(target.package)
                if (
                    not isinstance(approved, dict)
                    or approved.get("action") != "upgrade"
                    or approved.get("current_version") != target.installed_version
                    or approved.get("target_version") != target.target_version
                ):
                    raise ValueError(
                        f"requested package {target.package} is not in the approved transaction"
                    )
                requested_packages.append(target.model_dump())
        except (ValueError, ValidationError) as exc:
            raise ExecutionJobError(
                409, f"Approved simulation package selection is malformed: {exc}"
            ) from exc
        requested_packages.sort(key=lambda item: item["package"])

        machine_id = str(request.get("machine_id") or "")
        policy_version = str(request.get("policy_version") or "")
        if not machine_id:
            raise ExecutionJobError(409, "Simulation is missing host identity")
        if policy_version != APT_POLICY:
            raise ExecutionJobError(409, "Simulation uses an unsupported APT execution policy version")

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
            "platform": request["platform"],
            "requested_packages": requested_packages,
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
                "package_installation_requires_dual_opt_in": True,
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
    approval_id: str = "",
    limit: int = 50,
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    conn = storage._connect()
    try:
        filters = []
        values = []
        if asset_key:
            filters.append("asset_key=?")
            values.append(asset_key)
        if approval_id:
            filters.append("approval_id=?")
            values.append(approval_id)
        where = " WHERE " + " AND ".join(filters) if filters else ""
        rows = conn.execute(
            "SELECT * FROM remediation_execution_jobs" + where
            + " ORDER BY created_at DESC, execution_id DESC LIMIT ?",
            (*values, limit),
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



def claim_execution_job(
    enrollment: dict[str, Any],
    machine_id: str,
    claim_id: str,
    worker_version: str = "",
    *,
    execution_requested: bool = False,
) -> dict[str, Any] | None:
    """Claim one host-bound job; executable claims require the independent server opt-in."""
    _require_execution_control_plane()
    if execution_requested:
        _require_execution_install_enabled()
    machine_id = str(machine_id or "").strip()
    worker_version = str(worker_version or "").strip()
    if not machine_id or len(machine_id) > 128:
        raise ExecutionJobError(422, "machine_id must contain 1–128 characters")
    if len(worker_version) > 128:
        raise ExecutionJobError(422, "worker_version must not exceed 128 characters")
    try:
        normalized_claim_id = str(uuid.UUID(str(claim_id)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ExecutionJobError(422, "claim_id must be a valid UUID") from exc
    if machine_id != str(enrollment.get("machine_id") or ""):
        raise ExecutionJobError(403, "Executor machine_id does not match its enrolled host identity")

    from .remediation_jobs import RemediationJobError, _assert_enrollment_active

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _assert_enrollment_active(conn, enrollment)
        except RemediationJobError as exc:
            raise ExecutionJobError(exc.status_code, exc.detail) from exc

        now = _now()
        now_text = now.isoformat()
        lease_expires_at = (now + timedelta(seconds=_execution_lease_seconds())).isoformat()

        expired_queued = conn.execute(
            """
            SELECT * FROM remediation_execution_jobs
            WHERE executor_id=? AND status='queued' AND expires_at<=?
            """,
            (enrollment["executor_id"], now_text),
        ).fetchall()
        for row in expired_queued:
            expired_result = {"status": "expired", "reason": "job_ttl_expired"}
            conn.execute(
                """
                UPDATE remediation_execution_jobs
                SET status='expired', updated_at=?, finished_at=?,
                    result_json=?, result_digest=?
                WHERE execution_id=? AND status='queued'
                """,
                (
                    now_text,
                    now_text,
                    _canonical_json(expired_result),
                    _digest(expired_result),
                    row["execution_id"],
                ),
            )
            _append_audit(
                conn,
                execution_id=row["execution_id"],
                asset_key=row["asset_key"],
                event_type="remediation.execution.expired",
                actor_type="system",
                actor_id="execution_job_api",
                details={"reason": "job_ttl_expired"},
            )

        expired_claims = conn.execute(
            """
            SELECT * FROM remediation_execution_jobs
            WHERE executor_id=? AND status IN ('claimed', 'preflight', 'running', 'verifying')
              AND lease_expires_at IS NOT NULL AND lease_expires_at<=?
            """,
            (enrollment["executor_id"], now_text),
        ).fetchall()
        for row in expired_claims:
            _handle_execution_lease_expiry_locked(
                conn, row, now, "Executor claim lease expired; reconciliation is required"
            )

        active = conn.execute(
            """
            SELECT * FROM remediation_execution_jobs
            WHERE executor_id=? AND asset_key=? AND status IN (
                'claimed', 'preflight', 'running', 'verifying',
                'interrupted_needs_reconciliation'
            )
            ORDER BY created_at DESC LIMIT 1
            """,
            (enrollment["executor_id"], enrollment["asset_key"]),
        ).fetchone()
        if active is not None:
            if (
                active["status"] in {"claimed", "preflight", "running", "verifying"}
                and active["claim_id"] == normalized_claim_id
                and str(active["machine_id"]) == machine_id
            ):
                conn.commit()
                return _public_job(active)
            conn.commit()
            return None

        row = conn.execute(
            """
            SELECT * FROM remediation_execution_jobs
            WHERE executor_id=? AND asset_key=? AND machine_id=?
              AND status='queued' AND expires_at>?
            ORDER BY created_at, execution_id LIMIT 1
            """,
            (enrollment["executor_id"], enrollment["asset_key"], machine_id, now_text),
        ).fetchone()
        if row is None:
            conn.commit()
            return None

        request = _load_json(row["request_json"], {})
        if (
            not isinstance(request, dict)
            or row["policy_version"] != APT_POLICY
            or not request.get("platform")
            or request.get("machine_id") != machine_id
            or request.get("executor_id") != enrollment["executor_id"]
            or request.get("asset_key") != enrollment["asset_key"]
            or request.get("plan_digest") != row["plan_digest"]
            or request.get("transaction_digest") != row["transaction_digest"]
        ):
            stale_result = {"status": "stale", "reason": "request_binding_mismatch"}
            conn.execute(
                """
                UPDATE remediation_execution_jobs
                SET status='stale', updated_at=?, finished_at=?,
                    result_json=?, result_digest=?,
                    error_summary='Stored execution request binding is inconsistent'
                WHERE execution_id=? AND status='queued'
                """,
                (
                    now_text,
                    now_text,
                    _canonical_json(stale_result),
                    _digest(stale_result),
                    row["execution_id"],
                ),
            )
            _append_audit(
                conn,
                execution_id=row["execution_id"],
                asset_key=row["asset_key"],
                event_type="remediation.execution.stale",
                actor_type="system",
                actor_id="execution_job_api",
                details={"reason": "request_binding_mismatch"},
            )
            conn.commit()
            raise ExecutionJobError(409, "Stored execution request is not bound to this executor")

        changed = conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET status='claimed', claim_id=?, worker_version=?,
                claimed_at=?, heartbeat_at=?, lease_expires_at=?, updated_at=?
            WHERE execution_id=? AND status='queued'
            """,
            (
                normalized_claim_id,
                worker_version,
                now_text,
                now_text,
                lease_expires_at,
                now_text,
                row["execution_id"],
            ),
        ).rowcount
        if changed != 1:
            raise ExecutionJobError(409, "Execution job was claimed concurrently")

        conn.execute(
            "UPDATE executor_enrollments SET last_seen_at=? "
            "WHERE executor_id=? AND status='active'",
            (now_text, enrollment["executor_id"]),
        )
        _append_audit(
            conn,
            execution_id=row["execution_id"],
            asset_key=row["asset_key"],
            event_type="remediation.execution.claimed",
            actor_type="executor",
            actor_id=enrollment["executor_id"],
            details={
                "claim_id": normalized_claim_id,
                "worker_version": worker_version,
                "lease_expires_at": lease_expires_at,
                "execution_enabled": bool(execution_requested and _execution_install_enabled()),
            },
        )
        claimed = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (row["execution_id"],),
        ).fetchone()
        conn.commit()
        return _public_job(claimed)
    except ExecutionJobError:
        if conn.in_transaction:
            conn.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        if conn.in_transaction:
            conn.rollback()
        raise ExecutionJobError(409, f"Execution claim violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def heartbeat_execution_job(
    enrollment: dict[str, Any],
    execution_id: str,
    machine_id: str,
    claim_id: str,
) -> dict[str, Any]:
    """Renew a claimed job lease; heartbeat does not start or advance execution."""
    _require_execution_control_plane()
    machine_id = str(machine_id or "").strip()
    try:
        normalized_claim_id = str(uuid.UUID(str(claim_id)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ExecutionJobError(422, "claim_id must be a valid UUID") from exc
    if machine_id != str(enrollment.get("machine_id") or ""):
        raise ExecutionJobError(403, "Executor machine_id does not match its enrolled host identity")

    from .remediation_jobs import RemediationJobError, _assert_enrollment_active

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _assert_enrollment_active(conn, enrollment)
        except RemediationJobError as exc:
            raise ExecutionJobError(exc.status_code, exc.detail) from exc

        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (str(execution_id or ""),),
        ).fetchone()
        if row is None:
            raise ExecutionJobError(404, "Execution job not found")
        if (
            row["executor_id"] != enrollment["executor_id"]
            or row["asset_key"] != enrollment["asset_key"]
            or row["machine_id"] != machine_id
        ):
            raise ExecutionJobError(403, "Execution job is not assigned to this enrolled host")
        if row["claim_id"] != normalized_claim_id:
            raise ExecutionJobError(403, "Execution claim ID does not match")
        if row["status"] not in {"claimed", "preflight", "running", "verifying"}:
            raise ExecutionJobError(409, "Only an active execution claim can receive a heartbeat")

        now = _now()
        now_text = now.isoformat()
        lease_expiry = _parse_time(row["lease_expires_at"])
        job_expiry = _parse_time(row["expires_at"])
        # Authorization expiry prevents a queued/claimed/preflight job from
        # starting. Once APT is running, only its renewable lease governs the
        # worker: a long dpkg transaction must not be interrupted by approval TTL.
        job_expired_before_start = (
            row["status"] in {"claimed", "preflight"}
            and (job_expiry is None or job_expiry <= now)
        )
        if lease_expiry is None or lease_expiry <= now or job_expired_before_start:
            _handle_execution_lease_expiry_locked(
                conn,
                row,
                now,
                "Execution claim lease or pre-start authorization TTL expired",
            )
            conn.commit()
            if row["status"] in {"claimed", "preflight"}:
                raise ExecutionJobError(409, "Execution job expired before package changes began")
            raise ExecutionJobError(409, "Execution claim lease expired; job requires reconciliation")

        next_lease = (now + timedelta(seconds=_execution_lease_seconds())).isoformat()
        conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET heartbeat_at=?, lease_expires_at=?, updated_at=?
            WHERE execution_id=? AND status IN ('claimed', 'preflight', 'running', 'verifying')
              AND claim_id=?
            """,
            (now_text, next_lease, now_text, execution_id, normalized_claim_id),
        )
        conn.execute(
            "UPDATE executor_enrollments SET last_seen_at=? "
            "WHERE executor_id=? AND status='active'",
            (now_text, enrollment["executor_id"]),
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
        raise ExecutionJobError(409, f"Execution heartbeat violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


_EXECUTOR_PHASE_PREVIOUS = {
    "preflight": "claimed",
    "running": "preflight",
    "verifying": "running",
}


def _validate_executor_job_binding(
    row: sqlite3.Row,
    enrollment: dict[str, Any],
    machine_id: str,
    claim_id: str,
) -> None:
    if (
        row["executor_id"] != enrollment.get("executor_id")
        or row["asset_key"] != enrollment.get("asset_key")
        or row["machine_id"] != machine_id
    ):
        raise ExecutionJobError(403, "Execution job is not assigned to this enrolled host")
    if row["claim_id"] != claim_id:
        raise ExecutionJobError(403, "Execution claim ID does not match")


def _assert_active_lease_locked(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    now: datetime,
) -> None:
    lease_expiry = _parse_time(row["lease_expires_at"])
    job_expiry = _parse_time(row["expires_at"])
    job_expired_before_start = (
        row["status"] in {"claimed", "preflight"}
        and (job_expiry is None or job_expiry <= now)
    )
    if lease_expiry is None or lease_expiry <= now or job_expired_before_start:
        _handle_execution_lease_expiry_locked(
            conn,
            row,
            now,
            "Execution claim lease or pre-start authorization TTL expired",
        )
        conn.commit()
        if row["status"] in {"claimed", "preflight"}:
            raise ExecutionJobError(409, "Execution job expired before package changes began")
        raise ExecutionJobError(409, "Execution claim lease expired; job requires reconciliation")


def _mark_execution_job_stale_locked(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    now: datetime,
    reason: str,
) -> None:
    now_text = now.isoformat()
    final_result = {
        "status": "stale",
        "reason": reason[:1000],
        "reapproval_required": True,
    }
    conn.execute(
        """
        UPDATE remediation_execution_jobs
        SET status='stale', updated_at=?, finished_at=?,
            result_json=?, result_digest=?, error_summary=?
        WHERE execution_id=? AND status='preflight'
        """,
        (
            now_text,
            now_text,
            _canonical_json(final_result),
            _digest(final_result),
            reason[:1000],
            row["execution_id"],
        ),
    )
    _append_audit(
        conn,
        execution_id=row["execution_id"],
        asset_key=row["asset_key"],
        event_type="remediation.execution.stale",
        actor_type="system",
        actor_id="execution_job_api",
        details={"reason": reason[:1000], "reapproval_required": True},
    )


def advance_execution_job(
    enrollment: dict[str, Any],
    execution_id: str,
    machine_id: str,
    claim_id: str,
    phase: str,
) -> dict[str, Any]:
    """Advance the Executor through preflight -> running -> verifying."""
    machine_id = str(machine_id or "").strip()
    phase = str(phase or "").strip()
    # Only the transition that starts package changes requires the install gate.
    # Once APT is running, verifying must remain available so an operator can
    # disable new installs without stranding an active dpkg transaction.
    if phase == "running":
        _require_execution_install_enabled()
    else:
        _require_execution_control_plane()
    try:
        normalized_claim_id = str(uuid.UUID(str(claim_id)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ExecutionJobError(422, "claim_id must be a valid UUID") from exc
    if phase not in _EXECUTOR_PHASE_PREVIOUS:
        raise ExecutionJobError(422, "Unsupported executor phase")
    if machine_id != str(enrollment.get("machine_id") or ""):
        raise ExecutionJobError(403, "Executor machine_id does not match its enrolled host identity")

    from .remediation_jobs import (
        APT_SIMULATION_MODE,
        RemediationJobError,
        _assert_enrollment_active,
        _validate_simulation_for_decision,
    )

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _assert_enrollment_active(conn, enrollment)
        except RemediationJobError as exc:
            raise ExecutionJobError(exc.status_code, exc.detail) from exc

        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (str(execution_id or ""),),
        ).fetchone()
        if row is None:
            raise ExecutionJobError(404, "Execution job not found")
        _validate_executor_job_binding(row, enrollment, machine_id, normalized_claim_id)
        now = _now()
        _assert_active_lease_locked(conn, row, now)

        previous = _EXECUTOR_PHASE_PREVIOUS[phase]
        if row["status"] != previous:
            raise ExecutionJobError(
                409, f"Execution phase out of order: expected {previous}, found {row['status']}"
            )
        if phase == "running":
            try:
                authorization = conn.execute(
                    "SELECT * FROM remediation_execution_authorizations WHERE authorization_id=?",
                    (row["authorization_id"],),
                ).fetchone()
                approval = conn.execute(
                    "SELECT * FROM remediation_native_approvals WHERE approval_id=?",
                    (row["approval_id"],),
                ).fetchone()
                simulation = conn.execute(
                    "SELECT * FROM remediation_simulations WHERE simulation_id=?",
                    (row["simulation_id"],),
                ).fetchone()
                if authorization is None or approval is None or simulation is None:
                    raise ExecutionJobError(409, "Execution authorization, approval or simulation no longer exists")
                for field in (
                    "authorization_id", "approval_id", "simulation_id", "plan_id",
                    "asset_key", "executor_id", "machine_id", "plan_digest",
                    "transaction_digest", "policy_version", "expires_at",
                ):
                    if authorization[field] != row[field]:
                        raise ExecutionJobError(409, f"Execution authorization binding changed: {field}")
                approval_expiry = _parse_time(approval["expires_at"])
                simulation_expiry = _parse_time(simulation["expires_at"])
                authorization_expiry = _parse_time(authorization["expires_at"])
                if (
                    approval["decision"] != "approved"
                    or approval["approval_scope"] != "simulation_only"
                    or approval["plan_digest"] != row["plan_digest"]
                    or approval["transaction_digest"] != row["transaction_digest"]
                    or approval["simulation_id"] != row["simulation_id"]
                    or approval_expiry is None or approval_expiry <= now
                    or simulation["status"] != "passed"
                    or simulation["executor_mode"] != APT_SIMULATION_MODE
                    or simulation["plan_id"] != row["plan_id"]
                    or simulation["asset_key"] != row["asset_key"]
                    or simulation["executor_id"] != row["executor_id"]
                    or simulation["plan_digest"] != row["plan_digest"]
                    or simulation["transaction_digest"] != row["transaction_digest"]
                    or simulation_expiry is None or simulation_expiry <= now
                    or authorization_expiry is None or authorization_expiry <= now
                    or row["policy_version"] != APT_POLICY
                ):
                    raise ExecutionJobError(409, "Approved execution authorization has expired or changed")
                _validate_simulation_for_decision(
                    conn,
                    simulation,
                    APT_SIMULATION_MODE,
                )
            except (ExecutionJobError, RemediationJobError) as exc:
                reason = str(getattr(exc, "detail", "") or exc)
                _mark_execution_job_stale_locked(conn, row, now, reason)
                conn.commit()
                raise ExecutionJobError(
                    409, f"Execution authorization became stale before APT start: {reason}"
                ) from exc
        now_text = now.isoformat()
        next_lease = (now + timedelta(seconds=_execution_lease_seconds())).isoformat()
        started_at = now_text if phase == "running" and not row["started_at"] else row["started_at"]
        conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET status=?, started_at=?, heartbeat_at=?, lease_expires_at=?, updated_at=?
            WHERE execution_id=? AND status=? AND claim_id=?
            """,
            (
                phase,
                started_at,
                now_text,
                next_lease,
                now_text,
                execution_id,
                previous,
                normalized_claim_id,
            ),
        )
        conn.execute(
            "UPDATE executor_enrollments SET last_seen_at=? "
            "WHERE executor_id=? AND status='active'",
            (now_text, enrollment["executor_id"]),
        )
        _append_audit(
            conn,
            execution_id=execution_id,
            asset_key=row["asset_key"],
            event_type="remediation.execution.phase_changed",
            actor_type="executor",
            actor_id=enrollment["executor_id"],
            details={"from": previous, "to": phase, "lease_expires_at": next_lease},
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
        raise ExecutionJobError(409, f"Execution phase violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def submit_execution_job_result(
    enrollment: dict[str, Any],
    execution_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Persist one authenticated result, with idempotent terminal submission."""
    _require_execution_control_plane()
    if not isinstance(payload, dict):
        raise ExecutionJobError(422, "Execution result must be an object")

    machine_id = str(payload.get("machine_id") or "").strip()
    try:
        normalized_claim_id = str(uuid.UUID(str(payload.get("claim_id") or "")))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ExecutionJobError(422, "claim_id must be a valid UUID") from exc
    if machine_id != str(enrollment.get("machine_id") or ""):
        raise ExecutionJobError(403, "Executor machine_id does not match its enrolled host identity")

    status = str(payload.get("status") or "")
    allowed_results = {
        "succeeded", "failed", "blocked", "stale", "interrupted_needs_reconciliation"
    }
    if status not in allowed_results:
        raise ExecutionJobError(422, "Unsupported execution result status")

    transaction_digest = str(payload.get("transaction_digest") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", transaction_digest):
        raise ExecutionJobError(422, "transaction_digest must be a SHA-256 digest")

    # Normalize and bound all client result fields before touching the database.
    result = {
        "status": status,
        "transaction_digest": transaction_digest,
        "packages": payload.get("packages") or [],
        "blocked_reasons": payload.get("blocked_reasons") or [],
        "error_summary": str(payload.get("error_summary") or "")[:1000],
        "apt_exit_code": payload.get("apt_exit_code"),
        "apt_output": str(payload.get("apt_output") or "")[:8000],
        "dpkg_audit": str(payload.get("dpkg_audit") or "")[:8000],
    }
    if not isinstance(result["packages"], list) or len(result["packages"]) > 100:
        raise ExecutionJobError(422, "packages must be a list of at most 100 records")
    if not isinstance(result["blocked_reasons"], list) or len(result["blocked_reasons"]) > 20:
        raise ExecutionJobError(422, "blocked_reasons must be a list of at most 20 entries")
    if any(not isinstance(item, dict) for item in result["packages"]):
        raise ExecutionJobError(422, "Package result entry is malformed")
    if any(not isinstance(item, str) or len(item) > 1000 for item in result["blocked_reasons"]):
        raise ExecutionJobError(422, "blocked_reasons entries must be strings of at most 1000 characters")
    candidate_digest = _digest(result)

    from .remediation_jobs import RemediationJobError, _assert_enrollment_active

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _assert_enrollment_active(conn, enrollment)
        except RemediationJobError as exc:
            raise ExecutionJobError(exc.status_code, exc.detail) from exc

        row = conn.execute(
            "SELECT * FROM remediation_execution_jobs WHERE execution_id=?",
            (str(execution_id or ""),),
        ).fetchone()
        if row is None:
            raise ExecutionJobError(404, "Execution job not found")
        _validate_executor_job_binding(row, enrollment, machine_id, normalized_claim_id)

        # A retry after a lost HTTP response must not change the result or repeat work.
        if row["status"] in _FINAL_STATES:
            if row["status"] == status and row["result_digest"] == candidate_digest:
                conn.commit()
                return _public_job(row)
            raise ExecutionJobError(409, "Execution job already has a different terminal result")

        if row["status"] == "interrupted_needs_reconciliation":
            previous_event = conn.execute(
                """
                SELECT details_json FROM remediation_audit_events
                WHERE aggregate_type='execution' AND aggregate_id=?
                  AND event_type='remediation.execution.result_submitted'
                ORDER BY event_id DESC LIMIT 1
                """,
                (execution_id,),
            ).fetchone()
            previous_details = _load_json(
                previous_event["details_json"] if previous_event else "",
                {},
            )
            if (
                status == "interrupted_needs_reconciliation"
                and previous_details.get("provisional_result") == result
            ):
                conn.commit()
                return _public_job(row)
            raise ExecutionJobError(409, "Interrupted jobs require administrator reconciliation")

        if row["status"] not in {"claimed", "preflight", "running", "verifying"}:
            raise ExecutionJobError(409, "Execution job is not active")

        now = _now()
        _assert_active_lease_locked(conn, row, now)
        current = str(row["status"])
        allowed_from = {
            "succeeded": {"verifying"},
            "stale": {"claimed", "preflight"},
            "blocked": {"claimed", "preflight"},
            "failed": {"claimed", "preflight", "running", "verifying"},
            "interrupted_needs_reconciliation": {"running", "verifying"},
        }
        if current not in allowed_from[status]:
            raise ExecutionJobError(
                409, f"Result {status} is not valid from execution state {current}"
            )

        request = _load_json(row["request_json"], {})
        transaction = request.get("transaction") if isinstance(request, dict) else None
        if status == "succeeded":
            if transaction_digest != row["transaction_digest"]:
                raise ExecutionJobError(409, "Successful result transaction digest differs from approval")
            packages = result["packages"]
            if not isinstance(transaction, list) or not packages:
                raise ExecutionJobError(422, "Successful result must include verified package records")
            expected = {
                str(item.get("package")): str(item.get("target_version"))
                for item in transaction if isinstance(item, dict)
            }
            observed: dict[str, dict[str, Any]] = {}
            for item in packages:
                name = str(item.get("package") or "")
                if not name or name in observed:
                    raise ExecutionJobError(422, "Package result contains a missing or duplicate name")
                observed[name] = item
            if set(observed) != set(expected):
                raise ExecutionJobError(409, "Successful result must verify every approved transaction package")
            for name, target in expected.items():
                item = observed[name]
                if (
                    item.get("expected_version") != target
                    or item.get("observed_version") != target
                    or item.get("status") != "updated"
                ):
                    raise ExecutionJobError(
                        409, f"Successful result did not verify approved version for {name}"
                    )
            if payload.get("apt_exit_code") != 0 or payload.get("dpkg_audit") != "clean":
                raise ExecutionJobError(409, "Successful result requires APT exit code 0 and clean DPKG audit")
            if result["error_summary"] or result["blocked_reasons"]:
                raise ExecutionJobError(409, "Successful result cannot contain errors or blocked reasons")

        now_text = now.isoformat()
        error_summary = result["error_summary"]
        if not error_summary and result["blocked_reasons"]:
            error_summary = str(result["blocked_reasons"][0])[:1000]
        is_interrupted = status == "interrupted_needs_reconciliation"

        # Interrupted evidence belongs in append-only audit. The write-once result
        # slot remains empty until an administrator explicitly reconciles the job.
        result_json = row["result_json"] if is_interrupted else _canonical_json(result)
        result_digest = row["result_digest"] if is_interrupted else candidate_digest
        finished_at = row["finished_at"] if is_interrupted else now_text
        conn.execute(
            """
            UPDATE remediation_execution_jobs
            SET status=?, updated_at=?, finished_at=?, result_json=?,
                result_digest=?, error_summary=?
            WHERE execution_id=? AND status=? AND claim_id=?
            """,
            (
                status,
                now_text,
                finished_at,
                result_json,
                result_digest,
                error_summary,
                execution_id,
                current,
                normalized_claim_id,
            ),
        )
        _append_audit(
            conn,
            execution_id=execution_id,
            asset_key=row["asset_key"],
            event_type="remediation.execution.result_submitted",
            actor_type="executor",
            actor_id=enrollment["executor_id"],
            details={
                "from": current,
                "to": status,
                "transaction_digest": transaction_digest,
                "result_digest": "" if is_interrupted else candidate_digest,
                "provisional_result": result if is_interrupted else {},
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
        raise ExecutionJobError(409, f"Execution result violates a storage constraint: {exc}") from exc
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

