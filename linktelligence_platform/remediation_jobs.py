"""Remediation simulation job workflow for mock and native APT simulation modes.

This control-plane module never launches subprocesses or runs APT/DPKG. Host-side
simulation is performed by the separate native worker in cve_researcher.host_executor.
No package-install execution capability exists in this release.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Header, HTTPException

from cve_researcher.apt_platform import APT_POLICY, apt_platform
from . import storage
from .remediation import _ensure_plan_table, _normalize_architecture, _is_deb_finding


MOCK_MODE = "mock"
APT_SIMULATION_MODE = "apt_simulation"
SIMULATION_TTL_SECONDS = 3600
DEFAULT_APPROVAL_TTL_SECONDS = 900
DEFAULT_APT_MAX_AGE_SECONDS = 86400


class RemediationJobError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _require_executor_mode() -> str:
    mode = os.getenv("REMEDIATION_EXECUTOR_MODE", "disabled").strip().lower()
    if mode not in {MOCK_MODE, APT_SIMULATION_MODE}:
        raise RemediationJobError(
            503,
            "Remediation Executor is disabled. Enable mock or apt_simulation mode explicitly.",
        )
    return mode


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_text() -> str:
    return _now().isoformat()


def _add_seconds(value: datetime, seconds: int) -> str:
    return (value + timedelta(seconds=seconds)).isoformat()


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _load_json(value: Any, default: Any) -> Any:
    try:
        parsed = json.loads(value or "")
    except (TypeError, json.JSONDecodeError):
        return default
    return parsed


def _audit(
    conn,
    *,
    aggregate_type: str,
    aggregate_id: str,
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
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            aggregate_type,
            aggregate_id,
            asset_key,
            event_type,
            actor_type,
            actor_id,
            _canonical_json(details or {}),
            _now_text(),
        ),
    )


def _executor_public(row: Any) -> dict[str, Any]:
    return {
        "executor_id": row["executor_id"],
        "asset_key": row["asset_key"],
        "machine_id": row["machine_id"],
        "status": row["status"],
        "created_at": row["created_at"],
        "last_seen_at": row["last_seen_at"],
        "revoked_at": row["revoked_at"],
    }


def _simulation_public(row: Any) -> dict[str, Any]:
    return {
        "simulation_id": row["simulation_id"],
        "plan_id": row["plan_id"],
        "asset_key": row["asset_key"],
        "executor_id": row["executor_id"],
        "simulation_mode": row["simulation_mode"],
        "executor_mode": row["executor_mode"] or MOCK_MODE,
        "status": row["status"],
        "idempotency_key": row["idempotency_key"],
        "plan_digest": row["plan_digest"],
        "request": _load_json(row["request_json"], {}),
        "result": _load_json(row["result_json"], {}),
        "transaction_digest": row["transaction_digest"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "expires_at": row["expires_at"],
        "claimed_at": row["claimed_at"],
        "finished_at": row["finished_at"],
        "execution_enabled": False,
    }


def _get_machine_id(conn, asset_key: str) -> str:
    rows = conn.execute(
        """
        SELECT alias_value FROM asset_aliases
        WHERE asset_key=? AND alias_type='machine_id'
        ORDER BY created_at DESC, alias_value
        """,
        (asset_key,),
    ).fetchall()
    identities = list(dict.fromkeys(str(row["alias_value"] or "") for row in rows))
    # Multiple machine IDs for one asset are ambiguous. Refuse enrollment/simulation
    # rather than silently selecting a stale identity.
    if len(identities) != 1:
        return ""
    return identities[0]


def _asset_platform(asset, metadata: dict[str, Any]) -> dict[str, str]:
    return apt_platform(
        metadata.get("os_id"), asset["os_version"], metadata.get("os_codename"),
        _normalize_architecture(asset["architecture"]),
    )


def enroll_executor(asset_key: str) -> dict[str, Any]:
    """Issue a one-time host-scoped token. Raw token material is never persisted."""
    active_mode = _require_executor_mode()
    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        asset = conn.execute(
            "SELECT asset_key, os_name, os_version, architecture, metadata_json "
            "FROM assets WHERE asset_key=?",
            (asset_key,),
        ).fetchone()
        if asset is None:
            raise RemediationJobError(404, "Asset not found")
        if active_mode == APT_SIMULATION_MODE:
            metadata = _load_json(asset["metadata_json"], {})
            try:
                _asset_platform(asset, metadata)
            except ValueError as exc:
                raise RemediationJobError(422, str(exc)) from exc
        machine_id = _get_machine_id(conn, asset_key)
        if not machine_id:
            raise RemediationJobError(
                409, "Executor enrollment requires a stable machine_id alias for this asset"
            )
        active = conn.execute(
            "SELECT executor_id FROM executor_enrollments "
            "WHERE asset_key=? AND status='active'",
            (asset_key,),
        ).fetchone()
        if active:
            raise RemediationJobError(409, "An active executor is already enrolled for this asset")

        executor_id = str(uuid.uuid4())
        token = secrets.token_urlsafe(32)
        now = _now_text()
        conn.execute(
            """
            INSERT INTO executor_enrollments(
                executor_id, asset_key, machine_id, token_sha256,
                status, created_at, last_seen_at, revoked_at
            ) VALUES (?, ?, ?, ?, 'active', ?, NULL, NULL)
            """,
            (executor_id, asset_key, machine_id, _token_digest(token), now),
        )
        _audit(
            conn,
            aggregate_type="executor",
            aggregate_id=executor_id,
            asset_key=asset_key,
            event_type="executor.enrolled",
            actor_type="admin",
            actor_id="admin_api_key",
            details={"credential_delivery": "one_time_response", "mode": active_mode},
        )
        row = conn.execute(
            "SELECT * FROM executor_enrollments WHERE executor_id=?", (executor_id,)
        ).fetchone()
        conn.commit()
        return {**_executor_public(row), "token": token, "token_warning": "Shown once; only its SHA-256 digest is stored."}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def revoke_executor(executor_id: str) -> dict[str, Any]:
    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM executor_enrollments WHERE executor_id=?", (executor_id,)
        ).fetchone()
        if row is None:
            raise RemediationJobError(404, "Executor enrollment not found")
        if row["status"] == "active":
            now = _now_text()
            conn.execute(
                "UPDATE executor_enrollments SET status='revoked', revoked_at=? "
                "WHERE executor_id=? AND status='active'",
                (now, executor_id),
            )
            pending_jobs = conn.execute(
                "SELECT simulation_id, asset_key FROM remediation_simulations "
                "WHERE executor_id=? AND status IN ('queued', 'running')",
                (executor_id,),
            ).fetchall()
            for job in pending_jobs:
                conn.execute(
                    "UPDATE remediation_simulations SET status='failed', updated_at=?, finished_at=? "
                    "WHERE simulation_id=? AND status IN ('queued', 'running')",
                    (now, now, job["simulation_id"]),
                )
                _audit(
                    conn,
                    aggregate_type="simulation",
                    aggregate_id=job["simulation_id"],
                    asset_key=job["asset_key"],
                    event_type="remediation.simulation.failed",
                    actor_type="system",
                    actor_id="remediation_jobs",
                    details={"reason": "executor_enrollment_revoked"},
                )
            _audit(
                conn,
                aggregate_type="executor",
                aggregate_id=executor_id,
                asset_key=row["asset_key"],
                event_type="executor.revoked",
                actor_type="admin",
                actor_id="admin_api_key",
            )
        updated = conn.execute(
            "SELECT * FROM executor_enrollments WHERE executor_id=?", (executor_id,)
        ).fetchone()
        conn.commit()
        return _executor_public(updated)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def authenticate_executor(token: str | None) -> dict[str, Any] | None:
    if not token or len(token) > 256:
        return None
    token_hash = _token_digest(token)
    conn = storage._connect()
    try:
        row = conn.execute(
            "SELECT * FROM executor_enrollments "
            "WHERE token_sha256=? AND status='active'",
            (token_hash,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _assert_enrollment_active(conn, enrollment: dict[str, Any]) -> None:
    row = conn.execute(
        """
        SELECT 1 FROM executor_enrollments
        WHERE executor_id=? AND asset_key=? AND machine_id=?
          AND token_sha256=? AND status='active'
        """,
        (
            enrollment.get("executor_id"),
            enrollment.get("asset_key"),
            enrollment.get("machine_id"),
            enrollment.get("token_sha256"),
        ),
    ).fetchone()
    if row is None:
        raise RemediationJobError(401, "Executor enrollment is revoked or no longer active")


def require_executor(
    x_executor_token: str | None = Header(default=None, alias="X-Executor-Token"),
) -> dict[str, Any]:
    try:
        _require_executor_mode()
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    enrollment = authenticate_executor(x_executor_token)
    if enrollment is None:
        raise HTTPException(status_code=401, detail="Invalid or missing executor token")
    return enrollment


def apt_max_age_seconds() -> int:
    try:
        max_age = int(os.getenv(
            "REMEDIATION_APT_MAX_AGE_SECONDS", str(DEFAULT_APT_MAX_AGE_SECONDS)
        ))
    except ValueError:
        raise RemediationJobError(503, "REMEDIATION_APT_MAX_AGE_SECONDS is invalid")
    return max(60, min(max_age, 7 * 86400))


def _executor_status(last_seen, now):
    stamp = _parse_time(last_seen)
    if not stamp:
        return "never_connected"
    age = (now - stamp).total_seconds()
    return "online" if age < 60 else "delayed" if age <= 180 else "offline"


def _refresh_snapshot(conn, asset_key, machine_id):
    if not machine_id or _get_machine_id(conn, asset_key) != machine_id:
        raise RemediationJobError(409, "Executor identity changed")
    asset = conn.execute("SELECT * FROM assets WHERE asset_key=?", (asset_key,)).fetchone()
    metadata = _load_json(asset["metadata_json"], {})
    try:
        platform = _asset_platform(asset, metadata)
    except ValueError as exc:
        raise RemediationJobError(422, str(exc)) from exc

    names = set()
    for row in conn.execute(
        "SELECT package, raw_json FROM platform_findings WHERE asset_key=? "
        "AND source='grype' AND status='open'", (asset_key,),
    ):
        raw = _load_json(row["raw_json"], {})
        name = row["package"]
        if isinstance(raw, dict) and _is_deb_finding(raw) and len(name) <= 255 and re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?", name):
            names.add(name)
    if not 1 <= len(names) <= 3000:
        raise RemediationJobError(422, "Для обновления требуется от 1 до 3000 известных пакетов Debian")
    snapshot = {
        "platform": platform, "packages": sorted(names),
        "revision": _digest([asset["last_agent_seen"], metadata.get("apt_policy")]),
    }
    return snapshot, metadata


def queue_apt_refresh(asset_key: str) -> dict[str, Any]:
    if _require_executor_mode() != APT_SIMULATION_MODE:
        raise RemediationJobError(409, "APT refresh requires apt_simulation")
    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT executor_id, machine_id FROM executor_enrollments "
            "WHERE asset_key=? AND status='active'", (asset_key,),
        ).fetchone()
        if not row:
            raise RemediationJobError(409, "Нет активной регистрации Executor")
        eid = row["executor_id"]
        now = _now()
        pending = conn.execute(
            "SELECT refresh_id, status FROM apt_refreshes WHERE executor_id=? "
            "AND status IN ('queued','running') AND expires_at>?", (eid, now.isoformat()),
        ).fetchone()
        if pending:
            return dict(pending)
        snapshot, _ = _refresh_snapshot(conn, asset_key, row["machine_id"])
        rid = str(uuid.uuid4())
        # Retain only the latest request per enrollment. Audit events retain history.
        conn.execute(
            "INSERT OR REPLACE INTO apt_refreshes "
            "(executor_id,refresh_id,status,snapshot,created_at,expires_at,updated_at) "
            "VALUES (?,?,'queued',?,?,?,?)",
            (eid, rid, _canonical_json(snapshot), now.isoformat(), _add_seconds(now, 600), now.isoformat()),
        )
        _audit(conn, aggregate_type="apt_refresh", aggregate_id=rid, asset_key=asset_key,
               event_type="apt_refresh.queued", actor_type="admin", actor_id=configured_admin_principal(),
               details={"count": len(snapshot["packages"])})
        conn.commit()
        return {"refresh_id": rid, "status": "queued"}
    finally:
        conn.close()


def finish_apt_refresh(enrollment, refresh_id, payload):
    if _require_executor_mode() != APT_SIMULATION_MODE:
        raise RemediationJobError(409, "APT refresh disabled")
    if payload.machine_id != enrollment["machine_id"]:
        raise RemediationJobError(403, "Wrong machine")
    eid, key = enrollment["executor_id"], enrollment["asset_key"]
    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _assert_enrollment_active(conn, enrollment)
        now = _now_text()
        job = conn.execute(
            "SELECT snapshot FROM apt_refreshes WHERE executor_id=? AND refresh_id=? "
            "AND status='running' AND expires_at>?", (eid, refresh_id, now),
        ).fetchone()
        if not job:
            raise RemediationJobError(409, "No matching live APT refresh")
        snapshot = json.loads(job["snapshot"])
        state = "failed"
        if not payload.error:
            if set(payload.packages) != set(snapshot["packages"]):
                raise RemediationJobError(422, "APT package set differs from request")
            current, metadata = _refresh_snapshot(conn, key, payload.machine_id)
            if snapshot != current:
                state = "superseded"
            else:
                packages = {}
                for name, pair in payload.packages.items():
                    installed, candidate = pair.installed_version, pair.candidate_version
                    status = ("not_installed" if not installed else "no_candidate" if not candidate
                              else "current" if installed == candidate else "candidate_available")
                    packages[name] = {**pair.model_dump(), "status": status}
                metadata["apt_policy"] = {
                    "source": "apt-cache", "status": "checked", "checked_at": now,
                    "architecture": snapshot["platform"]["architecture"], "packages": packages,
                    "checked_package_count": len(packages), "requested_package_count": len(packages),
                    "truncated": False, "refresh_id": refresh_id,
                }
                conn.execute("UPDATE assets SET metadata_json=? WHERE asset_key=?",
                             (_canonical_json(metadata), key))
                state = "completed"
        conn.execute("UPDATE apt_refreshes SET status=?,error=?,updated_at=? WHERE refresh_id=?",
                     (state, payload.error, now, refresh_id))
        _audit(conn, aggregate_type="apt_refresh", aggregate_id=refresh_id, asset_key=key,
               event_type="apt_refresh." + state, actor_type="executor", actor_id=eid,
               details={"error": payload.error})
        conn.commit()
        return {"status": state}
    finally:
        conn.close()


def annotate_remediation_status(items: list[dict[str, Any]]) -> None:
    """Expose current readiness without changing saved plan or report data."""
    if not items:
        return
    mode = os.getenv("REMEDIATION_EXECUTOR_MODE", "disabled").strip().lower()
    try:
        max_age = apt_max_age_seconds()
    except RemediationJobError:
        max_age = None
    now = _now()

    def freshness(value):
        stamp = _parse_time(value)
        if not stamp or max_age is None:
            return "unknown"
        age = (now - stamp).total_seconds()
        return "future" if age < -60 else "stale" if age > max_age else "fresh"

    keys = [item["asset_key"] for item in items]
    conn = storage._connect()
    try:
        # Keep machine IDs and credentials out of the readiness response.
        rows = conn.execute(f"""
            SELECT e.asset_key, e.last_seen_at, r.refresh_id, r.status AS refresh_status,
                   r.error, r.expires_at, r.updated_at,
                   COUNT(DISTINCT a.alias_value) AS identities,
                   MAX(a.alias_value = e.machine_id) AS matched
            FROM executor_enrollments e
            LEFT JOIN apt_refreshes r ON r.executor_id=e.executor_id
            LEFT JOIN asset_aliases a ON a.asset_key=e.asset_key AND a.alias_type='machine_id'
            WHERE e.status='active' AND e.asset_key IN ({",".join("?" for _ in keys)})
            GROUP BY e.asset_key
        """, keys).fetchall()
    finally:
        conn.close()
    registrations = {r["asset_key"]: r for r in rows}
    for item in items:
        row = registrations.get(item["asset_key"])
        policy = item["metadata"].get("apt_policy") or {}
        if not isinstance(policy, dict):
            policy = {}
        registration = "not_enrolled"
        if row:
            registration = "enrolled" if row["identities"] == 1 and row["matched"] else "identity_mismatch"
        refresh = None
        if row and row["refresh_id"]:
            state = row["refresh_status"]
            if state in {"queued", "running"} and row["expires_at"] <= now.isoformat():
                state = "expired"
            refresh = {"refresh_id": row["refresh_id"], "status": state,
                       "error": row["error"], "updated_at": row["updated_at"]}
        item["remediation_readiness"] = {
            "apt_refresh": refresh,
            "executor_status": _executor_status(row["last_seen_at"], now) if row else None,
            "executor_mode": mode if mode in {MOCK_MODE, APT_SIMULATION_MODE, "disabled"} else "invalid",
            "registration": registration,
            "executor_last_seen": row["last_seen_at"] if row else None,
            "max_age_seconds": max_age,
            "agent_freshness": freshness(item.get("last_agent_seen")),
            "apt_freshness": freshness(policy.get("checked_at")),
        }


def _validate_plan_current(
    conn, plan: dict[str, Any], mode: str,
) -> tuple[str, dict[str, Any]]:
    """Fail closed unless plan, APT snapshot, findings and enrolled host still agree."""
    asset_key = str(plan.get("asset", {}).get("asset_key") or "")
    if not asset_key:
        raise RemediationJobError(422, "Plan has no asset identity")
    asset = conn.execute(
        "SELECT * FROM assets WHERE asset_key=?", (asset_key,)
    ).fetchone()
    if asset is None:
        raise RemediationJobError(409, "Plan asset no longer exists")

    machine_id = _get_machine_id(conn, asset_key)
    if not machine_id:
        raise RemediationJobError(409, "Asset has no stable machine_id identity")

    if str(plan.get("status")) != "draft" or plan.get("execution_enabled") is not False:
        raise RemediationJobError(409, "Only non-executable draft plans can be simulated")

    current_arch = _normalize_architecture(asset["architecture"])
    planned_arch = _normalize_architecture(plan.get("asset", {}).get("architecture"))
    if not current_arch or current_arch != planned_arch:
        raise RemediationJobError(409, "Asset architecture changed since the plan was created")

    metadata = _load_json(asset["metadata_json"], {})
    binding = {}
    if mode == APT_SIMULATION_MODE:
        try:
            platform = _asset_platform(asset, metadata)
            planned = _asset_platform(plan["asset"], plan["asset"])
        except ValueError as exc:
            raise RemediationJobError(409, str(exc)) from exc
        if planned != platform:
            raise RemediationJobError(409, "Operating system changed since the plan was created")
        binding["platform"] = platform
    apt_policy = metadata.get("apt_policy") if isinstance(metadata.get("apt_policy"), dict) else {}
    if str(apt_policy.get("status") or "").lower() != "checked":
        raise RemediationJobError(409, "Current host APT metadata is not checked")

    checked_at = str(apt_policy.get("checked_at") or "")
    planned_checked_at = str(plan.get("asset", {}).get("apt_policy_checked_at") or "")
    if not checked_at or checked_at != planned_checked_at:
        raise RemediationJobError(409, "APT metadata changed since the plan was created; create a fresh plan")

    checked_time = _parse_time(checked_at)
    if checked_time is None:
        raise RemediationJobError(409, "APT metadata timestamp is invalid")
    max_age = apt_max_age_seconds()
    age_seconds = (_now() - checked_time).total_seconds()
    if age_seconds < -60 or age_seconds > max_age:
        raise RemediationJobError(409, "APT metadata is stale; refresh inventory and create a fresh plan")

    apt_arch = _normalize_architecture(apt_policy.get("architecture"))
    if apt_arch != current_arch:
        raise RemediationJobError(409, "APT architecture no longer matches the enrolled host")

    packages = apt_policy.get("packages") if isinstance(apt_policy.get("packages"), dict) else {}
    finding_keys: list[str] = []
    package_targets: list[dict[str, Any]] = []

    for item in plan.get("items") or []:
        if (
            item.get("proposed_operation") != "apt_package_upgrade"
            or item.get("remediation_status") != "fix_available"
            or item.get("apt_identity_verified") is not True
        ):
            raise RemediationJobError(
                422, "Simulation accepts only identity-verified fix_available package upgrades"
            )
        package = str(item.get("package") or "")
        installed = str(item.get("installed_version") or "")
        apt_package = packages.get(package)
        if not isinstance(apt_package, dict):
            raise RemediationJobError(409, f"APT metadata no longer contains package {package}")
        apt_installed = str(apt_package.get("installed_version") or "")
        candidate = str(apt_package.get("candidate_version") or "")
        if (
            not installed
            or apt_installed != installed
            or apt_installed != str(item.get("apt_installed_version") or "")
            or candidate != str(item.get("apt_candidate_version") or "")
            or not candidate
            or str(apt_package.get("status") or "") != "candidate_available"
        ):
            raise RemediationJobError(
                409, f"Installed version or APT candidate changed for {package}; create a fresh plan"
            )

        vulnerability_entries = item.get("vulnerabilities") or []
        statuses = {
            str(entry.get("remediation", {}).get("status") or "")
            for entry in vulnerability_entries
        }
        if not statuses or not statuses.issubset({"fix_available", "not_applicable"}):
            raise RemediationJobError(
                422, f"Package {package} contains a vulnerability without confirmed remediation"
            )
        if "fix_available" not in statuses:
            raise RemediationJobError(422, f"Package {package} has no confirmed fix")

        item_keys = [str(value) for value in (item.get("finding_keys") or [])]
        nested_keys = [
            str(entry.get("finding_key") or "")
            for entry in vulnerability_entries
        ]
        if not item_keys or set(item_keys) != set(nested_keys) or len(item_keys) != len(set(item_keys)):
            raise RemediationJobError(409, f"Finding selection for {package} is inconsistent")
        finding_keys.extend(item_keys)
        package_targets.append({
            "package": package,
            "installed_version": installed,
            "target_version": candidate,
            "finding_keys": sorted(item_keys),
        })

    if not package_targets or len(finding_keys) != len(set(finding_keys)):
        raise RemediationJobError(422, "Plan contains no packages or duplicate finding keys")

    placeholders = ",".join("?" for _ in finding_keys)
    finding_rows = conn.execute(
        f"SELECT * FROM platform_findings WHERE asset_key=? AND finding_key IN ({placeholders})",
        (asset_key, *finding_keys),
    ).fetchall()
    by_key = {str(row["finding_key"]): row for row in finding_rows}
    if set(by_key) != set(finding_keys):
        raise RemediationJobError(409, "One or more selected findings no longer exist")

    for item in plan["items"]:
        for entry in item["vulnerabilities"]:
            key = str(entry["finding_key"])
            row = by_key.get(key)
            remediation = entry.get("remediation") or {}
            if (
                row is None
                or str(row["source"]).lower() != "grype"
                or str(row["finding_type"]).lower() != "vulnerability"
                or str(row["status"]).lower() != "open"
                or str(row["package"]) != str(item["package"])
                or str(row["installed_version"]) != str(item["installed_version"])
                or str(row["vulnerability_id"]).upper() != str(entry["vulnerability_id"]).upper()
            ):
                raise RemediationJobError(409, "Selected findings changed or are no longer open")
            current_fixed = _load_json(row["fixed_versions_json"], [])
            planned_fixed = remediation.get("grype_fixed_versions") or []
            if current_fixed != planned_fixed:
                raise RemediationJobError(409, "Grype fixed-version evidence changed; create a fresh plan")

            raw_finding = _load_json(row["raw_json"], {})
            package_type = str(raw_finding.get("package_type") or "").strip().lower()
            purl = str(raw_finding.get("purl") or "").strip()
            is_deb = package_type in {"deb", "debian"} or (
                package_type in {"", "unknown"} and purl.lower().startswith("pkg:deb/")
            )
            if not is_deb or not purl.lower().startswith("pkg:deb/"):
                raise RemediationJobError(409, "Grype package type changed; APT identity is no longer verified")

            purl_arch = ""
            for qualifier in purl.partition("?")[2].split("&"):
                name, separator, value = qualifier.partition("=")
                if separator and name.lower() == "arch":
                    purl_arch = value.strip().lower()
                    break
            normalized_purl_arch = _normalize_architecture(purl_arch)
            if not purl_arch or normalized_purl_arch not in {"all", current_arch}:
                raise RemediationJobError(409, "Grype package architecture changed; APT identity is no longer verified")

            current_fix_state = str(raw_finding.get("fix_state") or "unknown").strip().lower()
            planned_fix_state = str(remediation.get("grype_fix_state") or "unknown").strip().lower()
            if current_fix_state != planned_fix_state:
                raise RemediationJobError(409, "Grype fix state changed; create a fresh plan")

    enrollment = conn.execute(
        "SELECT * FROM executor_enrollments WHERE asset_key=? AND machine_id=? AND status='active'",
        (asset_key, machine_id),
    ).fetchone()
    if enrollment is None:
        raise RemediationJobError(409, "No active executor is enrolled for this asset identity")

    package_targets.sort(key=lambda value: value["package"])
    return machine_id, {
        **binding,
        "asset_key": asset_key,
        "machine_id": machine_id,
        "packages": package_targets,
        "executor_mode": mode,
        "policy_version": APT_POLICY if mode == APT_SIMULATION_MODE else "phase1-mock-v1",
    }


def _get_simulation(conn, simulation_id: str):
    row = conn.execute(
        "SELECT * FROM remediation_simulations WHERE simulation_id=?",
        (simulation_id,),
    ).fetchone()
    if row is None:
        raise RemediationJobError(404, "Remediation simulation not found")
    return row


def create_simulation(plan_id: str, idempotency_key: str) -> dict[str, Any]:
    executor_mode = _require_executor_mode()
    if not idempotency_key or len(idempotency_key) > 128:
        raise RemediationJobError(422, "A non-empty idempotency key of at most 128 characters is required")
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        conn.execute("BEGIN IMMEDIATE")
        plan_row = conn.execute(
            "SELECT plan_json FROM remediation_plans WHERE plan_id=?", (plan_id,)
        ).fetchone()
        if plan_row is None:
            raise RemediationJobError(404, "Remediation plan not found")
        plan = _load_json(plan_row["plan_json"], {})
        plan_digest = _digest(plan)

        existing = conn.execute(
            "SELECT * FROM remediation_simulations WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        if existing:
            if (
                existing["plan_id"] != plan_id
                or existing["plan_digest"] != plan_digest
                or existing["executor_mode"] != executor_mode
            ):
                raise RemediationJobError(409, "Idempotency key was already used for a different simulation request")
            result = _simulation_public(existing)
            conn.commit()
            return result

        machine_id, request = _validate_plan_current(conn, plan, executor_mode)
        enrollment = conn.execute(
            "SELECT executor_id FROM executor_enrollments "
            "WHERE asset_key=? AND machine_id=? AND status='active'",
            (request["asset_key"], machine_id),
        ).fetchone()
        if enrollment is None:
            raise RemediationJobError(409, "Active executor enrollment is required")

        now = _now()
        simulation_id = str(uuid.uuid4())
        expires_at = _add_seconds(now, SIMULATION_TTL_SECONDS)
        conn.execute(
            """
            INSERT INTO remediation_simulations(
                simulation_id, plan_id, asset_key, executor_id, simulation_mode, executor_mode,
                status, idempotency_key, plan_digest, request_json, result_json,
                transaction_digest, created_at, updated_at, expires_at, claimed_at, finished_at
            ) VALUES (?, ?, ?, ?, 'mock', ?, 'queued', ?, ?, ?, '{}', '', ?, ?, ?, NULL, NULL)
            """,
            (
                simulation_id,
                plan_id,
                request["asset_key"],
                enrollment["executor_id"],
                executor_mode,
                idempotency_key,
                plan_digest,
                _canonical_json(request),
                now.isoformat(),
                now.isoformat(),
                expires_at,
            ),
        )
        _audit(
            conn,
            aggregate_type="simulation",
            aggregate_id=simulation_id,
            asset_key=request["asset_key"],
            event_type="remediation.simulation.queued",
            actor_type="admin",
            actor_id="admin_api_key",
            details={"plan_id": plan_id, "plan_digest": plan_digest, "executor_mode": executor_mode},
        )
        row = _get_simulation(conn, simulation_id)
        conn.commit()
        return _simulation_public(row)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def claim_simulation(enrollment: dict[str, Any], machine_id: str, *, can_refresh: bool = False) -> dict[str, Any] | None:
    active_mode = _require_executor_mode()
    if str(machine_id or "") != str(enrollment.get("machine_id") or ""):
        raise RemediationJobError(403, "Executor machine_id does not match its enrolled host identity")
    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _assert_enrollment_active(conn, enrollment)
        now = _now()
        now_text = now.isoformat()
        conn.execute(
            "UPDATE executor_enrollments SET last_seen_at=? WHERE executor_id=? AND status='active'",
            (now_text, enrollment["executor_id"]),
        )
        expired = conn.execute(
            "SELECT simulation_id, asset_key FROM remediation_simulations "
            "WHERE executor_id=? AND status IN ('queued', 'running') AND expires_at<=?",
            (enrollment["executor_id"], now_text),
        ).fetchall()
        for row in expired:
            conn.execute(
                "UPDATE remediation_simulations SET status='expired', updated_at=?, finished_at=? "
                "WHERE simulation_id=? AND status IN ('queued', 'running')",
                (now_text, now_text, row["simulation_id"]),
            )
            _audit(
                conn,
                aggregate_type="simulation",
                aggregate_id=row["simulation_id"],
                asset_key=row["asset_key"],
                event_type="remediation.simulation.expired",
                actor_type="system",
                actor_id="remediation_jobs",
            )

        active = conn.execute(
            """
            SELECT simulation_id FROM remediation_simulations
            WHERE executor_id=? AND status='running' AND expires_at>?
            ORDER BY claimed_at LIMIT 1
            """,
            (enrollment["executor_id"], now_text),
        ).fetchone()
        if active is not None:
            conn.commit()
            return None

        if active_mode == APT_SIMULATION_MODE:
            refresh = conn.execute(
                "SELECT * FROM apt_refreshes WHERE executor_id=? AND expires_at>? "
                "AND status IN ('queued','running')", (enrollment["executor_id"], now_text),
            ).fetchone()
            if refresh and refresh["status"] == "running":
                conn.commit()
                return None
            if refresh and can_refresh:
                if _get_machine_id(conn, enrollment["asset_key"]) != machine_id:
                    raise RemediationJobError(409, "Executor identity changed")
                snapshot = json.loads(refresh["snapshot"])
                conn.execute("UPDATE apt_refreshes SET status='running',updated_at=? WHERE refresh_id=?",
                             (now_text, refresh["refresh_id"]))
                conn.commit()
                return {
                    "kind": "apt_refresh", "refresh_id": refresh["refresh_id"],
                    "machine_id": machine_id, "executor_mode": active_mode, "execution_enabled": False,
                    "platform": snapshot["platform"], "packages": snapshot["packages"],
                }

        row = conn.execute(
            """
            SELECT * FROM remediation_simulations
            WHERE executor_id=? AND asset_key=? AND executor_mode=?
              AND status='queued' AND expires_at>?
            ORDER BY created_at, simulation_id LIMIT 1
            """,
            (
                enrollment["executor_id"],
                enrollment["asset_key"],
                active_mode,
                now_text,
            ),
        ).fetchone()
        if row is None:
            conn.commit()
            return None

        changed = conn.execute(
            "UPDATE remediation_simulations SET status='running', claimed_at=?, updated_at=? "
            "WHERE simulation_id=? AND status='queued'",
            (now_text, now_text, row["simulation_id"]),
        ).rowcount
        if changed != 1:
            raise RemediationJobError(409, "Simulation job was claimed concurrently")
        _audit(
            conn,
            aggregate_type="simulation",
            aggregate_id=row["simulation_id"],
            asset_key=row["asset_key"],
            event_type="remediation.simulation.claimed",
            actor_type="executor",
            actor_id=enrollment["executor_id"],
        )
        claimed = _get_simulation(conn, row["simulation_id"])
        public = _simulation_public(claimed)
        conn.commit()
        return {
            "job_id": claimed["simulation_id"],
            "simulation_id": claimed["simulation_id"],
            "asset_key": claimed["asset_key"],
            "machine_id": enrollment["machine_id"],
            "simulation_mode": claimed["simulation_mode"],
            "executor_mode": claimed["executor_mode"] or MOCK_MODE,
            "execution_enabled": False,
            "plan_digest": claimed["plan_digest"],
            "request": public["request"],
            "status": "running",
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def submit_simulation_result(
    enrollment: dict[str, Any],
    simulation_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    active_mode = _require_executor_mode()
    if str(payload.get("machine_id") or "") != str(enrollment.get("machine_id") or ""):
        raise RemediationJobError(403, "Result machine_id does not match the enrolled host identity")

    conn = storage._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _assert_enrollment_active(conn, enrollment)
        row = _get_simulation(conn, simulation_id)
        if row["executor_id"] != enrollment["executor_id"] or row["asset_key"] != enrollment["asset_key"]:
            raise RemediationJobError(403, "Simulation job is not assigned to this executor")
        job_mode = row["executor_mode"] or MOCK_MODE
        if active_mode != job_mode or payload.get("executor_mode", MOCK_MODE) != job_mode:
            raise RemediationJobError(409, "Executor mode does not match the queued simulation")
        if row["status"] != "running":
            raise RemediationJobError(409, "Only a running simulation can accept a result")
        now = _now()
        if (_parse_time(row["expires_at"]) or now) <= now:
            conn.execute(
                "UPDATE remediation_simulations SET status='expired', updated_at=?, finished_at=? "
                "WHERE simulation_id=?",
                (now.isoformat(), now.isoformat(), simulation_id),
            )
            _audit(
                conn,
                aggregate_type="simulation",
                aggregate_id=simulation_id,
                asset_key=row["asset_key"],
                event_type="remediation.simulation.expired",
                actor_type="system",
                actor_id="remediation_jobs",
            )
            conn.commit()
            raise RemediationJobError(409, "Simulation job has expired")

        if payload.get("plan_digest") != row["plan_digest"]:
            conn.execute(
                "UPDATE remediation_simulations SET status='stale', updated_at=?, finished_at=? "
                "WHERE simulation_id=?",
                (now.isoformat(), now.isoformat(), simulation_id),
            )
            _audit(
                conn,
                aggregate_type="simulation",
                aggregate_id=simulation_id,
                asset_key=row["asset_key"],
                event_type="remediation.simulation.stale",
                actor_type="executor",
                actor_id=enrollment["executor_id"],
                details={"reason": "plan_digest_mismatch"},
            )
            conn.commit()
            raise RemediationJobError(409, "Result plan_digest does not match the claimed plan")

        request = _load_json(row["request_json"], {})
        changes = payload.get("transaction") or []
        worker_status = str(payload.get("result_status") or "passed").strip().lower()
        if worker_status not in {"passed", "blocked", "failed"}:
            raise RemediationJobError(422, "Unsupported executor simulation result status")
        supplied_reasons = payload.get("blocked_reasons") or []
        if not isinstance(supplied_reasons, list):
            raise RemediationJobError(422, "blocked_reasons must be an array")
        reasons: list[str] = [
            str(value).strip()[:1000]
            for value in supplied_reasons[:20]
            if str(value).strip()
        ]
        if worker_status == "blocked" and not reasons:
            reasons.append("Host Executor blocked the simulation without a detailed reason")
        if worker_status == "failed" and not reasons:
            reasons.append("Host Executor failed to complete the simulation")
        by_package: dict[str, dict[str, Any]] = {}
        normalized_changes: list[dict[str, Any]] = []

        for change in changes:
            package = str(change.get("package") or "").strip()
            action = str(change.get("action") or "").strip().lower()
            current_version = str(change.get("current_version") or "").strip()
            target_version = str(change.get("target_version") or "").strip()
            if not package:
                reasons.append("transaction contains a package without a name")
                continue
            if package in by_package:
                reasons.append(f"transaction contains duplicate entries for {package}")
                continue
            normalized = {
                "package": package,
                "action": action,
                "current_version": current_version,
                "target_version": target_version,
            }
            by_package[package] = normalized
            normalized_changes.append(normalized)
            if action != "upgrade":
                reasons.append(f"transaction operation {action or 'unknown'} for {package} is not allowed")
            if not current_version or not target_version:
                reasons.append(f"transaction versions are incomplete for {package}")

        expected = {
            item["package"]: item
            for item in request.get("packages", [])
        }
        for package, target in expected.items():
            change = by_package.get(package)
            if change is None:
                reasons.append(f"requested package {package} is missing from the simulation transaction")
                continue
            if change["action"] != "upgrade":
                reasons.append(f"requested package {package} is not an upgrade")
            if change["current_version"] != target["installed_version"]:
                reasons.append(f"installed version changed for {package}")
            if change["target_version"] != target["target_version"]:
                reasons.append(f"simulated target version differs from the approved candidate for {package}")

        if not normalized_changes and worker_status == "passed":
            reasons.append("simulation transaction is empty")

        normalized_changes.sort(key=lambda value: value["package"])
        transaction_digest = _digest(normalized_changes)
        passed = worker_status == "passed" and not reasons
        status = "passed" if passed else ("failed" if worker_status == "failed" else "blocked")
        result = {
            "mode": job_mode,
            "status": status,
            "worker_status": worker_status,
            "transaction": normalized_changes,
            "blocked_reasons": list(dict.fromkeys(reasons)),
            "note": (
                "Synthetic Phase 1 transaction data; no APT or DPKG command was executed."
                if job_mode == MOCK_MODE
                else "APT simulation only; no package was downloaded, unpacked or installed."
            ),
        }
        now_text = now.isoformat()
        conn.execute(
            """
            UPDATE remediation_simulations
            SET status=?, result_json=?, transaction_digest=?, updated_at=?, finished_at=?
            WHERE simulation_id=? AND status='running'
            """,
            (
                status,
                _canonical_json(result),
                transaction_digest,
                now_text,
                now_text,
                simulation_id,
            ),
        )
        _audit(
            conn,
            aggregate_type="simulation",
            aggregate_id=simulation_id,
            asset_key=row["asset_key"],
            event_type=f"remediation.simulation.{status}",
            actor_type="executor",
            actor_id=enrollment["executor_id"],
            details={
                "transaction_digest": transaction_digest,
                "transaction_entries": len(normalized_changes),
                "blocked_reasons": result["blocked_reasons"],
                "mode": job_mode,
            },
        )
        updated = _get_simulation(conn, simulation_id)
        conn.commit()
        return _simulation_public(updated)
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def get_simulation(simulation_id: str) -> dict[str, Any] | None:
    conn = storage._connect()
    try:
        row = conn.execute(
            "SELECT * FROM remediation_simulations WHERE simulation_id=?", (simulation_id,)
        ).fetchone()
        if row is None:
            return None
        mode = row["executor_mode"] or MOCK_MODE
        table = "remediation_native_approvals" if mode == APT_SIMULATION_MODE else "remediation_approvals"
        decision = conn.execute(
            f"SELECT * FROM {table} WHERE simulation_id=?", (simulation_id,)
        ).fetchone()
        return {**_simulation_public(row), "approval": _decision_public(decision) if decision else None}
    finally:
        conn.close()


def get_latest_simulation_for_plan(plan_id: str) -> dict[str, Any] | None:
    conn = storage._connect()
    try:
        row = conn.execute(
            "SELECT simulation_id FROM remediation_simulations WHERE plan_id=? "
            "ORDER BY created_at DESC, simulation_id DESC LIMIT 1",
            (plan_id,),
        ).fetchone()
    finally:
        conn.close()
    return get_simulation(row["simulation_id"]) if row else None



def _decision_public(row: Any) -> dict[str, Any]:
    expires_at = str(row["expires_at"] or "")
    expiry = _parse_time(expires_at)
    keys = set(row.keys())
    return {
        "approval_id": row["approval_id"],
        "simulation_id": row["simulation_id"],
        "plan_digest": row["plan_digest"],
        "transaction_digest": row["transaction_digest"],
        "decision": row["decision"],
        "approval_scope": row["approval_scope"],
        "actor_type": row["actor_type"],
        "actor_id": row["actor_id"],
        "comment": row["comment"] if "comment" in keys else "",
        "created_at": row["created_at"],
        "expires_at": expires_at,
        "expired": expiry is None or expiry <= _now(),
    }


def configured_admin_principal() -> str:
    """Deployment-level audit identity; deliberately not a caller-supplied username."""
    value = os.getenv("REMEDIATION_ADMIN_PRINCIPAL", "admin_api_key").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,128}", value):
        raise RemediationJobError(503, "REMEDIATION_ADMIN_PRINCIPAL is invalid")
    return value


def _validate_simulation_for_decision(conn, simulation: Any, expected_mode: str) -> None:
    if simulation["status"] != "passed":
        raise RemediationJobError(409, "Only a passed simulation can be approved or rejected")
    mode = simulation["executor_mode"] or MOCK_MODE
    if mode != expected_mode:
        raise RemediationJobError(409, "Simulation mode does not match the active Executor mode")

    result = _load_json(simulation["result_json"], {})
    transaction = result.get("transaction") if isinstance(result, dict) else None
    if (
        not isinstance(result, dict)
        or result.get("mode") != expected_mode
        or result.get("status") != "passed"
        or result.get("worker_status") != "passed"
        or result.get("blocked_reasons") not in ([], None)
        or not isinstance(transaction, list)
        or not transaction
        or not simulation["transaction_digest"]
        or _digest(transaction) != simulation["transaction_digest"]
    ):
        raise RemediationJobError(409, "Simulation result or transaction digest is invalid")

    if expected_mode == APT_SIMULATION_MODE and len(transaction) > 100:
        raise RemediationJobError(409, "Native APT transaction exceeds the approval limit")
    changes: dict[str, dict[str, Any]] = {}
    for item in transaction:
        if not isinstance(item, dict):
            raise RemediationJobError(409, "Simulation transaction contains a malformed entry")
        package = str(item.get("package") or "")
        if (
            not package or package in changes or item.get("action") != "upgrade"
            or not str(item.get("current_version") or "")
            or not str(item.get("target_version") or "")
        ):
            raise RemediationJobError(409, "Only unique, fully versioned package upgrades can be approved")
        changes[package] = item

    request = _load_json(simulation["request_json"], {})
    targets = request.get("packages") if isinstance(request, dict) else None
    if not isinstance(targets, list) or not targets:
        raise RemediationJobError(409, "Simulation package targets are missing")
    for target in targets:
        change = changes.get(str(target.get("package") or ""))
        if (
            change is None
            or change.get("current_version") != target.get("installed_version")
            or change.get("target_version") != target.get("target_version")
        ):
            raise RemediationJobError(409, "Requested package versions differ from the stored simulation")

    active = conn.execute(
        """SELECT 1 FROM executor_enrollments
           WHERE executor_id=? AND asset_key=? AND machine_id=? AND status='active'""",
        (simulation["executor_id"], simulation["asset_key"], request.get("machine_id")),
    ).fetchone()
    if active is None:
        raise RemediationJobError(409, "The Executor enrollment is revoked or no longer matches the simulation")

    plan_row = conn.execute(
        "SELECT plan_json FROM remediation_plans WHERE plan_id=?", (simulation["plan_id"],)
    ).fetchone()
    if plan_row is None:
        raise RemediationJobError(409, "Remediation plan no longer exists")
    plan = _load_json(plan_row["plan_json"], {})
    if _digest(plan) != simulation["plan_digest"]:
        raise RemediationJobError(409, "Plan changed after simulation; request a new simulation")

    machine_id, current_request = _validate_plan_current(conn, plan, expected_mode)
    if machine_id != request.get("machine_id") or _digest(current_request) != _digest(request):
        raise RemediationJobError(
            409, "Host identity, APT metadata, findings or remediation policy changed after simulation"
        )


def _record_native_decision(
    simulation_id: str, idempotency_key: str, decision: str, actor_id: str, comment: str = ""
) -> dict[str, Any]:
    if not idempotency_key or len(idempotency_key) > 128:
        raise RemediationJobError(422, "A non-empty idempotency key of at most 128 characters is required")
    if len(comment) > 1000:
        raise RemediationJobError(422, "Decision comment must not exceed 1000 characters")
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT * FROM remediation_native_approvals WHERE idempotency_key=?", (idempotency_key,)
        ).fetchone()
        if existing:
            if existing["simulation_id"] != simulation_id or existing["decision"] != decision:
                raise RemediationJobError(409, "Decision idempotency key was already used for another decision")
            conn.commit()
            return {
                "approval": _decision_public(existing),
                "execution_enabled": False,
                "note": "The decision applies to this exact simulation only. Package installation is not implemented.",
            }

        simulation = _get_simulation(conn, simulation_id)
        if (simulation["executor_mode"] or MOCK_MODE) != APT_SIMULATION_MODE:
            raise RemediationJobError(409, "Native decision requires an apt_simulation job")
        _validate_simulation_for_decision(conn, simulation, APT_SIMULATION_MODE)

        expiry = _parse_time(simulation["expires_at"])
        now = _now()
        if expiry is None or expiry <= now:
            conn.execute(
                "UPDATE remediation_simulations SET status='expired', updated_at=?, finished_at=? "
                "WHERE simulation_id=? AND status='passed'",
                (now.isoformat(), now.isoformat(), simulation_id),
            )
            _audit(
                conn, aggregate_type="simulation", aggregate_id=simulation_id,
                asset_key=simulation["asset_key"], event_type="remediation.simulation.expired",
                actor_type="system", actor_id="remediation_jobs",
            )
            conn.commit()
            raise RemediationJobError(409, "Simulation has expired; request a new simulation")

        prior = conn.execute(
            "SELECT approval_id FROM remediation_native_approvals WHERE simulation_id=?", (simulation_id,)
        ).fetchone()
        if prior:
            raise RemediationJobError(409, "A decision has already been recorded for this simulation")

        try:
            ttl = int(os.getenv("REMEDIATION_APPROVAL_TTL_SECONDS", str(DEFAULT_APPROVAL_TTL_SECONDS)))
        except ValueError as exc:
            raise RemediationJobError(503, "REMEDIATION_APPROVAL_TTL_SECONDS is invalid") from exc
        ttl = max(60, min(ttl, 3600))
        expires_at = min(_add_seconds(now, ttl), expiry.isoformat())
        approval_id = str(uuid.uuid4())
        actor_type = "admin_service_principal"
        conn.execute(
            """INSERT INTO remediation_native_approvals(
                   approval_id, simulation_id, plan_digest, transaction_digest, decision,
                   approval_scope, actor_type, actor_id, idempotency_key, comment, created_at, expires_at
               ) VALUES (?, ?, ?, ?, ?, 'simulation_only', ?, ?, ?, ?, ?, ?)""",
            (
                approval_id, simulation_id, simulation["plan_digest"], simulation["transaction_digest"],
                decision, actor_type, actor_id, idempotency_key, comment.strip(), now.isoformat(), expires_at,
            ),
        )
        _audit(
            conn, aggregate_type="approval", aggregate_id=approval_id, asset_key=simulation["asset_key"],
            event_type=("remediation.approval.native_created" if decision == "approved"
                        else "remediation.approval.native_rejected"),
            actor_type=actor_type, actor_id=actor_id,
            details={
                "simulation_id": simulation_id, "plan_digest": simulation["plan_digest"],
                "transaction_digest": simulation["transaction_digest"],
                "approval_scope": "simulation_only", "expires_at": expires_at,
                "comment": comment.strip(), "execution_enabled": False,
            },
        )
        row = conn.execute(
            "SELECT * FROM remediation_native_approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()
        conn.commit()
        return {
            "approval": _decision_public(row),
            "execution_enabled": False,
            "note": (
                "Approval binds to this exact APT simulation only. No package was installed; "
                "Phase 4 execution is not implemented."
                if decision == "approved" else "The simulation was rejected. No package was installed."
            ),
        }
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def _record_mock_rejection(
    simulation_id: str, idempotency_key: str, actor_id: str, comment: str = ""
) -> dict[str, Any]:
    if not idempotency_key or len(idempotency_key) > 128:
        raise RemediationJobError(422, "A non-empty idempotency key of at most 128 characters is required")
    if len(comment) > 1000:
        raise RemediationJobError(422, "Decision comment must not exceed 1000 characters")
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT * FROM remediation_approvals WHERE idempotency_key=?", (idempotency_key,)
        ).fetchone()
        if existing:
            if existing["simulation_id"] != simulation_id or existing["decision"] != "rejected":
                raise RemediationJobError(409, "Decision idempotency key was already used for another decision")
            conn.commit()
            return {
                "approval": _decision_public(existing), "execution_enabled": False,
                "note": "The mock simulation was rejected. No package execution is available.",
            }
        simulation = _get_simulation(conn, simulation_id)
        if (simulation["executor_mode"] or MOCK_MODE) != MOCK_MODE:
            raise RemediationJobError(409, "Mock rejection requires a mock simulation")
        _validate_simulation_for_decision(conn, simulation, MOCK_MODE)
        if conn.execute(
            "SELECT 1 FROM remediation_approvals WHERE simulation_id=?", (simulation_id,)
        ).fetchone():
            raise RemediationJobError(409, "A decision has already been recorded for this simulation")
        now = _now()
        approval_id = str(uuid.uuid4())
        conn.execute(
            """INSERT INTO remediation_approvals(
                   approval_id, simulation_id, plan_digest, transaction_digest, decision,
                   approval_scope, actor_type, actor_id, idempotency_key, created_at, expires_at
               ) VALUES (?, ?, ?, ?, 'rejected', 'mock_only', 'admin', ?, ?, ?, ?)""",
            (
                approval_id, simulation_id, simulation["plan_digest"], simulation["transaction_digest"],
                actor_id, idempotency_key, now.isoformat(), simulation["expires_at"],
            ),
        )
        _audit(
            conn, aggregate_type="approval", aggregate_id=approval_id, asset_key=simulation["asset_key"],
            event_type="remediation.approval.mock_rejected", actor_type="admin", actor_id=actor_id,
            details={"simulation_id": simulation_id, "comment": comment.strip(), "execution_enabled": False},
        )
        row = conn.execute(
            "SELECT * FROM remediation_approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()
        conn.commit()
        return {
            "approval": _decision_public(row), "execution_enabled": False,
            "note": "The mock simulation was rejected. No package execution is available.",
        }
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()





def approve_simulation(
    simulation_id: str,
    idempotency_key: str,
    actor_id: str = "admin_api_key",
    comment: str = "",
) -> dict[str, Any]:
    active_mode = _require_executor_mode()
    if active_mode == APT_SIMULATION_MODE:
        return _record_native_decision(simulation_id, idempotency_key, "approved", actor_id, comment)
    if active_mode != MOCK_MODE:
        raise RemediationJobError(409, "Approval workflow is unavailable in the active Executor mode")
    if not idempotency_key or len(idempotency_key) > 128:
        raise RemediationJobError(422, "A non-empty idempotency key of at most 128 characters is required")
    conn = storage._connect()
    try:
        _ensure_plan_table(conn)
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT * FROM remediation_approvals WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        if existing:
            if existing["simulation_id"] != simulation_id:
                raise RemediationJobError(409, "Approval idempotency key was used for another simulation")
            execution = conn.execute(
                "SELECT * FROM remediation_executions WHERE approval_id=?",
                (existing["approval_id"],),
            ).fetchone()
            conn.commit()
            return _execution_public(existing, execution)

        simulation = _get_simulation(conn, simulation_id)
        if (
            simulation["status"] != "passed"
            or simulation["simulation_mode"] != "mock"
            or (simulation["executor_mode"] or MOCK_MODE) != MOCK_MODE
        ):
            raise RemediationJobError(409, "Only a passed mock simulation can receive a workflow-only approval")
        stored_result = _load_json(simulation["result_json"], {})
        stored_transaction = stored_result.get("transaction") if isinstance(stored_result, dict) else None
        if (
            not isinstance(stored_result, dict)
            or stored_result.get("status") != "passed"
            or not isinstance(stored_transaction, list)
            or not simulation["transaction_digest"]
            or _digest(stored_transaction) != simulation["transaction_digest"]
        ):
            raise RemediationJobError(409, "Simulation result digest is invalid; approval is blocked")

        active_executor = conn.execute(
            """
            SELECT 1 FROM executor_enrollments
            WHERE executor_id=? AND asset_key=? AND status='active'
            """,
            (simulation["executor_id"], simulation["asset_key"]),
        ).fetchone()
        if active_executor is None:
            raise RemediationJobError(
                409, "The executor that submitted this simulation is revoked or inactive"
            )
        now = _now()
        expiry = _parse_time(simulation["expires_at"])
        if expiry is None or expiry <= now:
            conn.execute(
                "UPDATE remediation_simulations SET status='expired', updated_at=?, finished_at=? "
                "WHERE simulation_id=? AND status='passed'",
                (now.isoformat(), now.isoformat(), simulation_id),
            )
            _audit(
                conn,
                aggregate_type="simulation",
                aggregate_id=simulation_id,
                asset_key=simulation["asset_key"],
                event_type="remediation.simulation.expired",
                actor_type="system",
                actor_id="remediation_jobs",
            )
            conn.commit()
            raise RemediationJobError(409, "Simulation has expired; request a new simulation")

        plan_row = conn.execute(
            "SELECT plan_json FROM remediation_plans WHERE plan_id=?",
            (simulation["plan_id"],),
        ).fetchone()
        if plan_row is None:
            raise RemediationJobError(409, "Remediation plan no longer exists")
        plan = _load_json(plan_row["plan_json"], {})
        if _digest(plan) != simulation["plan_digest"]:
            raise RemediationJobError(409, "Plan changed after simulation; request a new simulation")
        _validate_plan_current(conn, plan, MOCK_MODE)

        existing_sim_approval = conn.execute(
            "SELECT approval_id FROM remediation_approvals WHERE simulation_id=?",
            (simulation_id,),
        ).fetchone()
        if existing_sim_approval:
            raise RemediationJobError(409, "Simulation already has an approval record")

        approval_id = str(uuid.uuid4())
        try:
            ttl = int(os.getenv(
                "REMEDIATION_APPROVAL_TTL_SECONDS", str(DEFAULT_APPROVAL_TTL_SECONDS)
            ))
        except ValueError:
            raise RemediationJobError(503, "REMEDIATION_APPROVAL_TTL_SECONDS is invalid")
        ttl = max(60, min(ttl, 3600))
        expires_at = _add_seconds(now, ttl)
        conn.execute(
            """
            INSERT INTO remediation_approvals(
                approval_id, simulation_id, plan_digest, transaction_digest,
                decision, approval_scope, actor_type, actor_id, idempotency_key,
                created_at, expires_at
            ) VALUES (?, ?, ?, ?, 'approved', 'mock_only', 'admin', ?, ?, ?, ?)
            """,
            (
                approval_id,
                simulation_id,
                simulation["plan_digest"],
                simulation["transaction_digest"],
                actor_id,
                idempotency_key,
                now.isoformat(),
                expires_at,
            ),
        )
        execution_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO remediation_executions(
                execution_id, approval_id, simulation_id, plan_id, asset_key,
                status, execution_enabled, created_at, updated_at, result_json
            ) VALUES (?, ?, ?, ?, ?, 'not_enabled', 0, ?, ?, '{}')
            """,
            (
                execution_id,
                approval_id,
                simulation_id,
                simulation["plan_id"],
                simulation["asset_key"],
                now.isoformat(),
                now.isoformat(),
            ),
        )
        _audit(
            conn,
            aggregate_type="approval",
            aggregate_id=approval_id,
            asset_key=simulation["asset_key"],
            event_type="remediation.approval.mock_created",
            actor_type="admin",
            actor_id=actor_id,
            details={
                "simulation_id": simulation_id,
                "plan_digest": simulation["plan_digest"],
                "transaction_digest": simulation["transaction_digest"],
                "approval_scope": "mock_only",
                "expires_at": expires_at,
                "execution_enabled": False,
            },
        )
        _audit(
            conn,
            aggregate_type="execution",
            aggregate_id=execution_id,
            asset_key=simulation["asset_key"],
            event_type="remediation.execution.disabled",
            actor_type="system",
            actor_id="phase1",
            details={"reason": "Phase 1 has no package execution capability"},
        )
        approval = conn.execute(
            "SELECT * FROM remediation_approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()
        execution = conn.execute(
            "SELECT * FROM remediation_executions WHERE execution_id=?", (execution_id,)
        ).fetchone()
        conn.commit()
        return _execution_public(approval, execution)
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def reject_simulation(
    simulation_id: str,
    idempotency_key: str,
    actor_id: str = "admin_api_key",
    comment: str = "",
) -> dict[str, Any]:
    active_mode = _require_executor_mode()
    if active_mode == APT_SIMULATION_MODE:
        return _record_native_decision(simulation_id, idempotency_key, "rejected", actor_id, comment)
    if active_mode == MOCK_MODE:
        return _record_mock_rejection(simulation_id, idempotency_key, actor_id, comment)
    raise RemediationJobError(409, "Rejection is unavailable in the active Executor mode")


def _execution_public(approval: Any, execution: Any) -> dict[str, Any]:
    return {
        "approval": {
            "approval_id": approval["approval_id"],
            "simulation_id": approval["simulation_id"],
            "plan_digest": approval["plan_digest"],
            "transaction_digest": approval["transaction_digest"],
            "decision": approval["decision"],
            "approval_scope": approval["approval_scope"],
            "actor_type": approval["actor_type"],
            "actor_id": approval["actor_id"],
            "created_at": approval["created_at"],
            "expires_at": approval["expires_at"],
        },
        "execution": {
            "execution_id": execution["execution_id"],
            "approval_id": execution["approval_id"],
            "simulation_id": execution["simulation_id"],
            "plan_id": execution["plan_id"],
            "asset_key": execution["asset_key"],
            "status": execution["status"],
            "execution_enabled": bool(execution["execution_enabled"]),
            "created_at": execution["created_at"],
            "updated_at": execution["updated_at"],
            "result": _load_json(execution["result_json"], {}),
        },
        "execution_enabled": False,
        "note": "Workflow approval is mock-only. No package-install endpoint or implementation exists in Phases 1–2.",
    }


def get_execution(execution_id: str) -> dict[str, Any] | None:
    conn = storage._connect()
    try:
        row = conn.execute(
            """
            SELECT a.*, e.execution_id, e.approval_id AS execution_approval_id,
                   e.simulation_id AS execution_simulation_id, e.plan_id AS execution_plan_id,
                   e.asset_key AS execution_asset_key, e.status AS execution_status,
                   e.execution_enabled AS execution_enabled_value,
                   e.created_at AS execution_created_at, e.updated_at AS execution_updated_at,
                   e.result_json AS execution_result_json
            FROM remediation_executions e
            JOIN remediation_approvals a ON a.approval_id=e.approval_id
            WHERE e.execution_id=?
            """,
            (execution_id,),
        ).fetchone()
        if row is None:
            return None
        approval = {
            "approval_id": row["approval_id"],
            "simulation_id": row["simulation_id"],
            "plan_digest": row["plan_digest"],
            "transaction_digest": row["transaction_digest"],
            "decision": row["decision"],
            "approval_scope": row["approval_scope"],
            "actor_type": row["actor_type"],
            "actor_id": row["actor_id"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }
        execution = {
            "execution_id": row["execution_id"],
            "approval_id": row["execution_approval_id"],
            "simulation_id": row["execution_simulation_id"],
            "plan_id": row["execution_plan_id"],
            "asset_key": row["execution_asset_key"],
            "status": row["execution_status"],
            "execution_enabled": bool(row["execution_enabled_value"]),
            "created_at": row["execution_created_at"],
            "updated_at": row["execution_updated_at"],
            "result": _load_json(row["execution_result_json"], {}),
        }
        return {
            "approval": approval,
            "execution": execution,
            "execution_enabled": False,
            "note": "Workflow approval is mock-only. No package execution endpoint or implementation exists in Phase 1.",
        }
    finally:
        conn.close()


def list_audit_events(asset_key: str = "", limit: int = 100) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 500))
    conn = storage._connect()
    try:
        if asset_key:
            rows = conn.execute(
                "SELECT * FROM remediation_audit_events WHERE asset_key=? "
                "ORDER BY event_id DESC LIMIT ?",
                (asset_key, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM remediation_audit_events ORDER BY event_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{
            "event_id": row["event_id"],
            "aggregate_type": row["aggregate_type"],
            "aggregate_id": row["aggregate_id"],
            "asset_key": row["asset_key"],
            "event_type": row["event_type"],
            "actor_type": row["actor_type"],
            "actor_id": row["actor_id"],
            "details": _load_json(row["details_json"], {}),
            "created_at": row["created_at"],
        } for row in rows]
    finally:
        conn.close()
