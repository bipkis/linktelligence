"""Shared SQLite store for assets, topology snapshots and security findings.

CVE reports and platform data deliberately share one database file. Raw scan
reports remain available through cve_researcher.storage; this module provides
the correlated, dashboard-oriented projection.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from cve_researcher.finding_classification import (
    FINDING_TYPES,
    classify_nuclei_finding,
    extract_explicit_cve_ids,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def database_path() -> Path:
    configured = (
        os.getenv("LINKTELLIGENCE_DB_PATH")
        or os.getenv("CVE_DB_PATH")
        or str(Path.cwd() / "data" / "linktelligence.sqlite3")
    )
    return Path(configured).expanduser()


def _connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS assets (
            asset_key TEXT PRIMARY KEY,
            hostname TEXT,
            primary_ip TEXT,
            mac_address TEXT,
            asset_type TEXT,
            os_name TEXT,
            os_version TEXT,
            architecture TEXT,
            agent_version TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            last_agent_seen TEXT,
            last_network_seen TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS asset_aliases (
            alias_type TEXT NOT NULL,
            alias_value TEXT NOT NULL,
            asset_key TEXT NOT NULL REFERENCES assets(asset_key) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            PRIMARY KEY(alias_type, alias_value)
        );

        CREATE TABLE IF NOT EXISTS topology_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            source TEXT NOT NULL,
            collector_id TEXT,
            site TEXT,
            nodes_count INTEGER NOT NULL,
            edges_count INTEGER NOT NULL,
            topology_json TEXT NOT NULL,
            model_json TEXT NOT NULL,
            diagnostics_json TEXT NOT NULL,
            summary TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS topology_asset_links (
            snapshot_id TEXT NOT NULL REFERENCES topology_snapshots(snapshot_id) ON DELETE CASCADE,
            node_id INTEGER NOT NULL,
            asset_key TEXT NOT NULL REFERENCES assets(asset_key),
            PRIMARY KEY(snapshot_id, node_id)
        );

        CREATE TABLE IF NOT EXISTS platform_findings (
            finding_key TEXT PRIMARY KEY,
            asset_key TEXT NOT NULL REFERENCES assets(asset_key),
            source TEXT NOT NULL,
            vulnerability_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            finding_type TEXT NOT NULL DEFAULT 'unclassified',
            package TEXT NOT NULL DEFAULT '',
            installed_version TEXT NOT NULL DEFAULT '',
            fixed_versions_json TEXT NOT NULL DEFAULT '[]',
            description TEXT NOT NULL DEFAULT '',
            reference_url TEXT NOT NULL DEFAULT '',
            matched_at TEXT NOT NULL DEFAULT '',
            scan_report_id TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            seen_count INTEGER NOT NULL DEFAULT 1,
            reopen_count INTEGER NOT NULL DEFAULT 0,
            last_checked_at TEXT,
            last_checked_report_id TEXT NOT NULL DEFAULT '',
            not_observed_at TEXT,
            raw_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE INDEX IF NOT EXISTS idx_assets_primary_ip ON assets(primary_ip);
        CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets(last_seen);
        CREATE INDEX IF NOT EXISTS idx_findings_asset ON platform_findings(asset_key);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON platform_findings(severity);
        CREATE INDEX IF NOT EXISTS idx_findings_status ON platform_findings(status);
        CREATE INDEX IF NOT EXISTS idx_findings_source_status ON platform_findings(source, status);
        CREATE INDEX IF NOT EXISTS idx_findings_severity_lower ON platform_findings(lower(severity));
        CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON platform_findings(last_seen);

        CREATE INDEX IF NOT EXISTS idx_topology_created ON topology_snapshots(created_at);
    """)

    # Existing installations predate finding_type. Run the backfill only once,
    # when the column is first introduced.
    finding_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(platform_findings)")
    }
    needs_finding_type_migration = "finding_type" not in finding_columns
    if needs_finding_type_migration:
        conn.execute(
            "ALTER TABLE platform_findings "
            "ADD COLUMN finding_type TEXT NOT NULL DEFAULT 'unclassified'"
        )
        conn.execute(
            "UPDATE platform_findings SET finding_type='vulnerability' "
            "WHERE lower(source)='grype'"
        )

        # Reclassify legacy Nuclei rows. Older parser versions incorrectly extracted
        # CVE strings from reference URLs; those rows must retain the template ID,
        # not keep presenting a reference-only CVE as a target vulnerability.
        legacy_rows = conn.execute(
            "SELECT * FROM platform_findings WHERE lower(source)='nuclei'"
        ).fetchall()
        for row in legacy_rows:
            try:
                raw_finding = json.loads(row["raw_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                raw_finding = {}
            if not isinstance(raw_finding, dict):
                raw_finding = {}
            template_id = str(raw_finding.get("template_id") or row["vulnerability_id"])
            tags = raw_finding.get("template_tags") or []
            if isinstance(tags, str):
                tags = [tag.strip() for tag in tags.split(",") if tag.strip()]
            template_classification = raw_finding.get("template_classification") or {}
            explicit_cves = extract_explicit_cve_ids(template_id, template_classification)
            finding_type = classify_nuclei_finding(
                template_id,
                tags=tags if isinstance(tags, list) else [],
                severity=row["severity"],
                cve_ids=explicit_cves,
            )
            raw_finding["cve_ids"] = explicit_cves
            raw_finding["finding_type"] = finding_type
            normalized_raw_json = json.dumps(
                raw_finding, ensure_ascii=False, separators=(",", ":"), default=str
            )

            old_id = str(row["vulnerability_id"] or "")
            has_reference_only_cve = (
                old_id.upper().startswith("CVE-")
                and old_id.upper() not in explicit_cves
                and template_id not in {"", "unknown"}
            )
            if has_reference_only_cve:
                # Match _upsert_finding's current identity so several old rows that
                # came from reference URLs collapse into one template-level finding.
                protocol = str(
                    raw_finding.get("protocol") or raw_finding.get("type") or ""
                ).lower()
                endpoint_scope = ""
                if protocol in {"tcp", "ssl"}:
                    endpoint_scope = str(
                        row["matched_at"]
                        or f"{raw_finding.get('ip', '')}:{raw_finding.get('port', '')}"
                    ).strip()
                identity_parts = (
                    str(row["asset_key"]),
                    str(row["source"]),
                    template_id,
                    str(row["package"] or ""),
                )
                if endpoint_scope:
                    identity_parts += (endpoint_scope,)
                new_key = str(uuid.uuid5(uuid.NAMESPACE_URL, "|".join(identity_parts)))
                existing = conn.execute(
                    "SELECT first_seen, last_seen FROM platform_findings WHERE finding_key=?",
                    (new_key,),
                ).fetchone()
                if existing and new_key != row["finding_key"]:
                    first_seen = min(str(existing["first_seen"]), str(row["first_seen"]))
                    last_seen = max(str(existing["last_seen"]), str(row["last_seen"]))
                    conn.execute(
                        "UPDATE platform_findings SET first_seen=?, last_seen=?, "
                        "finding_type=?, raw_json=? WHERE finding_key=?",
                        (first_seen, last_seen, finding_type, normalized_raw_json, new_key),
                    )
                    conn.execute(
                        "DELETE FROM platform_findings WHERE finding_key=?",
                        (row["finding_key"],),
                    )
                else:
                    conn.execute(
                        "UPDATE platform_findings SET finding_key=?, vulnerability_id=?, "
                        "finding_type=?, raw_json=? WHERE finding_key=?",
                        (new_key, template_id, finding_type, normalized_raw_json, row["finding_key"]),
                    )
            elif finding_type != "unclassified":
                conn.execute(
                    "UPDATE platform_findings SET finding_type=?, raw_json=? WHERE finding_key=?",
                    (finding_type, normalized_raw_json, row["finding_key"]),
                )

    lifecycle_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(platform_findings)")
    }
    lifecycle_migrations = {
        "seen_count": "INTEGER NOT NULL DEFAULT 1",
        "reopen_count": "INTEGER NOT NULL DEFAULT 0",
        "last_checked_at": "TEXT",
        "last_checked_report_id": "TEXT NOT NULL DEFAULT ''",
        "not_observed_at": "TEXT",
    }
    for column, definition in lifecycle_migrations.items():
        if column not in lifecycle_columns:
            conn.execute(
                f"ALTER TABLE platform_findings ADD COLUMN {column} {definition}"
            )

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_findings_type ON platform_findings(finding_type)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_findings_status_checked "
        "ON platform_findings(status, last_checked_at)"
    )

    # Versioned schema migration for the draft-only Remediation Executor control plane.
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    if not conn.execute(
        "SELECT 1 FROM schema_migrations WHERE version=1"
    ).fetchone():
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS remediation_plans (
                plan_id TEXT PRIMARY KEY,
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                plan_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_remediation_plans_asset_created
                ON remediation_plans(asset_key, created_at);
            CREATE INDEX IF NOT EXISTS idx_remediation_plans_status_created
                ON remediation_plans(status, created_at);

            CREATE TABLE IF NOT EXISTS executor_enrollments (
                executor_id TEXT PRIMARY KEY,
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                machine_id TEXT NOT NULL,
                token_sha256 TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                last_seen_at TEXT,
                revoked_at TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_executor_active_asset
                ON executor_enrollments(asset_key) WHERE status='active';

            CREATE TABLE IF NOT EXISTS remediation_simulations (
                simulation_id TEXT PRIMARY KEY,
                plan_id TEXT NOT NULL REFERENCES remediation_plans(plan_id),
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                executor_id TEXT NOT NULL REFERENCES executor_enrollments(executor_id),
                simulation_mode TEXT NOT NULL CHECK(simulation_mode='mock'),
                status TEXT NOT NULL CHECK(
                    status IN ('queued', 'running', 'passed', 'blocked', 'stale', 'failed', 'expired')
                ),
                idempotency_key TEXT NOT NULL UNIQUE,
                plan_digest TEXT NOT NULL,
                request_json TEXT NOT NULL,
                result_json TEXT NOT NULL DEFAULT '{}',
                transaction_digest TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                claimed_at TEXT,
                finished_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_remediation_simulations_asset_status
                ON remediation_simulations(asset_key, status, created_at);
            CREATE INDEX IF NOT EXISTS idx_remediation_simulations_executor_status
                ON remediation_simulations(executor_id, status, created_at);

            CREATE TABLE IF NOT EXISTS remediation_approvals (
                approval_id TEXT PRIMARY KEY,
                simulation_id TEXT NOT NULL UNIQUE REFERENCES remediation_simulations(simulation_id),
                plan_digest TEXT NOT NULL,
                transaction_digest TEXT NOT NULL,
                decision TEXT NOT NULL CHECK(decision IN ('approved', 'rejected')),
                approval_scope TEXT NOT NULL CHECK(approval_scope='mock_only'),
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS remediation_executions (
                execution_id TEXT PRIMARY KEY,
                approval_id TEXT NOT NULL UNIQUE REFERENCES remediation_approvals(approval_id),
                simulation_id TEXT NOT NULL REFERENCES remediation_simulations(simulation_id),
                plan_id TEXT NOT NULL REFERENCES remediation_plans(plan_id),
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                status TEXT NOT NULL CHECK(status='not_enabled'),
                execution_enabled INTEGER NOT NULL DEFAULT 0 CHECK(execution_enabled=0),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                result_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS remediation_audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                aggregate_type TEXT NOT NULL,
                aggregate_id TEXT NOT NULL,
                asset_key TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_remediation_audit_asset_event
                ON remediation_audit_events(asset_key, event_id DESC);
            CREATE INDEX IF NOT EXISTS idx_remediation_audit_aggregate
                ON remediation_audit_events(aggregate_type, aggregate_id, event_id DESC);

            CREATE TRIGGER IF NOT EXISTS remediation_audit_no_update
            BEFORE UPDATE ON remediation_audit_events
            BEGIN
                SELECT RAISE(ABORT, 'remediation audit events are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_audit_no_delete
            BEFORE DELETE ON remediation_audit_events
            BEGIN
                SELECT RAISE(ABORT, 'remediation audit events are append-only');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?)",
            (utc_now(),),
        )

    # Protect plan snapshots and the immutable portions of simulation records.
    # Only the documented Phase 1 lifecycle fields may change on a simulation.
    if not conn.execute(
        "SELECT 1 FROM schema_migrations WHERE version=2"
    ).fetchone():
        conn.executescript("""
            CREATE TRIGGER IF NOT EXISTS remediation_plan_snapshot_no_update
            BEFORE UPDATE ON remediation_plans
            BEGIN
                SELECT RAISE(ABORT, 'remediation plan snapshots are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_plan_snapshot_no_delete
            BEFORE DELETE ON remediation_plans
            BEGIN
                SELECT RAISE(ABORT, 'remediation plan snapshots are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS executor_identity_no_update
            BEFORE UPDATE OF executor_id, asset_key, machine_id, token_sha256, created_at
            ON executor_enrollments
            BEGIN
                SELECT RAISE(ABORT, 'executor identity fields are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS executor_enrollment_no_delete
            BEFORE DELETE ON executor_enrollments
            BEGIN
                SELECT RAISE(ABORT, 'executor enrollments must be revoked, not deleted');
            END;

            CREATE TRIGGER IF NOT EXISTS remediation_simulation_snapshot_no_update
            BEFORE UPDATE OF simulation_id, plan_id, asset_key, executor_id,
                simulation_mode, idempotency_key, plan_digest, request_json, created_at, expires_at
            ON remediation_simulations
            BEGIN
                SELECT RAISE(ABORT, 'remediation simulation request snapshots are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_simulation_no_delete
            BEFORE DELETE ON remediation_simulations
            BEGIN
                SELECT RAISE(ABORT, 'remediation simulations are immutable records');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_simulation_valid_transition
            BEFORE UPDATE OF status ON remediation_simulations
            WHEN OLD.status <> NEW.status AND NOT (
                (OLD.status='queued' AND NEW.status IN ('running', 'expired', 'failed'))
                OR
                (OLD.status='running' AND NEW.status IN ('passed', 'blocked', 'stale', 'expired', 'failed'))
                OR
                (OLD.status='passed' AND NEW.status='expired')
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid remediation simulation state transition');
            END;

            CREATE TRIGGER IF NOT EXISTS remediation_simulation_result_immutable
            BEFORE UPDATE OF result_json, transaction_digest ON remediation_simulations
            WHEN OLD.result_json <> '{}' OR OLD.transaction_digest <> ''
            BEGIN
                SELECT RAISE(ABORT, 'remediation simulation results are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_simulation_claim_immutable
            BEFORE UPDATE OF claimed_at ON remediation_simulations
            WHEN OLD.claimed_at IS NOT NULL AND NEW.claimed_at <> OLD.claimed_at
            BEGIN
                SELECT RAISE(ABORT, 'remediation simulation claim is immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS remediation_approval_no_update
            BEFORE UPDATE ON remediation_approvals
            BEGIN
                SELECT RAISE(ABORT, 'remediation approvals are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_approval_no_delete
            BEFORE DELETE ON remediation_approvals
            BEGIN
                SELECT RAISE(ABORT, 'remediation approvals are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS remediation_execution_no_update
            BEFORE UPDATE ON remediation_executions
            BEGIN
                SELECT RAISE(ABORT, 'remediation execution records are immutable in Phase 1');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_no_delete
            BEFORE DELETE ON remediation_executions
            BEGIN
                SELECT RAISE(ABORT, 'remediation execution records are immutable');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?)",
            (utc_now(),),
        )

    # Phase 2 adds an explicit executor mode without changing the legacy
    # simulation_mode='mock' column used by Phase 1 records.
    if not conn.execute(
        "SELECT 1 FROM schema_migrations WHERE version=3"
    ).fetchone():
        simulation_columns = {
            row["name"] for row in conn.execute(
                "PRAGMA table_info(remediation_simulations)"
            )
        }
        if "executor_mode" not in simulation_columns:
            conn.execute(
                "ALTER TABLE remediation_simulations "
                "ADD COLUMN executor_mode TEXT NOT NULL DEFAULT 'mock' "
                "CHECK(executor_mode IN ('mock', 'apt_simulation'))"
            )
        conn.executescript("""
            CREATE TRIGGER IF NOT EXISTS remediation_simulation_executor_mode_no_update
            BEFORE UPDATE OF executor_mode ON remediation_simulations
            BEGIN
                SELECT RAISE(ABORT, 'remediation simulation executor mode is immutable');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, ?)",
            (utc_now(),),
        )

    # Phase 3 stores native simulation-only decisions separately from mock execution records.
    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=4").fetchone():
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS remediation_native_approvals (
                approval_id TEXT PRIMARY KEY,
                simulation_id TEXT NOT NULL UNIQUE REFERENCES remediation_simulations(simulation_id),
                plan_digest TEXT NOT NULL,
                transaction_digest TEXT NOT NULL,
                decision TEXT NOT NULL CHECK(decision IN ('approved', 'rejected')),
                approval_scope TEXT NOT NULL CHECK(approval_scope='simulation_only'),
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                comment TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_remediation_native_approvals_expiry
                ON remediation_native_approvals(decision, expires_at);
            CREATE TRIGGER IF NOT EXISTS remediation_native_approval_no_update
            BEFORE UPDATE ON remediation_native_approvals
            BEGIN
                SELECT RAISE(ABORT, 'native simulation approvals are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_native_approval_no_delete
            BEFORE DELETE ON remediation_native_approvals
            BEGIN
                SELECT RAISE(ABORT, 'native simulation approvals are immutable');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, ?)",
            (utc_now(),),
        )

    # Phase 4 introduces a separate, immutable authorization and mutable execution-job
    # lifecycle. Legacy mock executions and simulation-only approvals remain untouched.
    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=5").fetchone():
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS remediation_execution_authorizations (
                authorization_id TEXT PRIMARY KEY,
                approval_id TEXT NOT NULL UNIQUE
                    REFERENCES remediation_native_approvals(approval_id),
                simulation_id TEXT NOT NULL
                    REFERENCES remediation_simulations(simulation_id),
                plan_id TEXT NOT NULL
                    REFERENCES remediation_plans(plan_id),
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                executor_id TEXT NOT NULL
                    REFERENCES executor_enrollments(executor_id),
                machine_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL,
                transaction_digest TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                comment TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_execution_authorizations_asset
                ON remediation_execution_authorizations(asset_key, created_at);

            CREATE TABLE IF NOT EXISTS remediation_execution_jobs (
                execution_id TEXT PRIMARY KEY,
                authorization_id TEXT NOT NULL UNIQUE
                    REFERENCES remediation_execution_authorizations(authorization_id),
                approval_id TEXT NOT NULL
                    REFERENCES remediation_native_approvals(approval_id),
                simulation_id TEXT NOT NULL
                    REFERENCES remediation_simulations(simulation_id),
                plan_id TEXT NOT NULL REFERENCES remediation_plans(plan_id),
                asset_key TEXT NOT NULL REFERENCES assets(asset_key),
                executor_id TEXT NOT NULL
                    REFERENCES executor_enrollments(executor_id),
                machine_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL,
                transaction_digest TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                request_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'queued',
                    'claimed',
                    'preflight',
                    'running',
                    'verifying',
                    'succeeded',
                    'failed',
                    'blocked',
                    'stale',
                    'cancelled',
                    'expired',
                    'interrupted_needs_reconciliation'
                )),
                claim_id TEXT UNIQUE,
                worker_version TEXT NOT NULL DEFAULT '',
                claimed_at TEXT,
                heartbeat_at TEXT,
                lease_expires_at TEXT,
                expires_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                result_json TEXT NOT NULL DEFAULT '{}',
                result_digest TEXT NOT NULL DEFAULT '',
                error_summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_execution_jobs_executor_status
                ON remediation_execution_jobs(executor_id, status, created_at);
            CREATE INDEX IF NOT EXISTS idx_execution_jobs_asset_created
                ON remediation_execution_jobs(asset_key, created_at);
            CREATE INDEX IF NOT EXISTS idx_execution_jobs_expiry
                ON remediation_execution_jobs(status, expires_at);

            CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_jobs_active_asset
                ON remediation_execution_jobs(asset_key)
                WHERE status IN (
                    'queued',
                    'claimed',
                    'preflight',
                    'running',
                    'verifying',
                    'interrupted_needs_reconciliation'
                );

            CREATE TRIGGER IF NOT EXISTS remediation_execution_authorization_no_update
            BEFORE UPDATE ON remediation_execution_authorizations
            BEGIN
                SELECT RAISE(ABORT, 'execution authorizations are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_authorization_no_delete
            BEFORE DELETE ON remediation_execution_authorizations
            BEGIN
                SELECT RAISE(ABORT, 'execution authorizations are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_snapshot_no_update
            BEFORE UPDATE OF
                execution_id, authorization_id, approval_id, simulation_id, plan_id,
                asset_key, executor_id, machine_id, plan_digest, transaction_digest,
                policy_version, idempotency_key, request_json, expires_at, created_at
            ON remediation_execution_jobs
            BEGIN
                SELECT RAISE(ABORT, 'execution job snapshots are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_no_delete
            BEFORE DELETE ON remediation_execution_jobs
            BEGIN
                SELECT RAISE(ABORT, 'execution jobs are immutable records');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_claim_immutable
            BEFORE UPDATE OF claim_id ON remediation_execution_jobs
            WHEN OLD.claim_id IS NOT NULL AND NEW.claim_id <> OLD.claim_id
            BEGIN
                SELECT RAISE(ABORT, 'execution job claim is immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_result_immutable
            BEFORE UPDATE OF result_json, result_digest ON remediation_execution_jobs
            WHEN OLD.result_json <> '{}' OR OLD.result_digest <> ''
            BEGIN
                SELECT RAISE(ABORT, 'execution job result is immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_valid_transition
            BEFORE UPDATE OF status ON remediation_execution_jobs
            WHEN OLD.status <> NEW.status AND NOT (
                (OLD.status='queued' AND NEW.status IN (
                    'claimed', 'cancelled', 'expired', 'stale'
                ))
                OR
                (OLD.status='claimed' AND NEW.status IN (
                    'preflight', 'blocked', 'failed', 'stale', 'cancelled',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='preflight' AND NEW.status IN (
                    'running', 'blocked', 'failed', 'stale', 'cancelled',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='running' AND NEW.status IN (
                    'verifying', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='verifying' AND NEW.status IN (
                    'succeeded', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='interrupted_needs_reconciliation' AND NEW.status IN (
                    'succeeded', 'failed'
                ))
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid execution job state transition');
            END;
            CREATE TRIGGER IF NOT EXISTS remediation_execution_job_finished_immutable
            BEFORE UPDATE OF finished_at ON remediation_execution_jobs
            WHEN OLD.finished_at IS NOT NULL AND NEW.finished_at <> OLD.finished_at
            BEGIN
                SELECT RAISE(ABORT, 'execution job finish timestamp is immutable');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, ?)",
            (utc_now(),),
        )

    # Tighten the DB transition trigger to match the application state machine:
    # cancellation is permitted only while the job is still queued.
    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=6").fetchone():
        conn.executescript("""
            DROP TRIGGER IF EXISTS remediation_execution_job_valid_transition;
            CREATE TRIGGER remediation_execution_job_valid_transition
            BEFORE UPDATE OF status ON remediation_execution_jobs
            WHEN OLD.status <> NEW.status AND NOT (
                (OLD.status='queued' AND NEW.status IN (
                    'claimed', 'cancelled', 'expired', 'stale'
                ))
                OR
                (OLD.status='claimed' AND NEW.status IN (
                    'preflight', 'blocked', 'failed', 'stale',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='preflight' AND NEW.status IN (
                    'running', 'blocked', 'failed', 'stale',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='running' AND NEW.status IN (
                    'verifying', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='verifying' AND NEW.status IN (
                    'succeeded', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='interrupted_needs_reconciliation' AND NEW.status IN (
                    'succeeded', 'failed'
                ))
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid execution job state transition');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (6, ?)",
            (utc_now(),),
        )

    # Before APT starts, expired claims/preflight jobs are safe terminal expirations.
    # After running begins, lease loss still requires reconciliation.
    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=7").fetchone():
        conn.executescript("""
            DROP TRIGGER IF EXISTS remediation_execution_job_valid_transition;
            CREATE TRIGGER remediation_execution_job_valid_transition
            BEFORE UPDATE OF status ON remediation_execution_jobs
            WHEN OLD.status <> NEW.status AND NOT (
                (OLD.status='queued' AND NEW.status IN (
                    'claimed', 'cancelled', 'expired', 'stale'
                ))
                OR
                (OLD.status='claimed' AND NEW.status IN (
                    'preflight', 'blocked', 'failed', 'stale', 'expired',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='preflight' AND NEW.status IN (
                    'running', 'blocked', 'failed', 'stale', 'expired',
                    'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='running' AND NEW.status IN (
                    'verifying', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='verifying' AND NEW.status IN (
                    'succeeded', 'failed', 'interrupted_needs_reconciliation'
                ))
                OR
                (OLD.status='interrupted_needs_reconciliation' AND NEW.status IN (
                    'succeeded', 'failed'
                ))
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid execution job state transition');
            END;
        """)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (7, ?)",
            (utc_now(),),
        )

    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=8").fetchone():
        conn.executescript("""
            CREATE INDEX IF NOT EXISTS topology_history_order
                ON topology_snapshots(created_at DESC, snapshot_id DESC);
            CREATE INDEX IF NOT EXISTS topology_history_scope
                ON topology_snapshots(site, collector_id, source, created_at DESC);
            CREATE TABLE IF NOT EXISTS topology_reviews (
                snapshot_id TEXT NOT NULL REFERENCES topology_snapshots(snapshot_id) ON DELETE CASCADE,
                revision INTEGER NOT NULL,
                reviewed_at TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                note TEXT NOT NULL,
                bottleneck INTEGER CHECK(bottleneck IN (0, 1)),
                security_class INTEGER CHECK(security_class BETWEEN 0 AND 2),
                score REAL CHECK(score BETWEEN 0 AND 1),
                PRIMARY KEY(snapshot_id, revision)
            );
        """)
        conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (8, ?)", (utc_now(),))

    if not conn.execute("SELECT 1 FROM schema_migrations WHERE version=9").fetchone():
        conn.execute("""
            CREATE TABLE IF NOT EXISTS apt_refreshes (
                executor_id TEXT PRIMARY KEY REFERENCES executor_enrollments(executor_id),
                refresh_id TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','superseded')),
                snapshot TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                error TEXT NOT NULL DEFAULT ''
            );
        """)
        conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (9, ?)", (utc_now(),))

    conn.commit()
    return conn


def _clean(value: Any, limit: int = 1024) -> str:
    return str(value or "").strip()[:limit]


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        return ""


def _normal_mac(value: str) -> str:
    value = value.strip().lower().replace("-", ":")
    parts = value.split(":")
    if len(parts) != 6:
        return ""
    try:
        if any(len(part) != 2 or int(part, 16) < 0 for part in parts):
            return ""
    except ValueError:
        return ""
    return ":".join(parts)


def _aliases(
    hostname: str = "",
    ip_addresses: Iterable[str] = (),
    mac_addresses: Iterable[str] = (),
    machine_id: str = "",
) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    machine_id = _clean(machine_id, 128).lower()
    if machine_id:
        result.append(("machine_id", machine_id))
    for value in mac_addresses:
        normalized = _normal_mac(_clean(value, 64))
        if normalized:
            result.append(("mac", normalized))
    for value in ip_addresses:
        normalized = _ip(_clean(value, 128))
        if normalized and not normalized.startswith(("127.", "169.254.")):
            result.append(("ip", normalized))
    hostname = _clean(hostname, 255).lower().rstrip(".")
    if hostname:
        result.append(("hostname", hostname))
    # Stable preference: machine-id -> MAC -> IP -> hostname.
    return list(dict.fromkeys(result))


def _upsert_asset(
    conn: sqlite3.Connection,
    *,
    hostname: str = "",
    ip_addresses: Iterable[str] = (),
    mac_addresses: Iterable[str] = (),
    machine_id: str = "",
    asset_type: str = "",
    os_name: str = "",
    os_version: str = "",
    architecture: str = "",
    agent_version: str = "",
    source: str = "unknown",
    metadata: dict[str, Any] | None = None,
) -> str:
    now = utc_now()
    aliases = _aliases(hostname, ip_addresses, mac_addresses, machine_id)
    asset_key = None
    # Prefer the stable local machine identity if already known; then physical
    # MAC and IP. This correlates an agent with a prior network discovery.
    for alias_type, alias_value in aliases:
        row = conn.execute(
            "SELECT asset_key FROM asset_aliases WHERE alias_type=? AND alias_value=?",
            (alias_type, alias_value),
        ).fetchone()
        if row:
            asset_key = row["asset_key"]
            break

    if not asset_key:
        if machine_id:
            asset_key = f"machine:{_clean(machine_id, 128).lower()}"
        elif aliases:
            asset_key = f"{aliases[0][0]}:{aliases[0][1]}"
        else:
            asset_key = "observed:" + str(uuid.uuid4())

    ips = [_ip(x) for x in ip_addresses]
    ips = [x for x in ips if x]
    macs = [_normal_mac(x) for x in mac_addresses]
    macs = [x for x in macs if x]
    metadata_text = json.dumps(metadata or {}, ensure_ascii=False, separators=(",", ":"), default=str)
    if asset_key:
        existing_row = conn.execute(
            "SELECT metadata_json FROM assets WHERE asset_key=?",
            (asset_key,),
        ).fetchone()
        if existing_row:
            try:
                existing_metadata = json.loads(existing_row["metadata_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                existing_metadata = {}
            if not isinstance(existing_metadata, dict):
                existing_metadata = {}
            incoming_metadata = metadata if isinstance(metadata, dict) else {}
            metadata_text = json.dumps(
                {**existing_metadata, **incoming_metadata},
                ensure_ascii=False,
                separators=(",", ":"),
                default=str,
            )
    conn.execute("""
        INSERT INTO assets(
            asset_key, hostname, primary_ip, mac_address, asset_type,
            os_name, os_version, architecture, agent_version,
            first_seen, last_seen, last_agent_seen, last_network_seen, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(asset_key) DO UPDATE SET
            hostname=COALESCE(NULLIF(excluded.hostname,''), assets.hostname),
            primary_ip=COALESCE(NULLIF(excluded.primary_ip,''), assets.primary_ip),
            mac_address=COALESCE(NULLIF(excluded.mac_address,''), assets.mac_address),
            asset_type=COALESCE(NULLIF(excluded.asset_type,''), assets.asset_type),
            os_name=COALESCE(NULLIF(excluded.os_name,''), assets.os_name),
            os_version=COALESCE(NULLIF(excluded.os_version,''), assets.os_version),
            architecture=COALESCE(NULLIF(excluded.architecture,''), assets.architecture),
            agent_version=COALESCE(NULLIF(excluded.agent_version,''), assets.agent_version),
            last_seen=excluded.last_seen,
            last_agent_seen=CASE WHEN ?='agent' THEN excluded.last_agent_seen ELSE assets.last_agent_seen END,
            last_network_seen=CASE WHEN ? IN ('external','topology') THEN excluded.last_network_seen ELSE assets.last_network_seen END,
            metadata_json=CASE WHEN excluded.metadata_json='{}' THEN assets.metadata_json ELSE excluded.metadata_json END
    """, (
        asset_key,
        _clean(hostname, 255),
        ips[0] if ips else "",
        macs[0] if macs else "",
        _clean(asset_type, 64),
        _clean(os_name, 255),
        _clean(os_version, 255),
        _clean(architecture, 64),
        _clean(agent_version, 32),
        now, now,
        now if source == "agent" else None,
        now if source in {"external", "topology"} else None,
        metadata_text,
        source,
        source,
    ))

    for alias_type, alias_value in aliases:
        conn.execute(
            "INSERT OR IGNORE INTO asset_aliases(alias_type, alias_value, asset_key, created_at) VALUES (?, ?, ?, ?)",
            (alias_type, alias_value, asset_key, now),
        )
    return asset_key


def save_topology(
    *,
    topology: dict[str, Any],
    assets: list[dict[str, Any]],
    model: dict[str, Any],
    diagnostics: dict[str, Any],
    summary: str,
    source: str = "collector",
    collector_id: str = "",
    site: str = "",
) -> str:
    snapshot_id = str(uuid.uuid4())
    now = utc_now()
    nodes = topology.get("nodes", [])
    edges = topology.get("edges", [])
    metadata_by_node = {
        int(item["node_id"]): item
        for item in assets
        if isinstance(item, dict) and str(item.get("node_id", "")).lstrip("-").isdigit()
    }

    conn = _connect()
    try:
        conn.execute("BEGIN")
        conn.execute("""
            INSERT INTO topology_snapshots(
                snapshot_id, created_at, source, collector_id, site,
                nodes_count, edges_count, topology_json, model_json,
                diagnostics_json, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            snapshot_id, now, _clean(source, 64), _clean(collector_id, 255),
            _clean(site, 255), len(nodes), len(edges),
            json.dumps(topology, ensure_ascii=False, separators=(",", ":")),
            json.dumps(model, ensure_ascii=False, separators=(",", ":")),
            json.dumps(diagnostics, ensure_ascii=False, separators=(",", ":")),
            _clean(summary, 12000),
        ))
        for node in nodes:
            node_id = int(node["id"])
            meta = metadata_by_node.get(node_id)
            if meta is None:
                continue
            ips = meta.get("ip_addresses") or ([meta["ip"]] if meta.get("ip") else [])
            macs = meta.get("mac_addresses") or ([meta["mac_address"]] if meta.get("mac_address") else [])
            key = _upsert_asset(
                conn,
                hostname=meta.get("hostname", ""),
                ip_addresses=ips,
                mac_addresses=macs,
                machine_id=meta.get("machine_id", ""),
                asset_type=meta.get("node_type") or node.get("type", ""),
                os_name=meta.get("os_name", ""),
                os_version=meta.get("os_version", ""),
                source="topology",
                metadata={"site": site, "topology_node_id": node_id},
            )
            conn.execute(
                "INSERT OR REPLACE INTO topology_asset_links(snapshot_id,node_id,asset_key) VALUES (?,?,?)",
                (snapshot_id, node_id, key),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return snapshot_id


def _scan_target_endpoint(target: str, phase: str) -> tuple[str, int] | None:
    """Return normalized (IP, port) for an endpoint explicitly scanned by Nuclei."""
    from urllib.parse import urlparse

    value = str(target or "").strip()
    if not value:
        return None
    if phase == "http":
        try:
            parsed = urlparse(value)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return None
    else:
        if value.startswith("[") and "]" in value:
            close = value.index("]")
            host = value[1:close]
            suffix = value[close + 1:]
            if not suffix.startswith(":"):
                return None
            port_text = suffix[1:]
        else:
            host, separator, port_text = value.rpartition(":")
            if not separator:
                return None
        if not port_text.isdigit():
            return None
        port = int(port_text)
    normalized_ip = _ip(host)
    if not normalized_ip or not 1 <= int(port) <= 65535:
        return None
    return normalized_ip, int(port)


def _finding_endpoint(raw: dict[str, Any], matched_at: str) -> tuple[str, str, int] | None:
    """Return (phase, IP, port) for a stored Nuclei finding with reliable endpoint data."""
    from urllib.parse import urlparse

    protocol = str(raw.get("protocol") or raw.get("type") or "").strip().lower()
    phase = "http" if protocol in {"http", "https"} else (
        "network" if protocol in {"tcp", "ssl"} else ""
    )
    if not phase:
        candidate = str(matched_at or "")
        if candidate.startswith(("http://", "https://")):
            phase = "http"
        else:
            return None

    matched_endpoint = _scan_target_endpoint(matched_at, phase)
    ip = _ip(str(raw.get("ip") or ""))
    if not ip:
        ip = _ip(str(raw.get("host") or ""))
    if not ip and matched_endpoint:
        ip = matched_endpoint[0]

    port_value = raw.get("port")
    try:
        port = int(port_value) if str(port_value or "").isdigit() else 0
    except (TypeError, ValueError):
        port = 0
    if not port and matched_endpoint:
        port = matched_endpoint[1]
    if not port and phase == "http":
        try:
            parsed = urlparse(matched_at)
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            port = 0
    if not ip or not 1 <= port <= 65535:
        return None
    return phase, ip, port


def _scan_scope_signature(phase: str, coverage: dict[str, Any]) -> str:
    """Fingerprint the template selector so changed scan profiles do not resolve findings."""
    fields = {
        "phase": phase,
        "tags": sorted(str(x).strip().lower() for x in coverage.get("tags", []) if str(x).strip()),
        "template_paths": sorted(str(x).strip() for x in coverage.get("template_paths", []) if str(x).strip()),
        "types": sorted(str(x).strip().lower() for x in coverage.get("types", []) if str(x).strip()),
        "severity": str(coverage.get("severity") or "").strip().lower(),
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _mark_unobserved_nuclei(
    conn: sqlite3.Connection,
    *,
    coverage_by_asset: dict[str, dict[str, dict[tuple[str, int], str]]],
    observed_keys: set[str],
    report_id: str,
) -> int:
    """Mark findings absent from a successful scan of the same endpoint and profile."""
    if not coverage_by_asset:
        return 0
    asset_keys = sorted(coverage_by_asset)
    placeholders = ",".join("?" for _ in asset_keys)
    rows = conn.execute(
        f"SELECT finding_key, asset_key, matched_at, raw_json, status FROM platform_findings "
        f"WHERE lower(source)='nuclei' AND status IN ('open','not_observed') "
        f"AND asset_key IN ({placeholders})",
        asset_keys,
    ).fetchall()
    now = utc_now()
    changed = 0
    for row in rows:
        try:
            raw = json.loads(row["raw_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        endpoint = _finding_endpoint(raw, row["matched_at"])
        if endpoint is None:
            continue
        phase, ip, port = endpoint
        expected_scope = coverage_by_asset.get(row["asset_key"], {}).get(phase, {}).get((ip, port))
        # Historical findings without an explicit scope fingerprint are retained:
        # their exact template-selection profile cannot be proven retrospectively.
        if not expected_scope or raw.get("scan_scope") != expected_scope:
            continue
        if row["finding_key"] in observed_keys:
            continue
        if row["status"] == "open":
            conn.execute(
                "UPDATE platform_findings SET status='not_observed', not_observed_at=?, "
                "last_checked_at=?, last_checked_report_id=? "
                "WHERE finding_key=? AND status='open'",
                (now, now, report_id, row["finding_key"]),
            )
            changed += 1
        else:
            conn.execute(
                "UPDATE platform_findings SET last_checked_at=?, last_checked_report_id=? "
                "WHERE finding_key=? AND status='not_observed'",
                (now, report_id, row["finding_key"]),
            )
    return changed


def record_external_report(report_id: str, report: dict[str, Any]) -> dict[str, int]:
    conn = _connect()
    try:
        conn.execute("BEGIN")
        ip_to_asset: dict[str, str] = {}
        for host in report.get("hosts", []):
            ip = _ip(_clean(host.get("address"), 128))
            hostname = next(iter(host.get("hostnames") or []), "")
            key = _upsert_asset(
                conn,
                hostname=hostname,
                ip_addresses=[ip] if ip else [],
                asset_type="host",
                source="external",
                metadata={"last_external_scan": report_id, "services": host.get("services", [])},
            )
            if ip:
                ip_to_asset[ip] = key

        # A phase only contributes coverage when it completed successfully.
        # Coverage is endpoint- and template-profile-specific; absent matches from
        # failed, skipped, changed-profile, or unscanned endpoints are not resolved.
        coverage_by_asset: dict[str, dict[str, dict[tuple[str, int], str]]] = {}
        scan_coverage = report.get("scan_coverage") or {}
        for phase in ("http", "network"):
            phase_coverage = scan_coverage.get(phase) or {}
            if phase_coverage.get("status") != "completed":
                continue
            target_profiles = phase_coverage.get("target_profiles") or {}
            for target in phase_coverage.get("targets", []):
                endpoint = _scan_target_endpoint(str(target), phase)
                if endpoint is None:
                    continue
                ip, port = endpoint
                asset_key = ip_to_asset.get(ip)
                if not asset_key:
                    continue
                target_profile = target_profiles.get(str(target))
                scope_config = (
                    target_profile
                    if isinstance(target_profile, dict)
                    else phase_coverage
                )
                scope_signature = _scan_scope_signature(phase, scope_config)
                coverage_by_asset.setdefault(asset_key, {}).setdefault(phase, {})[(ip, port)] = scope_signature

        observed_keys: set[str] = set()
        reopened_keys: set[str] = set()
        for finding in report.get("findings", []):
            host = _clean(finding.get("ip") or finding.get("host"), 255)
            normalized_ip = _ip(host)
            if not normalized_ip:
                matched = _clean(finding.get("matched_at"), 2048)
                endpoint = _finding_endpoint(finding, matched)
                normalized_ip = endpoint[1] if endpoint else ""
            asset_key = ip_to_asset.get(normalized_ip)
            if not asset_key and normalized_ip:
                asset_key = _upsert_asset(
                    conn, ip_addresses=[normalized_ip], asset_type="host", source="external"
                )
            if not asset_key:
                continue

            raw_finding = dict(finding)
            endpoint = _finding_endpoint(raw_finding, str(raw_finding.get("matched_at") or ""))
            if endpoint:
                phase, ip, port = endpoint
                scope_signature = coverage_by_asset.get(asset_key, {}).get(phase, {}).get((ip, port))
                if scope_signature:
                    raw_finding["scan_scope"] = scope_signature

            cve_ids = finding.get("cve_ids") or [finding.get("template_id") or "unknown"]
            for vulnerability_id in cve_ids:
                expected_key = _finding_key_for(
                    asset_key=asset_key,
                    source="nuclei",
                    vulnerability_id=str(vulnerability_id),
                    matched_at=str(finding.get("matched_at") or ""),
                    raw=raw_finding,
                )
                previous = conn.execute(
                    "SELECT status FROM platform_findings WHERE finding_key=?",
                    (expected_key,),
                ).fetchone()
                if previous and previous["status"] != "open":
                    reopened_keys.add(expected_key)
                finding_key = _upsert_finding(
                    conn, asset_key=asset_key, source="nuclei",
                    vulnerability_id=str(vulnerability_id),
                    title=finding.get("title") or finding.get("template_id") or str(vulnerability_id),
                    severity=finding.get("severity", "unknown"),
                    finding_type=finding.get("finding_type", "unclassified"),
                    description=finding.get("description", ""),
                    reference_url=(finding.get("references") or [""])[0],
                    matched_at=finding.get("matched_at", ""),
                    scan_report_id=report_id,
                    raw=raw_finding,
                )
                observed_keys.add(finding_key)

        not_observed = _mark_unobserved_nuclei(
            conn,
            coverage_by_asset=coverage_by_asset,
            observed_keys=observed_keys,
            report_id=report_id,
        )
        conn.commit()
        return {
            "reopened": len(reopened_keys),
            "marked_not_observed": not_observed,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _finding_key_for(
    *,
    asset_key: str,
    source: str,
    vulnerability_id: str,
    package: str = "",
    matched_at: str = "",
    raw: dict[str, Any] | None = None,
) -> str:
    """Return the stable identity used by _upsert_finding."""
    raw_data = raw or {}
    endpoint_scope = ""
    if source == "nuclei" and str(
        raw_data.get("protocol") or raw_data.get("type") or ""
    ).lower() in {"tcp", "ssl"}:
        endpoint_scope = _clean(matched_at, 2048) or _clean(
            f"{raw_data.get('ip', '')}:{raw_data.get('port', '')}", 255
        )
    identity_parts = (
        asset_key,
        source,
        _clean(vulnerability_id, 128) or "unknown",
        _clean(package, 512),
    )
    if endpoint_scope:
        identity_parts += (endpoint_scope,)
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "|".join(identity_parts)))


def _upsert_finding(
    conn: sqlite3.Connection,
    *,
    asset_key: str,
    source: str,
    vulnerability_id: str,
    title: str,
    severity: str,
    finding_type: str = "unclassified",
    package: str = "",
    installed_version: str = "",
    fixed_versions: Iterable[str] = (),
    description: str = "",
    reference_url: str = "",
    matched_at: str = "",
    scan_report_id: str = "",
    raw: dict[str, Any] | None = None,
) -> str:
    now = utc_now()
    vuln = _clean(vulnerability_id, 128) or "unknown"
    package_value = _clean(package, 512)
    # Include package in Grype identity: one CVE can affect multiple packages.
    # TCP/SSL Nuclei checks may match the same template on multiple ports of one
    # host; include the endpoint so those distinct exposures remain separate.
    raw_data = raw or {}
    if source == "grype":
        finding_type_value = "vulnerability"
    else:
        candidate_type = raw_data.get("finding_type") or finding_type
        finding_type_value = _clean(candidate_type, 32).lower()
        if finding_type_value not in FINDING_TYPES:
            finding_type_value = "unclassified"
    finding_key = _finding_key_for(
        asset_key=asset_key,
        source=source,
        vulnerability_id=vuln,
        package=package_value,
        matched_at=matched_at,
        raw=raw_data,
    )
    conn.execute("""
        INSERT INTO platform_findings(
            finding_key, asset_key, source, vulnerability_id, title, severity,
            finding_type, package, installed_version, fixed_versions_json, description,
            reference_url, matched_at, scan_report_id, first_seen, last_seen,
            status, seen_count, reopen_count, last_checked_at,
            last_checked_report_id, not_observed_at, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                  'open', 1, 0, ?, ?, NULL, ?)
        ON CONFLICT(finding_key) DO UPDATE SET
            title=excluded.title,
            severity=excluded.severity,
            finding_type=excluded.finding_type,
            installed_version=excluded.installed_version,
            fixed_versions_json=excluded.fixed_versions_json,
            description=excluded.description,
            reference_url=excluded.reference_url,
            matched_at=excluded.matched_at,
            scan_report_id=excluded.scan_report_id,
            last_seen=excluded.last_seen,
            status='open',
            seen_count=platform_findings.seen_count + CASE
                WHEN excluded.scan_report_id <> platform_findings.scan_report_id THEN 1
                ELSE 0 END,
            reopen_count=platform_findings.reopen_count + CASE
                WHEN platform_findings.status <> 'open'
                 AND excluded.scan_report_id <> platform_findings.scan_report_id THEN 1
                ELSE 0 END,
            last_checked_at=excluded.last_checked_at,
            last_checked_report_id=excluded.last_checked_report_id,
            not_observed_at=NULL,
            raw_json=excluded.raw_json
    """, (
        finding_key, asset_key, _clean(source, 32), vuln,
        _clean(title, 512), _clean(severity, 32).lower(),
        finding_type_value, package_value, _clean(installed_version, 128),
        json.dumps(list(fixed_versions), ensure_ascii=False),
        _clean(description, 12000), _clean(reference_url, 2048),
        _clean(matched_at, 2048), _clean(scan_report_id, 128),
        now, now,
        now, _clean(scan_report_id, 128),
        json.dumps(raw_data, ensure_ascii=False, separators=(",", ":"), default=str),
    ))
    return finding_key


def record_agent_report(report_id: str, report: dict[str, Any]) -> str:
    hostname = _clean(report.get("hostname"), 255)
    ips = report.get("ip_addresses") or []
    macs = report.get("mac_addresses") or []
    conn = _connect()
    try:
        conn.execute("BEGIN")
        asset_key = _upsert_asset(
            conn,
            hostname=hostname,
            ip_addresses=ips,
            mac_addresses=macs,
            machine_id=report.get("machine_id", ""),
            os_name=report.get("os_name", ""),
            os_version=report.get("os_version", ""),
            architecture=report.get("architecture", ""),
            agent_version=report.get("agent_version", ""),
            asset_type="host",
            source="agent",
            metadata={
                "grype_version": report.get("grype_version", ""),
                "os_id": report.get("os_id", ""),
                "os_codename": report.get("os_codename", ""),
                "package_manager": report.get("package_manager", ""),
                "apt_policy": report.get("apt_policy") or {},
                "network_sample": report.get("network_sample"),
            },
        )
        for finding in report.get("findings", []):
            _upsert_finding(
                conn,
                asset_key=asset_key,
                source="grype",
                vulnerability_id=finding.get("vulnerability_id", "unknown"),
                title=finding.get("vulnerability_id", "unknown"),
                severity=finding.get("severity", "unknown"),
                finding_type="vulnerability",
                package=finding.get("package", ""),
                installed_version=finding.get("installed_version", ""),
                fixed_versions=finding.get("fixed_versions", []),
                description=finding.get("description", ""),
                reference_url=finding.get("data_source", ""),
                scan_report_id=report_id,
                raw=finding,
            )

        # Only an explicitly declared full-host Grype scan can prove that a
        # previously reported package finding was absent. This also supports a
        # whole-host bind mount (for example /host == host_root in Docker).
        # Scoped/legacy reports never reconcile findings outside their scope.
        if report.get("scan_is_full_host") is True:
            observed = {
                row["finding_key"]
                for row in conn.execute(
                    "SELECT finding_key FROM platform_findings "
                    "WHERE asset_key=? AND lower(source)='grype' "
                    "AND scan_report_id=?",
                    (asset_key, report_id),
                ).fetchall()
            }
            previous = conn.execute(
                "SELECT finding_key, status FROM platform_findings "
                "WHERE asset_key=? AND lower(source)='grype' "
                "AND status IN ('open','not_observed')",
                (asset_key,),
            ).fetchall()
            now = utc_now()
            for row in previous:
                if row["finding_key"] in observed:
                    continue
                if row["status"] == "open":
                    conn.execute(
                        "UPDATE platform_findings SET status='not_observed', "
                        "not_observed_at=?, last_checked_at=?, last_checked_report_id=? "
                        "WHERE finding_key=? AND status='open'",
                        (now, now, report_id, row["finding_key"]),
                    )
                else:
                    conn.execute(
                        "UPDATE platform_findings SET last_checked_at=?, last_checked_report_id=? "
                        "WHERE finding_key=? AND status='not_observed'",
                        (now, report_id, row["finding_key"]),
                    )
        conn.commit()
        return asset_key
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def latest_topology() -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT * FROM topology_snapshots ORDER BY created_at DESC, snapshot_id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        links = conn.execute("""
            SELECT l.node_id, a.asset_key, a.hostname, a.primary_ip,
                   a.asset_type, a.os_name, a.os_version,
                   (SELECT COUNT(*) FROM platform_findings f
                    WHERE f.asset_key=a.asset_key AND f.status='open') AS open_findings,
                   (SELECT COUNT(*) FROM platform_findings f
                    WHERE f.asset_key=a.asset_key AND f.status='open'
                      AND lower(f.severity)='critical'
                      AND lower(f.finding_type) NOT IN ('service_detection','informational')) AS critical_findings,
                   (SELECT COUNT(*) FROM platform_findings f
                    WHERE f.asset_key=a.asset_key AND f.status='open'
                      AND lower(f.severity)='high'
                      AND lower(f.finding_type) NOT IN ('service_detection','informational')) AS high_findings
            FROM topology_asset_links l
            JOIN assets a ON a.asset_key=l.asset_key
            WHERE l.snapshot_id=?
            ORDER BY l.node_id
        """, (row["snapshot_id"],)).fetchall()
        return {
            "snapshot_id": row["snapshot_id"],
            "created_at": row["created_at"],
            "source": row["source"],
            "collector_id": row["collector_id"],
            "site": row["site"],
            "nodes_count": row["nodes_count"],
            "edges_count": row["edges_count"],
            "topology": json.loads(row["topology_json"]),
            "model": json.loads(row["model_json"]),
            "diagnostics": json.loads(row["diagnostics_json"]),
            "asset_links": [dict(link) for link in links],
            "summary": row["summary"],
        }
    finally:
        conn.close()


def list_assets(limit: int = 200) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 500))
    conn = _connect()
    try:
        rows = conn.execute("""
            SELECT a.*,
              (SELECT COUNT(*) FROM platform_findings f
               WHERE f.asset_key=a.asset_key AND f.status='open') AS open_findings,
              (SELECT COUNT(*) FROM platform_findings f
               WHERE f.asset_key=a.asset_key AND f.status='open'
                 AND lower(f.finding_type) NOT IN ('service_detection','informational')) AS open_security_findings,
              (SELECT COUNT(*) FROM platform_findings f
               WHERE f.asset_key=a.asset_key AND f.status='open' AND lower(f.severity)='critical'
                 AND lower(f.finding_type) NOT IN ('service_detection','informational')) AS critical_findings
            FROM assets a ORDER BY a.last_seen DESC LIMIT ?
        """, (limit,)).fetchall()
        return [{
            **dict(row),
            "metadata": json.loads(row["metadata_json"] or "{}"),
        } for row in rows]
    finally:
        conn.close()


def get_asset(asset_key: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM assets WHERE asset_key=?", (asset_key,)).fetchone()
        if not row:
            return None
        aliases = conn.execute(
            "SELECT alias_type, alias_value FROM asset_aliases WHERE asset_key=? ORDER BY alias_type",
            (asset_key,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM platform_findings WHERE asset_key=? ORDER BY "
            "CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC",
            (asset_key,),
        ).fetchall()
        return {
            **dict(row),
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "aliases": [dict(x) for x in aliases],
            "findings": [_finding_dict(x) for x in findings],
        }
    finally:
        conn.close()


def _finding_dict(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["fixed_versions"] = json.loads(item.pop("fixed_versions_json") or "[]")
    item["raw"] = json.loads(item.pop("raw_json") or "{}")
    return item



def list_findings_page(
    limit: int = 50,
    offset: int = 0,
    severity: str = "",
    source: str = "",
    status: str = "open",
    finding_type: str = "",
    asset_key: str = "",
    search: str = "",
    sort_by: str = "severity",
    sort_order: str = "asc",
) -> tuple[list[dict[str, Any]], int]:
    """Return one filtered findings page and the total number of matching rows."""
    limit = max(1, min(int(limit), 1000))
    offset = max(0, min(int(offset), 1_000_000))

    # SQL identifiers are selected only from this whitelist. User-provided
    # values are always bound as query parameters below.
    sort_expressions = {
        "severity": (
            "CASE lower(f.severity) "
            "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 "
            "WHEN 'negligible' THEN 4 ELSE 5 END"
        ),
        "last_seen": "f.last_seen",
        "first_seen": "f.first_seen",
        "hostname": "lower(COALESCE(a.hostname, ''))",
        "primary_ip": "lower(COALESCE(a.primary_ip, ''))",
        "vulnerability_id": "lower(f.vulnerability_id)",
        "source": "lower(f.source)",
        "finding_type": "lower(f.finding_type)",
        "package": "lower(f.package)",
    }
    sort_by = str(sort_by or "severity").strip().lower()
    if sort_by not in sort_expressions:
        raise ValueError(f"Unsupported findings sort field: {sort_by}")
    sort_order = str(sort_order or "asc").strip().lower()
    if sort_order not in {"asc", "desc"}:
        raise ValueError(f"Unsupported findings sort order: {sort_order}")

    clauses: list[str] = []
    params: list[Any] = []
    if severity:
        clauses.append("lower(f.severity)=?")
        params.append(str(severity).strip().lower())
    if source:
        clauses.append("lower(f.source)=?")
        params.append(str(source).strip().lower())
    if finding_type:
        clauses.append("lower(f.finding_type)=?")
        params.append(str(finding_type).strip().lower())
    if status and str(status).strip().lower() not in {"all", "*"}:
        clauses.append("lower(f.status)=?")
        params.append(str(status).strip().lower())
    if asset_key:
        clauses.append("f.asset_key=?")
        params.append(str(asset_key).strip())

    search_value = str(search or "").strip()
    if search_value:
        # Escape LIKE metacharacters so search input is treated literally.
        escaped = "".join(
            "\\" + char if char in "\\%_" else char
            for char in search_value
        )
        clauses.append("""(
            f.vulnerability_id LIKE ? ESCAPE '\\'
            OR f.title LIKE ? ESCAPE '\\'
            OR f.package LIKE ? ESCAPE '\\'
            OR f.matched_at LIKE ? ESCAPE '\\'
            OR f.description LIKE ? ESCAPE '\\'
            OR a.hostname LIKE ? ESCAPE '\\'
            OR a.primary_ip LIKE ? ESCAPE '\\'
        )""")
        pattern = f"%{escaped}%"
        params.extend([pattern] * 7)

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    severity_rank = sort_expressions["severity"]
    order_expression = sort_expressions[sort_by]
    order_sql = (
        f"{order_expression} {sort_order.upper()}, "
        f"{severity_rank} ASC, f.last_seen DESC, f.finding_key ASC"
    )

    conn = _connect()
    try:
        # Count and page are read under one SQLite snapshot.
        conn.execute("BEGIN")
        total = conn.execute(f"""
            SELECT COUNT(*)
            FROM platform_findings f
            JOIN assets a ON a.asset_key=f.asset_key
            {where}
        """, params).fetchone()[0]

        rows = conn.execute(f"""
            SELECT f.*, a.hostname, a.primary_ip, a.asset_type
            FROM platform_findings f
            JOIN assets a ON a.asset_key=f.asset_key
            {where}
            ORDER BY {order_sql}
            LIMIT ? OFFSET ?
        """, (*params, limit, offset)).fetchall()

        items = [{
            **_finding_dict(row),
            "asset": {
                "asset_key": row["asset_key"],
                "hostname": row["hostname"],
                "primary_ip": row["primary_ip"],
                "asset_type": row["asset_type"],
            },
        } for row in rows]
        conn.commit()
        return items, int(total)
    finally:
        conn.close()


def list_findings(
    limit: int = 200,
    severity: str = "",
    source: str = "",
    status: str = "open",
) -> list[dict[str, Any]]:
    """Backward-compatible list API used by overview and existing callers."""
    items, _ = list_findings_page(
        limit=limit,
        severity=severity,
        source=source,
        status=status,
        sort_by="severity",
        sort_order="asc",
    )
    return items

def overview() -> dict[str, Any]:
    topology = latest_topology()
    conn = _connect()
    try:
        asset_count = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        agent_count = conn.execute(
            "SELECT COUNT(*) FROM assets WHERE last_agent_seen IS NOT NULL"
        ).fetchone()[0]
        severity_rows = conn.execute("""
            SELECT lower(severity) AS severity, COUNT(*) AS count
            FROM platform_findings WHERE status='open'
              AND lower(finding_type) NOT IN ('service_detection','informational')
            GROUP BY lower(severity)
        """).fetchall()
        source_rows = conn.execute("""
            SELECT lower(source) AS source, COUNT(*) AS count
            FROM platform_findings WHERE status='open' GROUP BY lower(source)
        """).fetchall()
        finding_type_rows = conn.execute("""
            SELECT lower(finding_type) AS finding_type, COUNT(*) AS count
            FROM platform_findings WHERE status='open' GROUP BY lower(finding_type)
        """).fetchall()
        finding_count = conn.execute(
            "SELECT COUNT(*) FROM platform_findings WHERE status='open'"
        ).fetchone()[0]
        security_finding_count = conn.execute(
            "SELECT COUNT(*) FROM platform_findings WHERE status='open' "
            "AND lower(finding_type) NOT IN ('service_detection','informational')"
        ).fetchone()[0]
        not_observed_count = conn.execute(
            "SELECT COUNT(*) FROM platform_findings WHERE status='not_observed'"
        ).fetchone()[0]
        scan_count = conn.execute("SELECT COUNT(*) FROM scan_reports").fetchone()[0]             if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_reports'"
            ).fetchone() else 0
    finally:
        conn.close()

    by_severity = {row["severity"]: row["count"] for row in severity_rows}
    for key in ("critical", "high", "medium", "low", "unknown"):
        by_severity.setdefault(key, 0)
    return {
        "generated_at": utc_now(),
        "assets_total": asset_count,
        "agents_reporting": agent_count,
        "open_findings": finding_count,
        "open_security_findings": security_finding_count,
        "not_observed_findings": not_observed_count,
        "findings_by_severity": by_severity,
        "findings_by_source": {row["source"]: row["count"] for row in source_rows},
        "findings_by_type": {
            row["finding_type"]: row["count"] for row in finding_type_rows
        },
        "scan_reports_total": scan_count,
        "latest_topology": topology,
        "recent_findings": list_findings(limit=12),
        "assets": list_assets(limit=12),
    }
