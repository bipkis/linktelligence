"""Small SQLite persistence layer for scan reports."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any


def _database_path() -> Path:
    configured = os.getenv("LINKTELLIGENCE_DB_PATH") or os.getenv("CVE_DB_PATH")
    return Path(configured).expanduser() if configured else Path.cwd() / "data" / "linktelligence_cve.sqlite3"


def _connect() -> sqlite3.Connection:
    path = _database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_reports (
            id TEXT PRIMARY KEY,
            scan_type TEXT NOT NULL,
            asset TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            report_json TEXT NOT NULL
        )
    """)
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_scan_reports_asset ON scan_reports(asset)"
    )
    connection.commit()
    return connection


def save_report(scan_type: str, asset: str, report: dict[str, Any]) -> str:
    report_id = str(uuid.uuid4())
    payload = json.dumps(report, ensure_ascii=False, separators=(",", ":"), default=str)
    connection = _connect()
    try:
        connection.execute(
            "INSERT INTO scan_reports(id, scan_type, asset, report_json) VALUES (?, ?, ?, ?)",
            (report_id, scan_type, asset[:255], payload),
        )
        connection.commit()
    finally:
        connection.close()
    return report_id


def get_report(report_id: str) -> dict[str, Any] | None:
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT id, scan_type, asset, created_at, report_json "
            "FROM scan_reports WHERE id = ?",
            (report_id,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        return None
    return {
        "id": row["id"],
        "scan_type": row["scan_type"],
        "asset": row["asset"],
        "created_at": row["created_at"],
        "report": json.loads(row["report_json"]),
    }


def list_reports(limit: int = 50, asset: str | None = None) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 100))
    connection = _connect()
    try:
        if asset:
            rows = connection.execute(
                "SELECT id, scan_type, asset, created_at FROM scan_reports "
                "WHERE asset = ? ORDER BY created_at DESC LIMIT ?",
                (asset[:255], limit),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT id, scan_type, asset, created_at FROM scan_reports "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
    finally:
        connection.close()
    return [dict(row) for row in rows]
