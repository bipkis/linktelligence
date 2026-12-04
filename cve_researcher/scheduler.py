"""Periodic launcher for authorized external Nmap/Nuclei scans.

The scheduler calls the existing platform API instead of writing to SQLite
itself. This keeps report persistence, asset correlation and findings updates
in one code path.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse
from typing import Any


def run_scan(api_url: str, api_key: str, target: str, timeout: int) -> dict[str, Any]:
    """Start one external scan through the authenticated platform API."""
    base = api_url.rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError("NUCLEI_SCAN_API_URL must be an absolute HTTP(S) URL")
    if parsed.scheme != "https" and parsed.hostname not in {
        "api", "localhost", "127.0.0.1", "::1"
    }:
        raise RuntimeError("HTTPS is required for non-local scheduler API URLs")
    if not api_key:
        raise RuntimeError("CVE_ADMIN_API_KEY is required for scheduled scans")
    if not target:
        raise RuntimeError("NUCLEI_SCAN_TARGET must be configured when scheduled scans are enabled")

    request = urllib.request.Request(
        base + "/api/v1/cve/network-scan",
        data=json.dumps({"target": target}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": api_key,
            "User-Agent": "Linktelligence-Scan-Scheduler/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(20_000_000)
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace")
        raise RuntimeError(f"Platform API returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach platform API: {exc.reason}") from exc

    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Platform API returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise RuntimeError("Platform API returned an unexpected response")
    return data


def main() -> int:
    try:
        interval = int(os.getenv("NUCLEI_SCAN_INTERVAL_SECONDS", "0"))
        timeout = int(os.getenv("NUCLEI_SCAN_HTTP_TIMEOUT", "1800"))
    except ValueError:
        print("[scan-scheduler] interval and timeout must be integers", file=sys.stderr, flush=True)
        return 2

    if interval == 0:
        print("[scan-scheduler] scheduled Nuclei scans are disabled (interval=0)", flush=True)
        return 0
    if interval < 60:
        print("[scan-scheduler] NUCLEI_SCAN_INTERVAL_SECONDS must be 0 or >= 60", file=sys.stderr, flush=True)
        return 2
    if timeout < 1:
        print("[scan-scheduler] NUCLEI_SCAN_HTTP_TIMEOUT must be positive", file=sys.stderr, flush=True)
        return 2

    target = os.getenv("NUCLEI_SCAN_TARGET", "").strip()
    api_url = os.getenv("NUCLEI_SCAN_API_URL", "http://api:8000").strip()
    api_key = os.getenv("CVE_ADMIN_API_KEY", "")
    if not target:
        print("[scan-scheduler] set NUCLEI_SCAN_TARGET to an explicitly authorized IP/CIDR", file=sys.stderr, flush=True)
        return 2
    if not api_key:
        print("[scan-scheduler] CVE_ADMIN_API_KEY is required", file=sys.stderr, flush=True)
        return 2

    print(
        f"[scan-scheduler] target={target} interval={interval}s; "
        "each run performs Nmap discovery/service detection followed by Nuclei checks",
        flush=True,
    )

    # Start once immediately, then keep start-to-start cadence where possible.
    # If a scan takes longer than the configured period, skip missed ticks and
    # wait a full interval after completion. This prevents overlapping scans.
    next_run = time.monotonic()
    while True:
        delay = next_run - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        started = time.monotonic()
        try:
            result = run_scan(api_url, api_key, target, timeout)
            summary = result.get("summary") or {}
            print(
                f"[scan-scheduler] completed report={result.get('report_id', 'unknown')} "
                f"hosts={summary.get('hosts_discovered', 0)} "
                f"nuclei_findings={summary.get('nuclei_findings', 0)}",
                flush=True,
            )
        except Exception as exc:
            print(f"[scan-scheduler] scan failed: {exc}", file=sys.stderr, flush=True)

        now = time.monotonic()
        next_run += interval
        if next_run <= now:
            next_run = now + interval


if __name__ == "__main__":
    raise SystemExit(main())
