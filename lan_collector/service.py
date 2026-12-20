"""Periodic LAN topology collection and secure upload to Linktelligence."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from lan_collector.interface_capacity import collect_interfaces


def upload(payload: dict) -> dict:
    base = os.getenv("PLATFORM_API_URL", "http://127.0.0.1:8000").rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RuntimeError("HTTPS is required for collector uploads except to loopback addresses")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError("PLATFORM_API_URL must be an absolute HTTP(S) URL")
    key = os.getenv("PLATFORM_COLLECTOR_API_KEY", "")
    if not key:
        raise RuntimeError("PLATFORM_COLLECTOR_API_KEY is required")
    request = urllib.request.Request(
        base + "/api/v1/platform/topology",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=int(os.getenv("COLLECTOR_HTTP_TIMEOUT", "90"))) as response:
            return json.loads(response.read(5_000_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace")
        raise RuntimeError(f"Platform API returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach platform API: {exc.reason}") from exc


def collect_once() -> dict:
    script = Path(__file__).with_name("linktelligence_collector.py")
    with tempfile.TemporaryDirectory(prefix="linktelligence-collector-") as directory:
        output = Path(directory) / "topology.json"
        command = [
            sys.executable, str(script), "collect",
            "-o", str(output),
            "--backbone", os.getenv("COLLECTOR_BACKBONE", "auto"),
        ]
        subnet = os.getenv("COLLECTOR_SUBNET", "").strip()
        if subnet:
            command.extend(["--subnet", subnet])
        if os.getenv("COLLECTOR_NMAP_SERVICE", "true").lower() in {"1", "true", "yes"}:
            command.append("--nmap-service")
            command.extend(["--top-ports", os.getenv("COLLECTOR_TOP_PORTS", "50")])
        if os.getenv("COLLECTOR_HTTP_FINGERPRINT", "true").lower() in {"1", "true", "yes"}:
            command.append("--http-fingerprint")
        if os.getenv("COLLECTOR_PROMISCUOUS_DETECT", "false").lower() in {"1", "true", "yes"}:
            command.append("--promiscuous-detect")
        community = os.getenv("COLLECTOR_SNMP_COMMUNITY", "").strip()
        if community:
            command.extend(["--snmp-community", community])

        completed = subprocess.run(
            command, capture_output=True, text=True,
            timeout=int(os.getenv("COLLECTOR_SCAN_TIMEOUT", "900")),
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"Collector failed ({completed.returncode}): "
                f"{(completed.stderr or completed.stdout)[-2000:]}"
            )
        payload = json.loads(output.read_text(encoding="utf-8"))
        interfaces = collect_interfaces()
        if interfaces:
            payload["collector_interfaces"] = interfaces
        return payload


def main() -> int:
    try:
        interval = int(os.getenv("COLLECTOR_INTERVAL_SECONDS", "900"))
    except ValueError:
        print("[collector] COLLECTOR_INTERVAL_SECONDS must be an integer", file=sys.stderr, flush=True)
        return 2
    if interval < 0 or (0 < interval < 60):
        print("[collector] interval must be 0 (disabled) or >= 60 seconds", file=sys.stderr, flush=True)
        return 2

    site = os.getenv("COLLECTOR_SITE", "")
    collector_id = os.getenv("COLLECTOR_ID", os.uname().nodename)
    if interval == 0:
        print("[collector] scheduled collection disabled (interval=0)", flush=True)
        while True:
            time.sleep(3600)

    while True:
        try:
            payload = collect_once()
            payload["source"] = "lan_collector"
            payload["collector_id"] = collector_id
            payload["site"] = site
            result = upload(payload)
            print(
                f"[collector] snapshot={result.get('snapshot_id')} "
                f"nodes={len(payload.get('nodes', []))} edges={len(payload.get('edges', []))}",
                flush=True,
            )
        except Exception as exc:
            print(f"[collector] scan/upload failed: {exc}", file=sys.stderr, flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
