"""FastAPI routes for external scans and host-agent ingestion."""
from __future__ import annotations

import hmac
import os
import shutil
import subprocess
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from .network_scanner import run_network_scan
from .schemas import AgentReport
from .storage import get_report, list_reports, save_report
from linktelligence_platform.storage import record_agent_report, record_external_report

router = APIRouter(prefix="/api/v1/cve", tags=["CVE Researcher"])


class NetworkScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=64)


def _require_key(expected_env: str, supplied: str | None) -> None:
    expected = os.getenv(expected_env, "")
    if not expected:
        raise HTTPException(
            status_code=503,
            detail=f"{expected_env} is not configured; this operation is disabled",
        )
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


def require_admin(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    _require_key("CVE_ADMIN_API_KEY", x_api_key)


def require_agent(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    _require_key("CVE_AGENT_API_KEY", x_api_key)


def require_collector(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    collector_key = os.getenv("PLATFORM_COLLECTOR_API_KEY", "")
    admin_key = os.getenv("CVE_ADMIN_API_KEY", "")
    if not collector_key and not admin_key:
        raise HTTPException(status_code=503, detail="No topology ingestion key is configured")
    if not x_api_key or not any(
        expected and hmac.compare_digest(x_api_key, expected)
        for expected in (collector_key, admin_key)
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing collector/admin API key")


def _call_scanner_service(target: str) -> dict[str, Any]:
    scanner_url = os.getenv("CVE_SCANNER_URL", "").rstrip("/")
    if not scanner_url:
        return run_network_scan(target)
    import json
    import urllib.error
    import urllib.request
    key = os.getenv("CVE_SCANNER_API_KEY", "")
    if not key:
        raise RuntimeError("CVE_SCANNER_API_KEY is not configured")
    request = urllib.request.Request(
        scanner_url + "/scan",
        data=json.dumps({"target": target}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=int(os.getenv("CVE_SCANNER_HTTP_TIMEOUT", "1200"))) as response:
            return json.loads(response.read(20_000_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace")
        raise RuntimeError(f"Scanner service returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Scanner service unavailable: {exc.reason}") from exc


@router.get("/health")
def cve_health() -> dict[str, Any]:
    scanner_status: dict[str, Any] = {
        "nmap_available": shutil.which(os.getenv("CVE_NMAP_BIN", "nmap")) is not None,
        "nuclei_available": shutil.which(os.getenv("CVE_NUCLEI_BIN", "nuclei")) is not None,
    }
    scanner_url = os.getenv("CVE_SCANNER_URL", "").rstrip("/")
    if scanner_url:
        import json
        import urllib.error
        import urllib.request
        try:
            with urllib.request.urlopen(scanner_url + "/health", timeout=4) as response:
                scanner_status = json.loads(response.read(100_000).decode("utf-8"))
        except (OSError, ValueError, urllib.error.URLError) as exc:
            scanner_status = {"status": "unavailable", "detail": str(exc)[:500]}
    return {
        "status": "ok",
        "external_scanner": scanner_status,
        "host_scanner": {
            "grype_available_on_server": shutil.which("grype") is not None,
            "note": "Grype normally runs on each host through the Linktelligence agent",
        },
        "target_allowlist_configured": bool(os.getenv("CVE_ALLOWED_CIDRS", "").strip()),
    }


@router.post("/network-scan", dependencies=[Depends(require_admin)])
def network_scan(payload: NetworkScanRequest) -> dict[str, Any]:
    try:
        report = _call_scanner_service(payload.target)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except (subprocess.TimeoutExpired, TimeoutError) as exc:
        raise HTTPException(status_code=504, detail="Network scan timed out") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    report_id = save_report("external", report["target"], report)
    lifecycle = record_external_report(report_id, report)
    return {"report_id": report_id, **report, "lifecycle": lifecycle}


@router.post("/agent-reports", dependencies=[Depends(require_agent)])
def ingest_agent_report(payload: AgentReport) -> dict[str, Any]:
    report = payload.model_dump(mode="json")
    report_id = save_report("agent", payload.hostname, report)
    asset_key = record_agent_report(report_id, report)
    return {
        "status": "accepted",
        "report_id": report_id,
        "asset_key": asset_key,
        "asset": payload.hostname,
        "findings_received": len(payload.findings),
    }


@router.get("/reports", dependencies=[Depends(require_admin)])
def reports(
    limit: int = Query(default=50, ge=1, le=100),
    asset: str | None = Query(default=None, max_length=255),
) -> dict[str, Any]:
    items = list_reports(limit=limit, asset=asset)
    return {"items": items, "count": len(items)}


@router.get("/reports/{report_id}", dependencies=[Depends(require_admin)])
def report_detail(report_id: str) -> dict[str, Any]:
    item = get_report(report_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return item
