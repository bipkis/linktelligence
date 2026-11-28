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


@router.get("/health")
def cve_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "external_scanner": {
            "nmap_available": shutil.which(os.getenv("CVE_NMAP_BIN", "nmap")) is not None,
            "nuclei_available": shutil.which(os.getenv("CVE_NUCLEI_BIN", "nuclei")) is not None,
        },
        "host_scanner": {
            "grype_available_on_server": shutil.which("grype") is not None,
            "note": "Grype normally runs on each host through the Linktelligence agent",
        },
        "target_allowlist_configured": bool(os.getenv("CVE_ALLOWED_CIDRS", "").strip()),
    }


@router.post("/network-scan", dependencies=[Depends(require_admin)])
def network_scan(payload: NetworkScanRequest) -> dict[str, Any]:
    try:
        report = run_network_scan(payload.target)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Network scan timed out") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    report_id = save_report("external", report["target"], report)
    return {"report_id": report_id, **report}


@router.post("/agent-reports", dependencies=[Depends(require_agent)])
def ingest_agent_report(payload: AgentReport) -> dict[str, Any]:
    report = payload.model_dump(mode="json")
    report_id = save_report("agent", payload.hostname, report)
    return {
        "status": "accepted",
        "report_id": report_id,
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
