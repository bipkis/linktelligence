"""Internal HTTP wrapper for the isolated Nmap/Nuclei scanner container."""
from __future__ import annotations

import hmac
import os
import subprocess
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .network_scanner import run_network_scan

app = FastAPI(
    title="Linktelligence Network Scanner",
    description="Internal scanner service; reachable only inside the Compose network.",
    version="1.0.0",
)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=64)


def _authorize(value: str | None) -> None:
    expected = os.getenv("CVE_SCANNER_API_KEY", "")
    if not expected:
        raise HTTPException(status_code=503, detail="CVE_SCANNER_API_KEY is not configured")
    if not value or not hmac.compare_digest(value, expected):
        raise HTTPException(status_code=401, detail="Invalid scanner API key")


@app.get("/health")
def health() -> dict[str, Any]:
    import shutil
    return {
        "status": "ok",
        "nmap_available": shutil.which(os.getenv("CVE_NMAP_BIN", "nmap")) is not None,
        "nuclei_available": shutil.which(os.getenv("CVE_NUCLEI_BIN", "nuclei")) is not None,
        "templates_installed": os.path.isdir(os.path.expanduser(os.getenv("CVE_NUCLEI_TEMPLATES_DIR", "~/nuclei-templates"))),
        "service_profiles_configured": bool(os.getenv("CVE_NUCLEI_SERVICE_TEMPLATES_JSON", "").strip()),
        "allowlist_configured": bool(os.getenv("CVE_ALLOWED_CIDRS", "").strip()),
    }


@app.post("/scan")
def scan(
    payload: ScanRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    _authorize(x_api_key)
    try:
        return run_network_scan(payload.target)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Scanner timed out") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
