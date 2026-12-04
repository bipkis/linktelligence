"""Unified REST API for topology snapshots, assets and vulnerability findings."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError

from cve_researcher.api import require_admin, require_collector
from .api_models import PlatformTopologyRequest
from .storage import (
    get_asset,
    latest_topology,
    list_assets,
    list_findings_page,
    overview,
    save_topology,
)

router = APIRouter(prefix="/api/v1/platform", tags=["Unified Platform"])


@router.post("/topology", dependencies=[Depends(require_collector)])
def ingest_topology(payload: PlatformTopologyRequest) -> dict[str, Any]:
    """Run GNN + deterministic diagnostics and persist one correlated snapshot."""
    try:
        # Keep the feature pipeline and validation identical to legacy /api/analyze.
        import server
        request = server.TopologyRequest.model_validate({
            "nodes": payload.nodes,
            "edges": payload.edges,
        })
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc

    bad_types = server._validate_types(request.nodes)
    if bad_types:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown node type(s): {bad_types}. Allowed: {server.NODE_TYPES}",
        )

    node_ids = {node.id for node in request.nodes}
    assets = [item.model_dump() for item in payload.assets]
    unknown_asset_nodes = sorted({item["node_id"] for item in assets} - node_ids)
    if unknown_asset_nodes:
        raise HTTPException(
            status_code=422,
            detail=f"Asset metadata references unknown node IDs: {unknown_asset_nodes}",
        )
    duplicate_asset_nodes = [
        node_id for node_id in {item["node_id"] for item in assets}
        if sum(item["node_id"] == node_id for item in assets) > 1
    ]
    if duplicate_asset_nodes:
        raise HTTPException(
            status_code=422,
            detail=f"Duplicate asset metadata for node IDs: {sorted(duplicate_asset_nodes)}",
        )

    nodes = [node.model_dump() for node in request.nodes]
    edges = [edge.model_dump() for edge in request.edges]
    model_out = server._run_model(request.nodes, request.edges)
    summary = server.summarize_predictions(model_out)
    diagnostics = server.build_diagnostics(nodes, edges)
    rule_results = diagnostics["rule_results"]
    diagnostics["comparison"] = {
        "bottleneck": {
            "gnn": model_out["bottleneck"]["predicted"] == 1,
            "rules": rule_results["bottleneck"],
            "matches": (model_out["bottleneck"]["predicted"] == 1) == rule_results["bottleneck"],
        },
        "security_class": {
            "gnn": model_out["security"]["predicted_class"],
            "rules": rule_results["security_class"],
            "matches": model_out["security"]["predicted_class"] == rule_results["security_class"],
        },
    }

    topology = {"nodes": nodes, "edges": edges}
    snapshot_id = save_topology(
        topology=topology,
        assets=assets,
        model=model_out,
        diagnostics=diagnostics,
        summary=summary,
        source=payload.source,
        collector_id=payload.collector_id,
        site=payload.site,
    )
    return {
        "status": "accepted",
        "snapshot_id": snapshot_id,
        "assets_linked": len(assets),
        "topology": topology,
        "model": model_out,
        "diagnostics": diagnostics,
        "summary": summary,
    }


@router.get("/overview", dependencies=[Depends(require_admin)])
def platform_overview() -> dict[str, Any]:
    return overview()


@router.get("/topology/latest", dependencies=[Depends(require_admin)])
def topology_latest() -> dict[str, Any]:
    data = latest_topology()
    if data is None:
        raise HTTPException(status_code=404, detail="No topology snapshot has been ingested")
    return data


@router.get("/assets", dependencies=[Depends(require_admin)])
def assets(limit: int = Query(default=200, ge=1, le=500)) -> dict[str, Any]:
    items = list_assets(limit=limit)
    return {"items": items, "count": len(items)}


@router.get("/assets/{asset_key}", dependencies=[Depends(require_admin)])
def asset_detail(asset_key: str) -> dict[str, Any]:
    item = get_asset(asset_key)
    if item is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return item


@router.get("/findings", dependencies=[Depends(require_admin)])
def findings(
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    severity: str = Query(default="", max_length=32),
    source: str = Query(default="", max_length=32),
    status: str = Query(default="open", max_length=32),
    finding_type: str = Query(default="", max_length=32),
    asset_key: str = Query(default="", max_length=255),
    search: str = Query(default="", max_length=255),
    sort_by: Literal[
        "severity", "last_seen", "first_seen", "hostname",
        "primary_ip", "vulnerability_id", "source", "finding_type", "package",
    ] = Query(default="severity"),
    sort_order: Literal["asc", "desc"] = Query(default="asc"),
) -> dict[str, Any]:
    items, total = list_findings_page(
        limit=limit,
        offset=offset,
        severity=severity,
        source=source,
        status=status,
        finding_type=finding_type,
        asset_key=asset_key,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return {
        "items": items,
        "count": len(items),
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort_by": sort_by,
        "sort_order": sort_order,
    }
