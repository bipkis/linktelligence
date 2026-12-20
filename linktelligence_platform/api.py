"""Unified REST API for topology snapshots, assets and vulnerability findings."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Header
from pydantic import ValidationError

from cve_researcher.api import require_admin, require_collector
from .topology_quality import assess_topology
from .interface_metrics import attach_metrics
from .topology_history import history_router
from .telemetry import router as telemetry_router
from .api_models import (
    ExecutorClaimRequest,
    AptRefreshResult,
    ExecutorEnrollmentRequest,
    ExecutorExecutionClaimRequest,
    ExecutorExecutionHeartbeatRequest,
    ExecutorExecutionPhaseRequest,
    ExecutorExecutionResultRequest,
    ExecutionJobCreateRequest,
    ExecutionReconciliationRequest,
    ExecutorSimulationResultRequest,
    PlatformTopologyRequest,
    RiskContext,
    RemediationApprovalRequest,
    RemediationPlanRequest,
    RemediationSimulationRequest,
)
from .remediation import (
    create_draft_plan,
    get_remediation_plan,
    list_remediation_plans,
)
from .storage import (
    get_asset,
    latest_topology,
    list_assets,
    list_findings_page,
    overview,
    save_topology,
)
from .execution_jobs import (
    ExecutionJobError,
    _execution_install_enabled,
    _require_execution_control_plane,
    advance_execution_job,
    cancel_execution_job,
    claim_execution_job,
    create_execution_job,
    get_execution_job,
    heartbeat_execution_job,
    list_execution_jobs,
    submit_execution_job_result,
    transition_execution_job,
)
from .remediation_jobs import (
    RemediationJobError,
    annotate_remediation_status,
    approve_simulation,
    configured_admin_principal,
    reject_simulation,
    claim_simulation,
    queue_apt_refresh,
    finish_apt_refresh,
    create_simulation,
    enroll_executor,
    get_execution,
    get_simulation,
    get_latest_simulation_for_plan,
    list_audit_events,
    require_executor,
    revoke_executor,
    submit_simulation_result,
)

router = APIRouter(prefix="/api/v1/platform", tags=["Unified Platform"])
router.include_router(history_router)
router.include_router(telemetry_router)


@router.post("/topology/risk-example", dependencies=[Depends(require_admin)])
def risk_example(review: RiskContext, busy: bool = False) -> dict[str, Any]:
    """Synthetic ring with one access device. Never save demo data or touch telemetry."""
    from .risk import assess_risk
    nodes = [{"id": i, "type": "host" if i == 4 else "switch"} for i in range(5)]
    edges = [dict(source=i, target=j, bandwidth=1000, throughput=950 if busy and i == 0 else 200,
                  evidence=dict(link="inventory", bandwidth="measured", throughput="measured"))
             for i, j in [(0, 1), (1, 2), (2, 3), (3, 0), (3, 4)]]
    return assess_risk(nodes, edges, assess_topology(nodes, edges), review, demo=True)


@router.post("/topology", dependencies=[Depends(require_collector)])
def ingest_topology(payload: PlatformTopologyRequest) -> dict[str, Any]:
    """Run GNN + deterministic diagnostics and persist one correlated snapshot."""
    try:
        # Keep the feature pipeline and validation identical to legacy /api/analyze.
        import server
        request = server.TopologyRequest.model_validate({
            "nodes": payload.nodes,
            "edges": [edge.model_dump(exclude={"evidence"}) for edge in payload.edges],
        })
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc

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

    enriched = [edge.model_dump(mode="json", exclude_none=True) for edge in payload.edges]
    interface_metrics = attach_metrics(payload, enriched)
    if interface_metrics and interface_metrics["applied_edges"]:
        request = server.TopologyRequest.model_validate({
            "nodes": payload.nodes,
            "edges": [{k: v for k, v in e.items() if k != "evidence"} for e in enriched],
        })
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

    # Store provenance separately from the four numeric GNN inputs per edge.
    edges = enriched
    if interface_metrics is not None:
        diagnostics["interface_metrics"] = interface_metrics
    quality = assess_topology(nodes, edges)
    diagnostics["input_quality"] = quality
    diagnostics["model_sha256"] = server.MODEL_SHA256
    sample = server._pick_sample()
    diagnostics["demo"] = bool(
        sample and nodes == sample["nodes"] and [e.model_dump() for e in request.edges] == sample["edges"]
    )
    from .risk import assess_risk
    diagnostics["risk_v2"] = assess_risk(
        nodes, edges, quality, payload.risk_context,
        diagnostics["demo"] or payload.source.lower() in {"demo", "synthetic", "simulate", "test"},
    )
    if not edges:
        summary = "Нет данных о связях. Нельзя оценить связность и перегрузку сети."
    elif quality["load_estimate"]:
        summary = "Предварительная оценка. Связи или метрики требуют проверки. " + summary
    topology = {"nodes": nodes, "edges": edges}
    if payload.risk_context is not None:
        topology["risk_context"] = payload.risk_context.model_dump()
    if payload.collector_interfaces:
        topology["collector_interfaces"] = [row.model_dump() for row in payload.collector_interfaces]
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
def assets(limit: int = Query(default=200, ge=1, le=500), compact: bool = False) -> dict[str, Any]:
    items = list_assets(limit=limit)
    annotate_remediation_status(items)
    if compact:
        for item in items:
            item.pop("metadata_json", None)
            policy = item["metadata"].get("apt_policy")
            if isinstance(policy, dict):
                policy.pop("packages", None)
    return {
        "items": items,
        "count": len(items),
        "execution_enabled": _execution_install_enabled(),
    }


@router.get("/assets/{asset_key}", dependencies=[Depends(require_admin)])
def asset_detail(asset_key: str) -> dict[str, Any]:
    item = get_asset(asset_key)
    if item is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    annotate_remediation_status([item])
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


@router.post("/remediation/plans", status_code=201, dependencies=[Depends(require_admin)])
def remediation_plan_create(payload: RemediationPlanRequest) -> dict[str, Any]:
    """Create a persisted, non-executable remediation proposal for selected Grype findings."""
    if len(set(payload.finding_keys)) != len(payload.finding_keys):
        raise HTTPException(status_code=422, detail="finding_keys must not contain duplicates")
    try:
        return create_draft_plan(payload.asset_key, payload.finding_keys)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/remediation/plans", dependencies=[Depends(require_admin)])
def remediation_plans_list(
    limit: int = Query(default=50, ge=1, le=100),
    asset_key: str = Query(default="", max_length=255),
) -> dict[str, Any]:
    """List saved remediation proposals."""
    items = list_remediation_plans(limit=limit, asset_key=asset_key)
    return {"items": items, "count": len(items)}


@router.get("/remediation/plans/{plan_id}", dependencies=[Depends(require_admin)])
def remediation_plan_detail(plan_id: str) -> dict[str, Any]:
    """Return one saved remediation proposal."""
    plan = get_remediation_plan(plan_id)
    if plan is None:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    return plan


@router.post(
    "/remediation/executors/enrollments",
    status_code=201,
    dependencies=[Depends(require_admin)],
)
def remediation_executor_enroll(payload: ExecutorEnrollmentRequest) -> dict[str, Any]:
    """Issue a one-time token bound to one asset machine identity in the active executor mode."""
    try:
        return enroll_executor(payload.asset_key)
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post(
    "/remediation/executors/enrollments/{executor_id}/revoke",
    dependencies=[Depends(require_admin)],
)
def remediation_executor_revoke(executor_id: str) -> dict[str, Any]:
    try:
        return revoke_executor(executor_id)
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post(
    "/remediation/plans/{plan_id}/simulate",
    status_code=202,
    dependencies=[Depends(require_admin)],
)
def remediation_plan_simulate(
    plan_id: str,
    payload: RemediationSimulationRequest,
) -> dict[str, Any]:
    try:
        return create_simulation(plan_id, payload.idempotency_key)
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get(
    "/remediation/plans/{plan_id}/simulation",
    dependencies=[Depends(require_admin)],
)
def remediation_latest_simulation(plan_id: str) -> dict[str, Any]:
    item = get_latest_simulation_for_plan(plan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="No simulation found for this remediation plan")
    return item


@router.get(
    "/remediation/simulations/{simulation_id}",
    dependencies=[Depends(require_admin)],
)
def remediation_simulation_detail(simulation_id: str) -> dict[str, Any]:
    item = get_simulation(simulation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Remediation simulation not found")
    return item


@router.post(
    "/remediation/simulations/{simulation_id}/approve",
    status_code=201,
    dependencies=[Depends(require_admin)],
)
def remediation_simulation_approve(
    simulation_id: str,
    payload: RemediationApprovalRequest,
) -> dict[str, Any]:
    try:
        return approve_simulation(
            simulation_id, payload.idempotency_key,
            configured_admin_principal(), payload.comment,
        )
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post(
    "/remediation/simulations/{simulation_id}/reject",
    status_code=201,
    dependencies=[Depends(require_admin)],
)
def remediation_simulation_reject(
    simulation_id: str,
    payload: RemediationApprovalRequest,
) -> dict[str, Any]:
    try:
        return reject_simulation(
            simulation_id, payload.idempotency_key,
            configured_admin_principal(), payload.comment,
        )
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get(
    "/remediation/executions/{execution_id}",
    dependencies=[Depends(require_admin)],
)
def remediation_execution_detail(execution_id: str) -> dict[str, Any]:
    item = get_execution(execution_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Remediation execution record not found")
    return item




@router.post(
    "/remediation/approvals/{approval_id}/execution-jobs",
    status_code=201,
    dependencies=[Depends(require_admin)],
)
def remediation_execution_job_create(
    approval_id: str,
    payload: ExecutionJobCreateRequest,
) -> dict[str, Any]:
    """Queue the separately authorized host-bound APT transaction.

    This request does not run APT. Execution still requires the server-side and
    host-local installation opt-ins plus successful host preflight.
    """
    try:
        _require_execution_control_plane()
        job = create_execution_job(
            approval_id,
            payload.idempotency_key,
            configured_admin_principal(),
            payload.comment,
        )
        return {
            "job": job,
            "execution_enabled": _execution_install_enabled(),
            "note": (
                "The job is queued. No package command is run by this request; "
                "the enrolled worker may execute only when both server-side and "
                "host-local installation opt-ins are enabled and preflight passes."
            ),
        }
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get(
    "/remediation/execution-jobs",
    dependencies=[Depends(require_admin)],
)
def remediation_execution_jobs_list(
    approval_id: str = Query(default="", max_length=128),
    asset_key: str = Query(default="", max_length=255),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    items = list_execution_jobs(asset_key=asset_key, approval_id=approval_id, limit=limit)
    return {
        "items": items,
        "count": len(items),
        "execution_enabled": _execution_install_enabled(),
    }


@router.get(
    "/remediation/execution-jobs/{execution_id}",
    dependencies=[Depends(require_admin)],
)
def remediation_execution_job_detail(execution_id: str) -> dict[str, Any]:
    item = get_execution_job(execution_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Execution job not found")
    return {"job": item, "execution_enabled": _execution_install_enabled()}


@router.post(
    "/remediation/execution-jobs/{execution_id}/cancel",
    dependencies=[Depends(require_admin)],
)
def remediation_execution_job_cancel(execution_id: str) -> dict[str, Any]:
    try:
        job = cancel_execution_job(
            execution_id,
            actor_id=configured_admin_principal(),
        )
        return {"job": job, "execution_enabled": _execution_install_enabled()}
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

@router.get("/remediation/audit", dependencies=[Depends(require_admin)])
def remediation_audit(
    asset_key: str = Query(default="", max_length=255),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    items = list_audit_events(asset_key=asset_key, limit=limit)
    return {"items": items, "count": len(items)}


executor_router = APIRouter(
    prefix="/api/v1/executor",
    tags=["Remediation Executor"],
)


@router.post("/remediation/apt-refresh", status_code=202, dependencies=[Depends(require_admin)])
def request_apt_refresh(payload: ExecutorEnrollmentRequest) -> dict[str, Any]:
    try:
        return queue_apt_refresh(payload.asset_key)
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/apt-refresh/{refresh_id}/result")
def apt_refresh_result(
    refresh_id: str,
    payload: AptRefreshResult,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        return finish_apt_refresh(enrollment, refresh_id, payload)
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/jobs/claim")
def executor_job_claim(
    payload: ExecutorClaimRequest,
    refresh_version: str = Header(default="", alias="X-APT-Refresh"),
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        job = claim_simulation(enrollment, payload.machine_id, can_refresh=refresh_version == "1")
        return {"job": job, "execution_enabled": False}
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/jobs/{simulation_id}/simulation-result")
def executor_simulation_result(
    simulation_id: str,
    payload: ExecutorSimulationResultRequest,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        return submit_simulation_result(
            enrollment,
            simulation_id,
            payload.model_dump(),
        )
    except RemediationJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc



@executor_router.post("/execution-jobs/claim")
def executor_execution_job_claim(
    payload: ExecutorExecutionClaimRequest,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        job = claim_execution_job(
            enrollment,
            payload.machine_id,
            payload.claim_id,
            payload.worker_version,
            execution_requested=payload.execution_requested,
        )
        return {
            "job": job,
            "execution_enabled": bool(payload.execution_requested),
            "note": (
                "Server-side APT execution gate accepted this claim."
                if payload.execution_requested
                else "Control-plane claim only; package execution was not requested."
            ),
        }
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/execution-jobs/{execution_id}/heartbeat")
def executor_execution_job_heartbeat(
    execution_id: str,
    payload: ExecutorExecutionHeartbeatRequest,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        job = heartbeat_execution_job(
            enrollment,
            execution_id,
            payload.machine_id,
            payload.claim_id,
        )
        return {"job": job, "execution_enabled": _execution_install_enabled()}
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/execution-jobs/{execution_id}/phase")
def executor_execution_job_phase(
    execution_id: str,
    payload: ExecutorExecutionPhaseRequest,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        job = advance_execution_job(
            enrollment,
            execution_id,
            payload.machine_id,
            payload.claim_id,
            payload.phase,
        )
        return {
            "job": job,
            "phase_accepted": True,
            "execution_enabled": _execution_install_enabled(),
        }
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@executor_router.post("/execution-jobs/{execution_id}/result")
def executor_execution_job_result(
    execution_id: str,
    payload: ExecutorExecutionResultRequest,
    enrollment: dict[str, Any] = Depends(require_executor),
) -> dict[str, Any]:
    try:
        job = submit_execution_job_result(
            enrollment,
            execution_id,
            payload.model_dump(),
        )
        return {"job": job, "execution_enabled": _execution_install_enabled()}
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post(
    "/remediation/execution-jobs/{execution_id}/reconcile",
    dependencies=[Depends(require_admin)],
)
def remediation_execution_job_reconcile(
    execution_id: str,
    payload: ExecutionReconciliationRequest,
) -> dict[str, Any]:
    try:
        job = transition_execution_job(
            execution_id,
            payload.status,
            actor_type="admin",
            actor_id=configured_admin_principal(),
            result={
                "status": payload.status,
                "reconciled_by_admin": True,
                "comment": payload.comment,
            },
            reconciliation=True,
        )
        return {"job": job, "execution_enabled": _execution_install_enabled()}
    except ExecutionJobError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
