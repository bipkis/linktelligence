"""Read immutable topology snapshots and evaluate their original predictions."""
from collections import Counter
from contextlib import closing
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator

from cve_researcher.api import require_admin
from .storage import _connect, utc_now


history_router = APIRouter(prefix="/topology", dependencies=[Depends(require_admin)])


def _snapshot(conn, snapshot_id):
    row = conn.execute("SELECT * FROM topology_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Topology snapshot not found")
    result = dict(row)
    for key in ("topology", "model", "diagnostics"):
        result[key] = json.loads(result.pop(key + "_json"))
    # Historical views must not project current hostnames or today's findings onto past nodes.
    result["asset_links"] = [dict(link) for link in conn.execute(
        "SELECT node_id,asset_key FROM topology_asset_links WHERE snapshot_id=? ORDER BY node_id",
        (snapshot_id,),
    )]
    result["reviewable"] = bool(
        result["edges_count"] and result["diagnostics"].get("model_sha256")
        and not result["diagnostics"].get("demo")
        and result["source"].lower() not in {"demo", "synthetic", "simulate", "test"}
    )
    return result


@history_router.get("/history")
def history(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0, le=2147483647),
            site: str | None = Query(None, max_length=255)):
    where = "" if site is None else " WHERE site=?"
    args = () if site is None else (site,)
    with closing(_connect()) as conn:
        conn.execute("BEGIN")
        total = conn.execute("SELECT count(*) FROM topology_snapshots" + where, args).fetchone()[0]
        rows = conn.execute("""
            SELECT snapshot_id,created_at,site,collector_id,source,nodes_count,edges_count,
                   json_extract(diagnostics_json,'$.risk_v2.version') AS risk_version,
                   json_extract(diagnostics_json,'$.risk_v2.predicted_class') AS risk_class,
                   json_extract(diagnostics_json,'$.risk_v2.demo') AS risk_demo,
                   json_extract(model_json,'$.score') AS score,
                   json_extract(diagnostics_json,'$.input_quality.load_estimate') AS provisional,
                   json_extract(diagnostics_json,'$.demo') AS demo
            FROM topology_snapshots""" + where +
            " ORDER BY created_at DESC, snapshot_id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        return {"items": [dict(row) for row in rows], "total": total, "offset": offset}


def _scope(s):
    return s["site"], s["collector_id"], s["source"]


def _index(snapshot, by_id):
    graph = snapshot["topology"]
    keys = {x["node_id"]: x["asset_key"] for x in snapshot["asset_links"]}
    counts = Counter(keys.values())
    mapped, nodes, edges = {}, {}, {}
    for node in graph["nodes"]:
        nid = node["id"]
        key = keys.get(nid)
        if by_id:
            key = f"node:{nid}"
        elif not key or key.startswith("observed:") or counts[key] != 1:
            continue
        mapped[nid] = key
        nodes[key] = node["type"]
    for e in graph["edges"]:
        if e["source"] not in mapped or e["target"] not in mapped:
            continue
        pair = tuple(sorted((mapped[e["source"]], mapped[e["target"]])))
        ev = e.get("evidence") or {}
        edges[pair] = {
            "bandwidth": e["bandwidth"], "throughput": e["throughput"],
            "link": ev.get("link", "unknown"),
            "bandwidth_source": ev.get("bandwidth", "unknown"),
            "throughput_source": ev.get("throughput", "unknown"),
        }
    skipped = {"nodes": len(graph["nodes"]) - len(nodes), "edges": len(graph["edges"]) - len(edges)}
    return nodes, edges, skipped


def _changes(a, b):
    return {
        "added": [{"key": k, "after": b[k]} for k in sorted(b.keys() - a.keys())],
        "removed": [{"key": k, "before": a[k]} for k in sorted(a.keys() - b.keys())],
        "changed": [{"key": k, "before": a[k], "after": b[k]}
                    for k in sorted(a.keys() & b.keys()) if a[k] != b[k]],
    }


@history_router.get("/compare")
def compare(before: str, after: str, by_id: bool = False):
    if before == after:
        raise HTTPException(422, "Выберите два разных снимка")
    with closing(_connect()) as conn:
        a, b = _snapshot(conn, before), _snapshot(conn, after)
    if _scope(a) != _scope(b):
        raise HTTPException(409, "Выберите одну площадку, один источник и один коллектор")
    an, ae, skipped_a = _index(a, by_id)
    bn, be, skipped_b = _index(b, by_id)
    if not an or not bn:
        raise HTTPException(409, "Нет однозначной привязки устройств. Проверьте стабильность ID узлов.")
    version = a["diagnostics"].get("model_sha256")
    same = bool(version and version == b["diagnostics"].get("model_sha256"))
    return {"before": before, "after": after, "by_id": by_id,
            "nodes": _changes(an, bn), "edges": _changes(ae, be),
            "excluded": [skipped_a, skipped_b], "same_model": same,
            "risk_versions": [
                {k: (s["diagnostics"].get("risk_v2") or {}).get(k)
                 for k in ("version", "model_sha256", "predicted_class")} for s in (a, b)],
            "scores": [s["model"].get("score") if s["edges_count"] else None for s in (a, b)],
            "provisional": any(s["diagnostics"].get("input_quality", {}).get("load_estimate", True)
                               for s in (a, b))}


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    revision: int = Field(ge=0)
    real_network: bool
    reviewer: str = Field(min_length=1, max_length=100)
    note: str = Field(min_length=1, max_length=1000)
    bottleneck: bool | None = None
    security_class: int | None = Field(None, ge=0, le=2)
    score: float | None = Field(None, ge=0, le=1, allow_inf_nan=False)

    @model_validator(mode="after")
    def check_labels(self):
        if not self.real_network or all(v is None for v in (self.bottleneck, self.security_class, self.score)):
            raise ValueError("Confirm a real network and supply at least one independent reference")
        return self


def _latest_review(conn, snapshot_id):
    row = conn.execute("SELECT * FROM topology_reviews WHERE snapshot_id=? ORDER BY revision DESC LIMIT 1",
                       (snapshot_id,)).fetchone()
    return dict(row) if row else None


@history_router.get("/snapshots/{snapshot_id}")
def detail(snapshot_id: str):
    with closing(_connect()) as conn:
        result = _snapshot(conn, snapshot_id)
        result["review"] = _latest_review(conn, snapshot_id)
        return result


@history_router.put("/snapshots/{snapshot_id}/review")
def review(snapshot_id: str, data: Review):
    with closing(_connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        s = _snapshot(conn, snapshot_id)
        if not s["reviewable"]:
            raise HTTPException(409, "Нужен реальный снимок со связями и известной версией GNN")
        current = _latest_review(conn, snapshot_id)
        if data.revision != (current["revision"] if current else 0):
            raise HTTPException(409, "Оценка изменилась. Откройте снимок заново")
        conn.execute("""INSERT INTO topology_reviews
            (snapshot_id,revision,reviewed_at,reviewer,note,bottleneck,security_class,score)
            VALUES (?,?,?,?,?,?,?,?)""",
            (snapshot_id, data.revision + 1, utc_now(), data.reviewer, data.note,
             data.bottleneck, data.security_class, data.score))
        return _latest_review(conn, snapshot_id)


@history_router.get("/snapshots/{snapshot_id}/evaluation")
def evaluation(snapshot_id: str):
    with closing(_connect()) as conn:
        s = _snapshot(conn, snapshot_id)
        version = s["diagnostics"].get("model_sha256")
        # Only the most recent review of each snapshot contributes to the sample.
        row = conn.execute("""
            SELECT count(*) AS reviewed,
                   count(CASE WHEN coalesce(json_extract(diagnostics_json,
                        '$.input_quality.load_estimate'),1) THEN 1 END) AS provisional_count,
                   count(bottleneck) AS load_n,
                   avg(bottleneck=json_extract(model_json,'$.bottleneck.predicted')) AS load_accuracy,
                   count(security_class) AS security_n,
                   avg(security_class=json_extract(model_json,'$.security.predicted_class')) AS security_accuracy,
                   count(score) AS score_n,
                   avg(abs(score-json_extract(model_json,'$.score'))) AS score_mae
            FROM topology_reviews r JOIN topology_snapshots s USING(snapshot_id)
            WHERE site IS ? AND collector_id IS ? AND source=?
              AND json_extract(diagnostics_json,'$.model_sha256')=?
              AND revision=(SELECT max(revision) FROM topology_reviews t WHERE t.snapshot_id=r.snapshot_id)
        """, (*_scope(s), version)).fetchone()
        return {"model_sha256": version, **dict(row)}
