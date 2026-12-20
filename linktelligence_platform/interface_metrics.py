"""Freeze interface observations at ingestion, independently of graph layout."""
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
import math

from .telemetry import database
from .storage import _normal_mac

MAX_AGE = 75


def _mac(value):
    mac = _normal_mac(value or "")
    if not mac or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return ""
    return mac


def _latest(now):
    with closing(database()) as db:
        return db.execute("""SELECT h.hostname,h.ip,h.sample,m.alias_value AS known_mac
            FROM telemetry_hosts h
            LEFT JOIN asset_aliases a ON a.alias_type='machine_id' AND a.alias_value=h.machine
            LEFT JOIN assets b ON a.asset_key=b.asset_key
            LEFT JOIN asset_aliases m ON m.asset_key=b.asset_key AND m.alias_type='mac'
              AND m.alias_value=b.mac_address
            WHERE h.ts BETWEEN ? AND ?""", (now - MAX_AGE, now)).fetchall()


def attach_metrics(payload, edges):
    """Modify only the working copy. The database never supplies graph adjacency."""
    if payload.source != "lan_collector" or not payload.assets:
        return None
    now = datetime.now(timezone.utc).timestamp()
    macs = Counter(_mac(a.mac_address) for a in payload.assets)
    ips = Counter(a.ip for a in payload.assets)
    by_ip = defaultdict(list)
    for host in _latest(int(now)):
        by_ip[host["ip"]].append(host)
    degree = Counter(n for e in edges for n in (e["source"], e["target"]))
    types = {n["id"]: n["type"] for n in payload.nodes}
    observations = {}
    for asset in payload.assets:
        mac = _mac(asset.mac_address)
        if not mac or not asset.ip or macs[mac] != 1 or ips[asset.ip] != 1 or len(by_ip[asset.ip]) != 1:
            continue
        host = by_ip[asset.ip][0]
        sample = json.loads(host["sample"])
        ts = datetime.fromisoformat(sample["observed_at"].replace("Z", "+00:00")).timestamp()
        if not 0 <= now - ts <= MAX_AGE:
            continue
        adapters = [r for r in sample["interfaces"] if r["kind"] != "virtual"]
        matches = [r for r in adapters if _mac(r.get("mac_address")) == mac]
        # Legacy reports have no per-interface MAC. Allow display only.
        legacy = (len(adapters) == 1 and not adapters[0].get("mac_address")
                  and _mac(host["known_mac"]) == mac)
        if len(matches) != 1 and not legacy:
            continue
        row = adapters[0] if legacy else matches[0]
        reason = ""
        if legacy:
            reason = "legacy"
        elif not row.get("physical") or row["kind"] != "adapter":
            reason = "adapter"
        elif row["state"] != "up" or not row.get("speed_mbps"):
            reason = "speed"
        elif degree[asset.node_id] != 1 or types.get(asset.node_id) != "host":
            reason = "ambiguous"
        observations[asset.node_id] = dict(
            node_id=asset.node_id, hostname=host["hostname"], interface=row["name"],
            observed_at=sample["observed_at"], speed_mbps=row.get("speed_mbps"),
            rx_mbps=row.get("rx_mbps"), tx_mbps=row.get("tx_mbps"),
            sample_seconds=row.get("sample_seconds"), applied=False,
            reason=reason or "unconfirmed")
    for edge in edges:
        ev = edge.get("evidence") or {}
        if ev.get("link") not in {"lldp", "inventory"} or not ev.get("observed_at"):
            continue
        candidates = [observations[n] for n in (edge["source"], edge["target"])
                      if n in observations and observations[n]["reason"] == "unconfirmed"]
        if len(candidates) != 1:
            for candidate in candidates:
                candidate["reason"] = "ambiguous"
            continue
        match, = candidates
        age = now - datetime.fromisoformat(ev["observed_at"].replace("Z", "+00:00")).timestamp()
        if not 0 <= age <= 3600:
            match["reason"] = "stale"
            continue
        if "measured" in (ev["bandwidth"], ev["throughput"]):
            match["reason"] = "existing"
            continue
        rates = (match["rx_mbps"], match["tx_mbps"])
        if None in rates or max(rates) > match["speed_mbps"]:
            match["reason"] = "rates"
            continue
        match.update(applied=True, reason="applied", source=edge["source"], target=edge["target"],
                     original_bandwidth=edge["bandwidth"], original_throughput=edge["throughput"],
                     link_observed_at=ev["observed_at"])
        edge.update(bandwidth=match["speed_mbps"], throughput=math.floor(max(rates) + 0.5))
        ev.update(bandwidth="measured", throughput="measured", observed_at=match["observed_at"])
    return {"max_age_seconds": MAX_AGE, "nodes": list(observations.values()),
            "applied_edges": sum(o["applied"] for o in observations.values())}
