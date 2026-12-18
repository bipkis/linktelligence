"""Describe the evidence behind one topology without changing model features."""
from collections import Counter
from datetime import datetime, timedelta, timezone

OBSERVATION_AGE = timedelta(hours=1)


def assess_topology(nodes: list[dict], edges: list[dict]) -> dict:
    neighbors = {node["id"]: set() for node in nodes}
    links, bandwidth, throughput = Counter(), Counter(), Counter()
    cutoff = datetime.now(timezone.utc) - OBSERVATION_AGE
    stale = 0
    for edge in edges:
        a, b = edge["source"], edge["target"]
        neighbors[a].add(b)
        neighbors[b].add(a)
        evidence = edge.get("evidence") or {}
        observed = evidence.get("observed_at")
        if observed and datetime.fromisoformat(observed.replace("Z", "+00:00")) < cutoff:
            stale += 1
        for field, counts in (("link", links), ("bandwidth", bandwidth), ("throughput", throughput)):
            counts[evidence.get(field, "unknown")] += 1

    unseen = set(neighbors)
    components = 0
    while unseen:
        components += 1
        pending = [unseen.pop()]
        while pending:
            adjacent = neighbors[pending.pop()] & unseen
            unseen.difference_update(adjacent)
            pending.extend(adjacent)

    incomplete = not edges or components != 1 or stale > 0
    inferred = links["lldp"] != len(edges)
    estimated = bandwidth["measured"] != len(edges) or throughput["measured"] != len(edges)
    return {
        "edges": len(edges),
        "stale_at_ingestion": stale,
        "max_age_seconds": int(OBSERVATION_AGE.total_seconds()),
        "components": components,
        "isolated_nodes": sorted(node for node, peers in neighbors.items() if not peers),
        "link_sources": dict(links),
        "bandwidth_sources": dict(bandwidth),
        "throughput_sources": dict(throughput),
        "structural_estimate": incomplete or inferred,
        "load_estimate": incomplete or inferred or estimated,
    }
