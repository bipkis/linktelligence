"""Offline checks with the shipped model and the real platform routes."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import server
from lan_collector.linktelligence_collector import collected_edges


NODES = [
    {"id": 0, "type": "switch", "_mac": "02:00:00:00:00:01"},
    {"id": 1, "type": "host", "_mac": "02:00:00:00:00:02"},
    {"id": 2, "type": "host", "_mac": "02:00:00:00:00:03"},
]
LINK = {"source_mac": NODES[1]["_mac"], "target_mac": "02-00-00-00-00-01", "link": "lldp"}
BASE = "/api/v1/platform"


def export(*links, hours=0):
    return {"observed_at": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(),
            "links": list(links)}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "demo-admin")
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "test.sqlite3"))
    with TestClient(server.app, headers={"X-API-Key": "demo-admin"}) as c:
        yield c


def submit(client, edges, count=2):
    nodes = [{"id": n["id"], "type": n["type"]} for n in NODES[:count]]
    return client.post(BASE + "/topology", json={"nodes": nodes, "edges": edges})


def test_observations_round_trip_keep_model_inputs(client):
    measured = {**LINK, "bandwidth": 1000, "throughput": 0}
    fdb = {**LINK, "link": "fdb"}
    edges = collected_edges(NODES, {}, "auto", export(fdb, measured))
    assert len(edges) == 1
    assert edges[0]["throughput"] == 0
    assert edges[0]["evidence"]["link"] == "lldp"
    reply = submit(client, edges)
    assert reply.status_code == 200, reply.text
    data = reply.json()
    quality = data["diagnostics"]["input_quality"]
    assert not quality["load_estimate"]
    assert quality["throughput_sources"] == {"measured": 1}
    saved = client.get(BASE + "/overview").json()["latest_topology"]
    assert saved["diagnostics"]["input_quality"] == quality
    assert saved["topology"] == data["topology"]
    plain = [{k: v for k, v in edges[0].items() if k != "evidence"}]
    legacy = submit(client, plain).json()
    assert legacy["model"] == data["model"]
    assert legacy["diagnostics"]["input_quality"]["link_sources"] == {"unknown": 1}
    assert legacy["diagnostics"]["input_quality"]["load_estimate"]


def test_partial_export_does_not_invent_links(client):
    edges = collected_edges(NODES, {0: 100}, "auto", export({**LINK, "link": "fdb"}))
    assert len(edges) == 1
    quality = submit(client, edges, 3).json()["diagnostics"]["input_quality"]
    assert quality["isolated_nodes"] == [2]
    assert quality["components"] == 2
    assert quality["bandwidth_sources"] == {"node_hint": 1}
    assert quality["link_sources"] == {"fdb": 1}
    assert quality["load_estimate"] and quality["structural_estimate"]


def test_stale_input_is_provisional(client):
    row = {**LINK, "bandwidth": 100, "throughput": 45}
    edges = collected_edges(NODES, {}, "auto", export(row, hours=2))
    quality = submit(client, edges).json()["diagnostics"]["input_quality"]
    assert quality["stale_at_ingestion"] == 1
    assert quality["load_estimate"]


def test_fallback_is_explicit(client):
    edges = collected_edges(NODES, {}, "auto")
    assert len(edges) == 2
    result = submit(client, edges, 3).json()
    quality = result["diagnostics"]["input_quality"]
    assert quality["link_sources"] == {"collapsed_core": 2}
    assert quality["throughput_sources"] == {"default": 2}
    assert quality["load_estimate"]
    assert submit(client, []).json()["diagnostics"]["input_quality"]["structural_estimate"]


@pytest.mark.parametrize("links", [
    [], [{**LINK, "target_mac": "02:01:02:03:04:05"}],
    [{**LINK, "link": "fdb", "throughput": 12}],
    [LINK, {**LINK, "bandwidth": 100}],
    [{**LINK, "throughput": True}], [{**LINK, "link": "fake"}],
])
def test_bad_import_is_not_silently_replaced(links):
    with pytest.raises(ValueError):
        collected_edges(NODES, {}, "auto", export(*links))


def test_ambiguous_mac():
    with pytest.raises(ValueError):
        collected_edges(NODES + [{**NODES[1], "id": 3}], {}, "auto", export(LINK))


@pytest.mark.parametrize("evidence", [
    {"link": "lldp"}, {"link": "collapsed_core", "throughput": "measured"},
    {"link": "invented"}, {"link": "fdb", "observed_at": "2099-01-01T00:00:00Z"},
])
def test_invalid_api_evidence(client, evidence):
    edge = dict(source=0, target=1, bandwidth=100, throughput=10, evidence=evidence)
    assert submit(client, [edge]).status_code == 422


def test_duplicate_undirected_edges_return_422(client):
    edges = collected_edges(NODES[:2], {}, "auto")
    assert submit(client, edges + [dict(edges[0], source=1, target=0)]).status_code == 422


def test_local_export_import_to_saved_graph(tmp_path, monkeypatch, client):
    import json
    from lan_collector import linktelligence_collector as collector

    path = tmp_path / "links.json"
    path.write_text(json.dumps(export({**LINK, "bandwidth": 500, "throughput": 14})))
    monkeypatch.setenv("COLLECTOR_LINKS_FILE", str(path))
    monkeypatch.setattr(collector, "local_arp", lambda: [
        {"ip": "192.0.2.1", "mac": NODES[0]["_mac"]},
        {"ip": "192.0.2.2", "mac": NODES[1]["_mac"]},
    ])
    monkeypatch.setattr(collector, "default_gateway", lambda: None)
    monkeypatch.setattr(collector.socket, "gethostbyaddr", lambda ip: (ip, [], []))
    args = collector.build_parser().parse_args(["collect"])
    payload = collector.cmd_collect(args)
    response = client.post(BASE + "/topology", json=payload)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["assets_linked"] == 2
    assert result["diagnostics"]["input_quality"]["load_estimate"] is False
    saved = client.get(BASE + "/topology/latest").json()
    assert saved["topology"]["edges"][0]["throughput"] == 14
    assert saved["topology"]["edges"][0]["evidence"]["link"] == "lldp"
