import pytest
from fastapi.testclient import TestClient

import server
from linktelligence_platform.storage import _connect

BASE = "/api/v1/platform/topology"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "history-admin")
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "test.sqlite3"))
    with TestClient(server.app, headers={"X-API-Key": "history-admin"}) as c:
        yield c


def put_graph(client, offset=0, site="lab", load=1, with_assets=True):
    ids = [offset, offset + 1]
    result = client.post(BASE, json={
        "site": site, "collector_id": "lab-01", "source": "lan_collector",
        "nodes": [{"id": ids[0], "type": "switch"}, {"id": ids[1], "type": "host"}],
        "edges": [{"source": ids[1], "target": ids[0], "bandwidth": 100, "throughput": load}],
        "assets": [{"node_id": n, "hostname": f"lab-{i}"} for i, n in enumerate(ids)] if with_assets else [],
    })
    assert result.status_code == 200, result.text
    return result.json()


def test_history_and_compare(client):
    a = put_graph(client)["snapshot_id"]
    b = put_graph(client, 10, load=9)["snapshot_id"]
    other = put_graph(client, site="other")["snapshot_id"]
    page = client.get(BASE + "/history?limit=1&site=lab").json()
    assert page["total"] == 2 and page["items"][0]["snapshot_id"] == b
    assert client.get(BASE + "/history?offset=1&site=lab").json()["items"][0]["snapshot_id"] == a
    assert client.get(BASE + "/snapshots/" + a).json()["topology"]["edges"][0]["throughput"] == 1
    diff = client.get(BASE + f"/compare?before={a}&after={b}").json()
    assert diff["same_model"] and diff["provisional"]
    assert not any(diff["nodes"].values())
    assert diff["edges"]["changed"][0]["after"]["throughput"] == 9
    assert client.get(BASE + f"/compare?before={a}&after={other}").status_code == 409
    assert client.get(BASE + "/snapshots/missing").status_code == 404
    assert client.get(BASE + "/history", headers={"X-API-Key": "wrong"}).status_code == 401


def test_unmapped_nodes_require_explicit_matching(client):
    a = put_graph(client, with_assets=False)["snapshot_id"]
    b = put_graph(client, with_assets=False)["snapshot_id"]
    url = BASE + f"/compare?before={a}&after={b}"
    assert client.get(url).status_code == 409
    assert not any(client.get(url + "&by_id=true").json()["nodes"].values())


def test_independent_labels_and_revision(client):
    a = put_graph(client)
    b = put_graph(client, offset=2)
    url = BASE + "/snapshots/" + a["snapshot_id"]
    other = BASE + "/snapshots/" + b["snapshot_id"]
    evaluation = client.get(url + "/evaluation").json()
    assert evaluation["reviewed"] == 0 and evaluation["score_mae"] is None
    data = {"reviewer": "test", "note": "fixture only", "revision": 0, "real_network": True,
            "bottleneck": bool(a["model"]["bottleneck"]["predicted"]), "score": 0.0}
    assert client.put(url + "/review", json=dict(data, real_network=False)).status_code == 422
    assert client.put(url + "/review", json=data, headers={"X-API-Key":"bad"}).status_code == 401
    assert client.put(url + "/review", json=data).status_code == 200
    assert client.put(url + "/review", json=data).status_code == 409
    assert client.put(other + "/review", json=dict(data, score=None, bottleneck=None,
                      security_class=b["model"]["security"]["predicted_class"])).status_code == 200
    metrics = client.get(url + "/evaluation").json()
    assert metrics["reviewed"] == 2 and metrics["load_n"] == metrics["security_n"] == 1
    assert metrics["load_accuracy"] == metrics["security_accuracy"] == 1
    assert metrics["score_mae"] == a["model"]["score"]
    assert client.put(url + "/review", json=dict(data, revision=1, bottleneck=not data["bottleneck"])).is_success
    assert client.get(url + "/evaluation").json()["load_accuracy"] == 0
    with _connect() as conn:
        conn.execute("UPDATE topology_snapshots SET diagnostics_json=json_set(diagnostics_json, '$.model_sha256','older') WHERE snapshot_id=?", (b["snapshot_id"],))
    assert client.get(url + "/evaluation").json()["reviewed"] == 1


def test_demo_excluded(client):
    demo = client.get("/api/sample").json()
    demo.pop("source_file")
    item = client.post(BASE, json=demo).json()
    assert item["diagnostics"]["demo"]
    url = BASE + "/snapshots/" + item["snapshot_id"] + "/review"
    response = client.put(url, json={"reviewer":"test", "note":"demo", "revision":0,
                                     "real_network":True, "security_class":0})
    assert response.status_code == 409


def test_changed_types_and_links_and_legacy_snapshot(client):
    a = put_graph(client)["snapshot_id"]
    result = client.post(BASE, json={
        "site":"lab", "collector_id":"lab-01", "source":"lan_collector",
        "nodes":[{"id":10,"type":"router"},{"id":11,"type":"printer"}],
        "edges":[{"source":10,"target":11,"bandwidth":100,"throughput":0}],
        "assets":[{"node_id":10,"hostname":"lab-0"},{"node_id":11,"hostname":"lab-new"}],
    }).json()
    b = result["snapshot_id"]
    with _connect() as conn:
        conn.execute("UPDATE topology_snapshots SET diagnostics_json='{}' WHERE snapshot_id=?", (a,))
    diff = client.get(BASE + f"/compare?before={a}&after={b}").json()
    assert diff["same_model"] is False
    assert diff["nodes"]["changed"] == [{"key":"hostname:lab-0","before":"switch","after":"router"}]
    assert diff["nodes"]["removed"][0]["key"] == "hostname:lab-1"
    assert diff["nodes"]["added"][0]["key"] == "hostname:lab-new"
    assert len(diff["edges"]["added"]) == len(diff["edges"]["removed"]) == 1
    assert not client.get(BASE + "/snapshots/" + a).json()["reviewable"]
