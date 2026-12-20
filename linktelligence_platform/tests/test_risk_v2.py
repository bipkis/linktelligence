from datetime import datetime, timezone
from itertools import product

import pytest
from pydantic import ValidationError

from linktelligence_platform.api import risk_example
from linktelligence_platform.api_models import RiskContext
from linktelligence_platform.risk import assess_risk
from linktelligence_platform.risk_gat import policy
from linktelligence_platform.topology_quality import assess_topology


def test_demo_real_checkpoint():
    classes = set()
    for a, b, busy in product([False, True], repeat=3):
        r = risk_example(RiskContext(protection=a, segmentation=b), busy)
        assert r["demo"] and r["status"] == "evaluated"
        assert r["predicted_class"] == r["rule_class"] == policy(False, False, busy, a, b)
        assert sum(r["probabilities"]) == pytest.approx(1)
        classes.add(r["predicted_class"])
    assert classes == {0, 1, 2, 3}


def test_missing_context_and_untrusted_values():
    result = risk_example(RiskContext())
    assert result["predicted_class"] is None
    assert result["categories"]["load"]["present"] is False
    assert result["categories"]["protection"]["present"] is None
    with pytest.raises(ValidationError):
        RiskContext(protection="false")


@pytest.mark.parametrize("kind", ["collapsed_core", "unknown", "stale", "partial", "inventory"])
def test_evidence(kind):
    nodes = [{"id": i, "type":"switch"} for i in range(5)]
    edges = [dict(source=i, target=i+1, bandwidth=1000, throughput=250,
                  evidence=dict(link="inventory", bandwidth="measured", throughput="measured",
                                observed_at=datetime.now(timezone.utc).isoformat())) for i in range(4)]
    ev = edges[0]["evidence"]
    if kind == "stale":
        ev["observed_at"] = "2020-01-01T00:00:00Z"
    elif kind == "partial":
        ev["throughput"] = "default"
    elif kind != "inventory":
        edges[0]["evidence"] = {"link":kind}
    r = assess_risk(nodes, edges, assess_topology(nodes, edges),
                    RiskContext(protection=False, segmentation=False))
    assert (r["predicted_class"] is not None) == (kind == "inventory")
    assert r["categories"]["load"]["present"] is (False if kind == "inventory" else None)
    if kind in {"partial", "inventory"}:
        assert r["categories"]["spof"]["present"] and r["categories"]["redundancy"]["present"]
    else:
        assert r["categories"]["spof"]["present"] is None


def test_archive_and_api(monkeypatch, tmp_path):
    import sys
    from unittest.mock import Mock
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from linktelligence_platform.api import router
    from linktelligence_platform.api_models import PlatformTopologyRequest

    monkeypatch.setenv("CVE_ADMIN_API_KEY", "fixture")
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "test.sqlite"))
    legacy = Mock(MODEL_SHA256="v1")
    legacy.TopologyRequest.model_validate.side_effect = lambda value: Mock(
        nodes=[Mock(id=n["id"], model_dump=Mock(return_value=n)) for n in value["nodes"]],
        edges=PlatformTopologyRequest.model_validate(value).edges)
    legacy._validate_types.return_value = []
    legacy._pick_sample.return_value = None
    legacy._run_model.return_value = {"score": .55, "bottleneck":{"predicted":0},
                                      "security":{"predicted_class":1}}
    legacy.build_diagnostics.side_effect = lambda *_: {"rule_results":{"bottleneck":False,"security_class":1}}
    legacy.summarize_predictions.return_value = "v1"
    monkeypatch.setitem(sys.modules, "server", legacy)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    path = "/api/v1/platform/topology"
    assert client.post(path+"/risk-example", json={}).status_code != 200
    client.headers["X-API-Key"] = "fixture"
    assert client.post(path+"/risk-example", json={}).json()["demo"]
    assert client.get(path+"/history").json()["total"] == 0
    payload = dict(nodes=[dict(id=i, type="switch") for i in range(5)],
                   edges=[dict(source=i, target=(i+1)%5, bandwidth=1000, throughput=100,
                               evidence=dict(link="inventory", bandwidth="measured", throughput="measured",
                                             observed_at=datetime.now(timezone.utc).isoformat())) for i in range(5)])
    ids = []
    for value, expected in [(False, 0), (True, 2)]:
        payload["risk_context"] = dict(protection=value, segmentation=False)
        response = client.post(path, json=payload)
        assert response.status_code == 200, response.text
        ids.append(response.json()["snapshot_id"])
        latest = client.get(path+"/latest").json()
        archived = client.get(path+"/snapshots/"+ids[-1]).json()
        assert latest["diagnostics"]["risk_v2"]["predicted_class"] == expected
        assert latest["diagnostics"] == archived["diagnostics"]
        assert archived["model"]["security"]["predicted_class"] == 1
        assert client.get(path+"/history").json()["items"][0]["risk_class"] == expected
    diff = client.get(path+"/compare", params=dict(before=ids[0], after=ids[1], by_id=True)).json()
    assert [r["predicted_class"] for r in diff["risk_versions"]] == [0,2]
