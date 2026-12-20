import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from pydantic import BaseModel

from cve_researcher.telemetry import tag_interfaces
from linktelligence_platform.api import ingest_topology
from linktelligence_platform.api_models import PlatformTopologyRequest
from linktelligence_platform.interface_metrics import attach_metrics
from linktelligence_platform.telemetry import Report, record
from linktelligence_platform.topology_history import detail

MAC = "02:00:00:00:01:02"


def timestamp(age=1):
    return (datetime.now(timezone.utc)-timedelta(seconds=age)).isoformat()


def send(age=1, **change):
    row = dict(name="eth0", kind="adapter", state="up", speed_mbps=1000, speed_source="ethtool",
               sample_seconds=15, rx_mbps=99.7, tx_mbps=9, mac_address=MAC, physical=True)
    record(Report(machine_id="a"*32, hostname="linux", primary_ip="192.168.1.97",
                  sample=dict(observed_at=timestamp(age), interfaces=[{**row, **change}])))


def topology(link="lldp", age=10):
    return PlatformTopologyRequest(source="lan_collector",
        nodes=[dict(id=1,type="router"),dict(id=2,type="host")],
        assets=[dict(node_id=2,ip="192.168.1.97",mac_address=MAC)],
        edges=[dict(source=1,target=2,bandwidth=100,throughput=10,
                    evidence=dict(link=link, observed_at=timestamp(age),
                                  bandwidth="default",throughput="default"))])


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH",str(tmp_path / "test.sqlite"))


def enrich(t):
    edges = [e.model_dump(mode="json") for e in t.edges]
    return attach_metrics(t, edges), edges[0]


@pytest.mark.parametrize("reason", ["collapsed_core", "fdb", "stale", "guest", "reset",
                                    "conflict", "measured", "duplicate", "wifi", "stale_link", "multiple"])
def test_no_false_assignment(reason):
    opts = {"guest":{"physical":False}, "reset":{"rx_mbps":None}, "conflict":{"mac_address":"02:00:00:00:00:00"},
            "wifi":{"kind":"wifi"}}
    send(90 if reason=="stale" else 1, **opts.get(reason,{}))
    t = topology(reason if reason in ("collapsed_core","fdb") else "inventory",
                 3700 if reason=="stale_link" else 10)
    if reason=="measured":
        t.edges[0].evidence.bandwidth="measured"
    if reason=="duplicate":
        t.assets.append(t.assets[0].model_copy(update={"node_id":1}))
    if reason=="multiple":
        t.edges.append(t.edges[0].model_copy(update={"source":3}))
    metrics, edge = enrich(t)
    assert metrics["applied_edges"]==0 and edge==t.edges[0].model_dump(mode="json")
    if reason in ("stale","conflict","duplicate"):
        assert not metrics["nodes"]
    else:
        assert metrics["nodes"][0]["interface"]=="eth0"


class Node(BaseModel):
    id:int
    type:str


class Edge(BaseModel):
    source:int
    target:int
    bandwidth:int
    throughput:int


class ModelInput(BaseModel):
    nodes:list[Node]
    edges:list[Edge]


@pytest.mark.parametrize("source", ["lldp", "inventory"])
def test_model_rules_and_archive(monkeypatch,source):
    send()
    server = Mock(TopologyRequest=ModelInput,MODEL_SHA256="mock")
    server._validate_types.return_value=[]
    server._pick_sample.return_value=None
    server._run_model.return_value={"bottleneck":{"predicted":0},"security":{"predicted_class":0}}
    server.build_diagnostics.return_value={"rule_results":{"bottleneck":False,"security_class":0}}
    server.summarize_predictions.return_value="OK"
    monkeypatch.setitem(sys.modules,"server",server)
    result=ingest_topology(topology(source))
    stored=detail(result["snapshot_id"])
    edge=stored["topology"]["edges"][0]
    assert edge["evidence"]["link"]==source
    assert edge["bandwidth"]==1000 and edge["throughput"]==100
    assert server._run_model.call_args.args[1][0].throughput==100
    assert server.build_diagnostics.call_args.args[1][0]["bandwidth"]==1000
    assert stored["diagnostics"]["interface_metrics"]["nodes"][0]["rx_mbps"]==99.7
    assert stored["diagnostics"]["input_quality"]["throughput_sources"]=={"measured":1}


def test_vmware_is_display_only(tmp_path):
    dmi=tmp_path/"class/dmi/id"
    dmi.mkdir(parents=True)
    (dmi/"sys_vendor").write_text("VMware, Inc.")
    (dmi/"product_name").write_text("VMware Virtual Platform")
    nic=tmp_path/"class/net/ens33"
    (nic/"device").mkdir(parents=True)
    (nic/"device/driver").symlink_to("e1000")
    (nic/"address").write_text(MAC)
    sample={"interfaces":[{"name":"ens33","kind":"adapter"}]}
    tag_interfaces(sample,tmp_path)
    assert sample["interfaces"][0]["mac_address"]==MAC
    assert sample["interfaces"][0]["physical"] is False
