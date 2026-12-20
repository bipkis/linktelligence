from contextlib import closing
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cve_researcher.network_identity import ordered_addresses
from cve_researcher.interface_traffic import sample_interfaces
from linktelligence_platform.api import router
from linktelligence_platform.storage import record_agent_report, get_asset
from linktelligence_platform.telemetry import database

URL = "/api/v1/platform/telemetry"
READ = {"X-API-Key": "read"}
WRITE = {"X-API-Key": "write"}
MACHINE = "a"*32
START = 1800000000


def test_primary():
    def nic(name, ip):
        return {"ifname": name, "addr_info": [{"local": ip}]}
    rows = [nic("docker0", "172.17.0.1"), nic("vmnet1", "192.168.10.1"),
            nic("eth1", "10.1.1.1"), nic("enp42s0", "192.168.1.97")]
    routes = [{"dev": "eth1", "metric": 200}, {"dev": "enp42s0", "metric": 100}]
    assert ordered_addresses(rows, routes)[0][0] == "192.168.1.97"
    assert ordered_addresses(rows, [])[0][0] == "10.1.1.1"


def test_continuous(tmp_path):
    row = dict(name="eth0", state="up")
    baseline = {}
    with patch("cve_researcher.interface_traffic.collect_interfaces", side_effect=[[row.copy()] for _ in range(3)]), \
         patch("cve_researcher.interface_traffic._read_sample", side_effect=[
             (1, 0, 0, 5), (1, 15000000, 0, 20), (1, 0, 0, 35)]):
        def read():
            return sample_interfaces(tmp_path, previous=baseline)["interfaces"][0]
        assert read()["rx_mbps"] is None
        assert read()["rx_mbps"] == 8
        assert read()["rx_mbps"] is None


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("CVE_ADMIN_API_KEY", "read")
    monkeypatch.setenv("TELEMETRY_API_KEY", "write")
    monkeypatch.setattr("linktelligence_platform.telemetry.time", type("Clock", (), {"time": lambda: START+60}))
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def report(ts=START, rx=10, seconds=15):
    row = dict(name="enp42s0", kind="adapter", state="up", speed_mbps=1000, speed_source="sysfs",
               sample_seconds=seconds, rx_mbps=rx, tx_mbps=0)
    return dict(hostname="debian", machine_id=MACHINE, primary_ip="192.168.1.97",
                sample=dict(observed_at=datetime.fromtimestamp(ts, timezone.utc).isoformat(), interfaces=[row]))


def test_roles_and_clock(client):
    assert client.get(URL, headers=WRITE).status_code == 401
    assert client.post(URL, headers=READ, json=report()).status_code == 401
    assert client.post(URL, headers=WRITE, json=report(START-150)).status_code == 422
    assert client.get(URL, headers=READ).json() == {"hosts": []}


def test_storage(client):
    key = record_agent_report("test", dict(machine_id=MACHINE, hostname="debian",
                              ip_addresses=["172.17.0.1", "192.168.1.97"]))
    before = get_asset(key)
    assert client.post(URL, headers=WRITE, json=report()).json()["accepted"]
    assert client.post(URL, headers=WRITE, json=report(START+30, 40, 30)).json()["accepted"]
    assert not client.post(URL, headers=WRITE, json=report()).json()["accepted"]
    asset = get_asset(key)
    assert asset["primary_ip"] == "192.168.1.97"
    assert asset["last_agent_seen"] == before["last_agent_seen"]
    assert len(client.get(URL, headers=READ).json()["points"]) == 2
    for window in ["24h","7d","30d"]:
        data = client.get(URL, params={"window":window}, headers=READ).json()
        assert data["points"] == [[START, 30, 0]]
    with patch("linktelligence_platform.telemetry.time") as clock:
        clock.time.return_value = START+90000
        assert not client.get(URL, headers=READ).json()["points"]
        assert client.get(URL+"?window=30d", headers=READ).json()["points"]
        clock.time.return_value = START+31*86400
        assert not client.get(URL, headers=READ).json()["hosts"]
    with closing(database()) as db:
        for table in ("telemetry_rates","telemetry_hours","telemetry_hosts"):
            assert db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0] == 0


def test_reporter_to_api(client, monkeypatch):
    from cve_researcher import telemetry
    from unittest.mock import Mock

    monkeypatch.setenv("TELEMETRY_URL", "http://127.0.0.1:18000")
    monkeypatch.setenv("TELEMETRY_INTERVAL_SECONDS", "15")

    def send(request, timeout):
        assert request.full_url == "http://127.0.0.1:18000" + URL
        response = client.post(URL, content=request.data, headers=dict(request.header_items()))
        assert response.json()["accepted"]
        return closing(Mock(status=response.status_code))

    class Finished(Exception):
        pass

    with patch.object(telemetry, "Path") as path, \
         patch.object(telemetry, "sample_interfaces", return_value=report()["sample"]), \
         patch.object(telemetry, "network_identity", return_value=(["192.168.1.97"], [])), \
         patch.object(telemetry.urllib.request, "build_opener") as opener, \
         patch.object(telemetry.time, "sleep", side_effect=Finished):
        path.return_value.read_text.return_value = MACHINE
        opener.return_value.open.side_effect = send
        with pytest.raises(Finished):
            telemetry.main()
    assert client.get(URL, headers=READ).json()["hosts"][0]["ip"] == "192.168.1.97"
