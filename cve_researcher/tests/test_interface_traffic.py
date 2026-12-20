"""Offline samples, compatibility and SQLite round trip."""
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from cve_researcher.agent import build_report
from cve_researcher.api import ingest_agent_report
from cve_researcher.interface_traffic import sample_interfaces
from cve_researcher.schemas import AgentReport
from linktelligence_platform.storage import get_asset


def sample(tmp_path, *, reset=False, replace=False):
    nic = tmp_path / "eth0"
    stats = nic / "statistics"
    stats.mkdir(parents=True)
    (nic / "ifindex").write_text("1")
    (nic / "speed").write_text("1000")
    (nic / "carrier").write_text("1")
    (stats / "rx_bytes").write_text("100")
    (stats / "tx_bytes").write_text("100")

    def tick(seconds):
        assert seconds == 1
        (stats / "rx_bytes").write_text("50" if reset else "25000100")
        (stats / "tx_bytes").write_text("100")
        if replace:
            (nic / "ifindex").write_text("2")

    with patch("lan_collector.interface_capacity.subprocess.run", side_effect=OSError), \
         patch("cve_researcher.interface_traffic.time.sleep", side_effect=tick), \
         patch("cve_researcher.interface_traffic.time.monotonic", side_effect=[0, 0, 1, 3]):
        return sample_interfaces(tmp_path)


def test_elapsed_and_round_trip(tmp_path, monkeypatch):
    data = sample(tmp_path)
    row, = data["interfaces"]
    assert row["rx_mbps"] == 100 and row["tx_mbps"] == 0 and row["sample_seconds"] == 2
    monkeypatch.setenv("LINKTELLIGENCE_DB_PATH", str(tmp_path / "test.sqlite"))
    with patch("cve_researcher.interface_traffic.sample_interfaces", return_value=data), \
         patch("cve_researcher.agent._network_identity", return_value=([], [])), \
         patch("cve_researcher.agent._listening_ports", return_value=[]), \
         patch("cve_researcher.agent._apt_policy_for_packages", return_value={}):
        report = build_report({}, "test", "2026-01-01T00:00:00Z", hostname="fixture",
                              scan_root=str(tmp_path), host_root=str(tmp_path))
    result = ingest_agent_report(AgentReport.model_validate(report))
    stored = get_asset(result["asset_key"])["metadata"]["network_sample"]
    assert stored["interfaces"] == [row]
    del report["network_sample"]
    assert AgentReport.model_validate(report).network_sample is None
    with pytest.raises(ValidationError):
        AgentReport.model_validate(dict(report, network_sample={**data, "interfaces": [dict(row, tx_mbps=-1)]}))


def test_counter_reset(tmp_path):
    row, = sample(tmp_path, reset=True)["interfaces"]
    assert row["rx_mbps"] is None and row["tx_mbps"] == 0


def test_replaced_device(tmp_path):
    row, = sample(tmp_path, replace=True)["interfaces"]
    assert row["rx_mbps"] is None and row["tx_mbps"] is None


def test_no_sysfs(tmp_path):
    assert sample_interfaces(tmp_path / "missing") is None
