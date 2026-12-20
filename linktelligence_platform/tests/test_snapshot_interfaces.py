import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from pydantic import ValidationError

from linktelligence_platform.api_models import PlatformTopologyRequest
from linktelligence_platform.api import ingest_topology
from linktelligence_platform.storage import latest_topology
from linktelligence_platform.topology_history import detail


class SnapshotInterfaces(unittest.TestCase):
    def test_round_trip(self):
        nodes = [{"id": 1, "type": "host"}]
        row = dict(name="ens33", state="up", kind="adapter", speed_mbps=100,
                   speed_source="ethtool", max_supported_mbps=1000)
        self.assertEqual(PlatformTopologyRequest(nodes=nodes).collector_interfaces, [])
        for invalid in [dict(speed_mbps=-1), dict(speed_mbps=True), dict(state="down"),
                        dict(speed_source="unknown"), dict(max_supported_mbps=4294967295)]:
            with self.assertRaises(ValidationError):
                PlatformTopologyRequest(nodes=nodes, collector_interfaces=[{**row, **invalid}])
        request = PlatformTopologyRequest(nodes=nodes, collector_interfaces=[row], collector_id="sample")
        server = Mock(MODEL_SHA256="mock")
        server.TopologyRequest.model_validate.return_value = Mock(nodes=[Mock(id=1)], edges=[])
        server.TopologyRequest.model_validate.return_value.nodes[0].model_dump.return_value = nodes[0]
        server._validate_types.return_value = []
        server._run_model.return_value = {"bottleneck": {"predicted": 0}, "security": {"predicted_class": 0}}
        server.build_diagnostics.return_value = {"rule_results": {"bottleneck": False, "security_class": 0}}
        server._pick_sample.return_value = None
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, LINKTELLIGENCE_DB_PATH=tmp + "/test.sqlite"
        ):
            with patch.dict(sys.modules, server=server):
                sid = ingest_topology(request)["snapshot_id"]
            server.TopologyRequest.model_validate.assert_called_once_with({"nodes": nodes, "edges": []})
            for snapshot in (latest_topology(), detail(sid)):
                self.assertEqual(snapshot["collector_id"], "sample")
                self.assertEqual(snapshot["topology"]["collector_interfaces"], [row])
