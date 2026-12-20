"""Offline fixtures for local interface telemetry and snapshot compatibility."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lan_collector.interface_capacity import collect_interfaces, parse_modes

MODES = """Settings for eth0:
    Supported link modes:   10baseT/Half 100baseT/Full
                            1000baseT/Full 2500baseT/Full
    Advertised link modes:  100baseT/Full
    Link partner advertised link modes: 10000baseT/Full
    Speed: 100Mb/s
"""


class InterfaceTests(unittest.TestCase):
    def test_supported_not_advertised(self):
        self.assertEqual(parse_modes(MODES), (100, 2500))
        self.assertEqual(parse_modes("Speed: Unknown!"), (None, None))
        self.assertEqual(parse_modes("Speed: 4294967295Mb/s"), (None, None))

    def test_adapter_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lo").mkdir()
            nic = root / "ens33"
            nic.mkdir()
            (nic / "carrier").write_text("1")
            (nic / "speed").write_text("1000")
            with patch("lan_collector.interface_capacity.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, MODES)):
                row, = collect_interfaces(root)
                self.assertEqual((row["speed_mbps"], row["max_supported_mbps"]), (100, 2500))
                (nic / "carrier").write_text("0")
                row, = collect_interfaces(root)
                self.assertIsNone(row["speed_mbps"])
                self.assertEqual(row["max_supported_mbps"], 2500)
            (nic / "carrier").write_text("1")
            with patch("lan_collector.interface_capacity.subprocess.run", side_effect=FileNotFoundError):
                row, = collect_interfaces(root)
                self.assertEqual((row["speed_mbps"], row["speed_source"]), (1000, "sysfs"))
                self.assertIsNone(row["max_supported_mbps"])
                (nic / "speed").write_text("-1")
                self.assertIsNone(collect_interfaces(root)[0]["speed_mbps"])
            (nic / "wireless").mkdir()
            with patch("lan_collector.interface_capacity.subprocess.run") as run:
                self.assertEqual(collect_interfaces(root)[0]["kind"], "wifi")
                run.assert_not_called()
