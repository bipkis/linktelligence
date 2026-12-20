"""Independent, passive Linux traffic reporter. No package inventory required."""
import json
import os
import re
import socket
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .interface_traffic import sample_interfaces
from .network_identity import network_identity


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def tag_interfaces(sample, root=Path("/sys")):
    # A guest may report a PCI adapter and nominal speeds unrelated to its uplink.
    try:
        vendor = (root / "class/dmi/id/sys_vendor").read_text().lower()
        product = (root / "class/dmi/id/product_name").read_text().lower()
    except OSError:
        vendor = product = ""
    guest = not vendor.strip() or re.search(
        r"vmware|virtual|qemu|kvm|xen|bochs|amazon ec2|google compute|openstack|parallels",
        vendor + " " + product)
    for row in sample["interfaces"]:
        path = root / "class/net" / row["name"]
        try:
            mac = (path / "address").read_text().strip().lower()
            if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                row["mac_address"] = mac
            device = path / "device"
            driver = (device / "driver").readlink().name
            row["physical"] = bool(not guest and row["kind"] == "adapter"
                                   and driver not in {"vmxnet3", "virtio_net", "hv_netvsc", "xen-netfront"}
                                   and not (path / "master").exists())
        except OSError:
            row["physical"] = False


def main():
    base = os.getenv("TELEMETRY_URL", "http://127.0.0.1:8000").rstrip("/")
    url = urlsplit(base)
    if not url.hostname or url.username or url.query or url.fragment or not (
        url.scheme == "https" or (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1"))
    ):
        raise SystemExit("Use HTTPS or a local tunnel")
    key = os.getenv("TELEMETRY_API_KEY")
    interval = int(os.getenv("TELEMETRY_INTERVAL_SECONDS", "15"))
    machine = Path("/etc/machine-id").read_text().strip().lower()
    if not key or not machine or not 5 <= interval <= 30:
        raise SystemExit("Check TELEMETRY_API_KEY, machine-id and interval (5–30 s)")
    opener = urllib.request.build_opener(NoRedirect)
    baseline = {}
    while True:
        started = time.monotonic()
        try:
            sample = sample_interfaces(previous=baseline)
            if sample:
                tag_interfaces(sample)
                ips, _ = network_identity()
                payload = dict(machine_id=machine, hostname=socket.gethostname(),
                               primary_ip=ips[0] if ips else None, sample=sample)
                request = urllib.request.Request(
                    base + "/api/v1/platform/telemetry", data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json", "X-API-Key": key})
                with opener.open(request, timeout=5) as response:
                    print("Telemetry", response.status, sample["observed_at"], flush=True)
            else:
                baseline.clear()
                print("No interfaces available", flush=True)
        except (OSError, ValueError) as error:
            print("Telemetry upload failed", type(error).__name__, getattr(error, "code", ""), flush=True)
        time.sleep(max(1, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
