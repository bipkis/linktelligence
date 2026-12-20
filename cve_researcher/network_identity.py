"""Local addresses ordered by the active default route, without network probes."""
import ipaddress
import json
import re
import subprocess


def _ip_json(*args):
    try:
        return json.loads(subprocess.check_output(
            ["ip", "-j", *args], timeout=4, stderr=subprocess.DEVNULL, text=True))
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def network_identity():
    return ordered_addresses(_ip_json("address", "show"), _ip_json("route", "show", "default"))


def ordered_addresses(interfaces, routes):
    defaults = {}
    for route in sorted(routes, key=lambda x: x.get("metric", 0)):
        if route.get("dev") and "linkdown" not in route.get("flags", []):
            defaults.setdefault(route["dev"], route.get("prefsrc"))
    ips, macs = [], []
    for interface in interfaces:
        name = interface.get("ifname", "")
        if name == "lo":
            continue
        internal = bool(re.match(r"^(docker\d+|br-[a-f0-9]{12}|veth.*|vmnet\d+|virbr\d+)$", name))
        down = interface.get("operstate") == "DOWN"
        rank = (down, internal and name not in defaults, name not in defaults,
                list(defaults).index(name) if name in defaults else len(defaults))
        mac = interface.get("address", "").lower()
        if mac and mac != "00:00:00:00:00:00":
            macs.append((rank, mac))
        for info in interface.get("addr_info", []):
            try:
                addr = ipaddress.ip_address(info.get("local", "").split("%")[0])
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
                continue
            ips.append((rank, str(addr) != defaults.get(name), addr.version, str(addr)))
    return tuple(list(dict.fromkeys(x[-1] for x in sorted(rows)))[:32] for rows in (ips, macs))
