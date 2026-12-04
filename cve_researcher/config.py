"""Configuration and strict target authorization for CVE scans."""
from __future__ import annotations

import ipaddress
import os
from typing import Iterable

DEFAULT_MAX_TARGETS = 256


def parse_networks(value: str | None = None) -> list[ipaddress._BaseNetwork]:
    """Parse comma-separated CIDRs from CVE_ALLOWED_CIDRS."""
    raw = os.getenv("CVE_ALLOWED_CIDRS", "") if value is None else value
    networks: list[ipaddress._BaseNetwork] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR in CVE_ALLOWED_CIDRS: {item}") from exc
    return networks


def validate_scan_target(
    target: str,
    *,
    allowed_networks: Iterable[ipaddress._BaseNetwork] | None = None,
    max_targets: int | None = None,
) -> ipaddress._BaseNetwork:
    """Return a parsed IP/network only when every address is explicitly allowlisted.

    Hostnames are intentionally not accepted: resolving and scanning an arbitrary
    hostname would make this API an SSRF/network-probing primitive.
    """
    try:
        network = ipaddress.ip_network(target.strip(), strict=False)
    except (AttributeError, ValueError) as exc:
        raise ValueError("Target must be an IPv4/IPv6 address or CIDR") from exc

    limit = max_targets or int(os.getenv("CVE_MAX_TARGETS", str(DEFAULT_MAX_TARGETS)))
    if limit < 1:
        raise ValueError("CVE_MAX_TARGETS must be positive")
    if network.num_addresses > limit:
        raise ValueError(f"Target contains more than {limit} addresses")

    permitted = list(allowed_networks) if allowed_networks is not None else parse_networks()
    if not permitted:
        raise PermissionError(
            "External scanning is disabled: configure CVE_ALLOWED_CIDRS first"
        )

    # Check every address, not only the network/broadcast boundaries. This also
    # permits a scan range covered by multiple explicitly allowed subnets.
    for address in network:
        if not any(address.version == item.version and address in item for item in permitted):
            raise PermissionError(f"Target {address} is outside CVE_ALLOWED_CIDRS")

    return network
