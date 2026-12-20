"""Read local NIC capabilities without sending traffic or changing link settings."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path


def _read(path: Path) -> str:
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def _speed(value: str) -> int | None:
    if re.fullmatch(r"[0-9]{1,8}", value):
        number = int(value)
        if 0 < number <= 10_000_000:
            return number
    return None


def parse_modes(output: str) -> tuple[int | None, int | None]:
    """Only supported modes describe the adapter. Advertisements may differ."""
    supported = []
    current = None
    in_modes = False
    for line in output.splitlines():
        if ":" in line:
            field, _, value = line.strip().partition(":")
            in_modes = field == "Supported link modes"
            if field == "Speed":
                match = re.fullmatch(r"\s*(\d+)Mb/s\s*", value)
                current = _speed(match[1]) if match else None
            line = value
        if in_modes:
            for number in re.findall(r"(?i)\b(\d+)base\S*", line):
                if speed := _speed(number):
                    supported.append(speed)
    return current, max(supported, default=None)


def collect_interfaces(root: Path = Path("/sys/class/net")) -> list[dict]:
    try:
        paths = sorted(root.iterdir(), key=lambda p: (not (p / "device").exists(), p.name))
    except OSError:
        return []
    rows = []
    deadline = time.monotonic() + 5
    for path in paths:
        if len(rows) >= 128:
            break
        if path.name == "lo" or not re.fullmatch(r"[\w.][\w.:-]{0,14}", path.name, re.ASCII):
            continue
        if (path / "wireless").exists() or (path / "phy80211").exists():
            kind = "wifi"
        elif not (path / "device").exists() and "/virtual/net/" in os.path.realpath(path):
            kind = "virtual"
        else:
            kind = "adapter"
        carrier = _read(path / "carrier")
        state = {"1": "up", "0": "down"}.get(carrier, _read(path / "operstate"))
        state = state if state in ("up", "down") else "unknown"
        current = maximum = None
        source = "unknown"
        remaining = deadline - time.monotonic()
        if kind == "adapter" and remaining > 0:
            try:
                result = subprocess.run(
                    ["ethtool", path.name], capture_output=True, text=True, errors="replace",
                    timeout=min(1.0, remaining), env={**os.environ, "LC_ALL": "C"},
                )
                if result.returncode == 0:
                    current, maximum = parse_modes(result.stdout)
                    if current:
                        source = "ethtool"
            except (OSError, subprocess.TimeoutExpired):
                pass
        if state != "up" or kind == "wifi":
            current, source = None, "unknown"
        elif current is None:
            current = _speed(_read(path / "speed"))
            if current:
                source = "sysfs"
        rows.append(dict(name=path.name, kind=kind, state=state, speed_mbps=current,
                         max_supported_mbps=maximum, speed_source=source))
    return rows


if __name__ == "__main__":
    print(json.dumps(collect_interfaces(), indent=2))
