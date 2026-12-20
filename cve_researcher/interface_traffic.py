"""One passive Linux interface sample, independent of the reporting interval."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from lan_collector.interface_capacity import collect_interfaces


def _counter(path: Path) -> int | None:
    try:
        value = int(path.read_text().strip())
        return value if 0 <= value < 2**64 else None
    except (OSError, ValueError):
        return None


def _read_sample(path: Path):
    index = _counter(path / "ifindex")
    rx = _counter(path / "statistics/rx_bytes")
    tx = _counter(path / "statistics/tx_bytes")
    return index, rx, tx, time.monotonic()


def _rate(before, after, seconds):
    if before is None or after is None or after < before:
        return None
    return round((after - before) * 8 / (seconds * 1_000_000), 6)


def sample_interfaces(root: Path = Path("/sys/class/net"), *, previous=None) -> dict | None:
    rows = collect_interfaces(root)
    if not rows:
        return None
    active = {r["name"]: _read_sample(root / r["name"]) for r in rows if r["state"] == "up"}
    if previous is None:
        if active:
            time.sleep(1)
        previous = active
        active = {name: _read_sample(root / name) for name in previous}
    else:
        baseline = previous.copy()
        previous.clear()
        previous.update(active)
        previous = baseline
    for row in rows:
        row.update(rx_mbps=None, tx_mbps=None, sample_seconds=None)
        name = row["name"]
        if name not in active or name not in previous:
            continue
        index, rx, tx, start = previous[name]
        new_index, new_rx, new_tx, end = active[name]
        seconds = end - start
        if not index or new_index != index or not 0.1 <= seconds <= 60:
            continue
        row.update(sample_seconds=round(seconds, 6), rx_mbps=_rate(rx, new_rx, seconds),
                   tx_mbps=_rate(tx, new_tx, seconds))
    return {"observed_at": datetime.now(timezone.utc).isoformat(), "interfaces": rows}


if __name__ == "__main__":
    print(json.dumps(sample_interfaces(), indent=2))
