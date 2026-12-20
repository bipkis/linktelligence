"""Versioned snapshot diagnostics. Unknown evidence is never a negative label."""
from functools import lru_cache
import hashlib
import json
from pathlib import Path

import torch

from .risk_gat import CONTROLS, SIGNALS, VERSION, RiskGAT, encode


@lru_cache(maxsize=1)
def checkpoint():
    raw = Path(__file__).with_name("risk_v2.json").read_bytes()
    saved = json.loads(raw)
    if saved["version"] != VERSION:
        raise ValueError("Incompatible risk model")
    with torch.random.fork_rng(devices=[]):
        model = RiskGAT()
    model.load_state_dict({k: torch.tensor(v) for k, v in saved["weights"].items()})
    return model.eval(), hashlib.sha256(raw).hexdigest()


@torch.inference_mode()
def assess_risk(nodes, edges, quality, review, demo=False):
    model, digest = checkpoint()
    categories = {}
    result = dict(version=VERSION, model_sha256=digest, demo=demo, categories=categories,
                  status="insufficient_data", predicted_class=None, rule_class=None,
                  probabilities=None)
    controls = []
    for key in CONTROLS:
        value = getattr(review, key, None)
        categories[key] = dict(source="declared", present=value,
                               reason="review" if value is None else None)
        controls.append(value is True)
    reason = None
    if not edges or quality["components"] != 1:
        reason = "disconnected"
    elif quality["stale_at_ingestion"]:
        reason = "stale"
    elif any((e.get("evidence") or {}).get("link") not in {"lldp","inventory"} for e in edges):
        reason = "inferred"
    elif len(nodes) < 5:
        reason = "size"
    data = None if reason else encode(nodes, edges, controls)
    if not reason and data is None:
        reason = "backbone"
    if data is not None and not 4 <= data.num_nodes <= 24:
        reason = "size"
    measured = all((e.get("evidence") or {}).get(field) == "measured"
                   for e in edges for field in ("bandwidth", "throughput"))
    if not reason:
        scores, levels = model(data)
    for i, key in enumerate(SIGNALS):
        missing = reason or ("measurements" if key == "load" and not measured else None)
        categories[key] = dict(source="model", reason=missing,
                               present=None if missing else bool(scores[0,i] >= 0),
                               rule=None if missing else bool(data.flags[0,i]),
                               probability=None if missing else float(scores[0,i].sigmoid()))
    if all(item["present"] is not None for item in categories.values()):
        result.update(status="evaluated", predicted_class=int(levels.argmax(1).item()),
                      probabilities=levels.softmax(1)[0].tolist(), rule_class=int(data.level.item()))
    return result
