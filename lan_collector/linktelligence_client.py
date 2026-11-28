#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
linktelligence_client — клиентский модуль для Linktelligence API.

Зависимости: только стандартная библиотека Python (urllib, json, argparse).

Главная функция analyze(topology, base_url, timeout) выполняет POST
/api/analyze и возвращает объект Verdict, который нормализует обе формы
ответа сервера (heuristic и diagnostics) в единый набор атрибутов:

    v = analyze(topology, base_url="http://localhost:8000")
    v.score, v.bottleneck_predicted, v.bottleneck_probability,
    v.security_class, v.security_label, v.security_probabilities,
    v.issues, v.offending_nodes, v.comparison, v.shape

CLI:
    python linktelligence_client.py topology.json --url http://localhost:8000
    python linktelligence_client.py topology.json --json   # нормализованный JSON

См. раздел 8 «Клиентский модуль linktelligence_client.py» из гида по API.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class LinktelligenceError(Exception):
    """Сетевая или HTTP-ошибка при вызове API."""

    def __init__(self, message: str, status: Optional[int] = None, detail: Any = None):
        super().__init__(message)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# Verdict: нормализация обеих форм ответа.
# ---------------------------------------------------------------------------

SECURITY_LABELS = {
    0: "no security issues",
    1: "one security issue",
    2: "two security issues",
}


class Verdict:
    """
    Нормализованный вердикт Linktelligence.

    Атрибуты (раздел 8 гайда):
      score                  — float, балл качества [0,1]
      bottleneck_predicted   — int 0/1
      bottleneck_probability — float
      security_class         — int 0/1/2
      security_label         — str
      security_probabilities — list[float×3]
      issues                 — list[dict] единый (для heuristic и diagnostics)
      offending_nodes        — list[dict] перегруженные router/firewall
      comparison             — dict | None (только форма diagnostics)
      shape                  — 'diagnostics' | 'heuristic'
    """

    def __init__(self, raw: Dict[str, Any]):
        self.raw = raw
        model = raw.get("model", {}) or {}
        self.score: float = float(model.get("score", 0.0))
        bn = model.get("bottleneck", {}) or {}
        self.bottleneck_predicted: int = int(bn.get("predicted", 0))
        self.bottleneck_probability: float = float(bn.get("probability", 0.0))
        sec = model.get("security", {}) or {}
        self.security_class: int = int(sec.get("predicted_class", 0))
        self.security_label: str = sec.get(
            "label", SECURITY_LABELS.get(self.security_class, "unknown")
        )
        probs = sec.get("probabilities")
        self.security_probabilities: List[float] = [float(x) for x in probs] if probs else []

        self.shape, self.issues, self.offending_nodes, self.comparison = self._normalize(raw)
        self.summary: str = raw.get("summary", "")

    @staticmethod
    def _normalize(raw: Dict[str, Any]):
        # Форма diagnostics — приоритетная, согласно гайду.
        diag = raw.get("diagnostics")
        if isinstance(diag, dict):
            issues = list(diag.get("issues", []) or [])
            offending = Verdict._extract_offending_from_diag(issues)
            comparison = diag.get("comparison")
            return "diagnostics", issues, offending, comparison

        # Форма heuristic — реконструируем issues из прямой структуры отчёта.
        heur = raw.get("heuristic")
        if isinstance(heur, dict):
            issues = Verdict._reconstruct_from_heuristic(heur)
            offending = heur.get("bottleneck", {}).get("offending_nodes", []) or []
            return "heuristic", issues, offending, None

        return "unknown", [], [], None

    @staticmethod
    def _extract_offending_from_diag(issues: List[Dict]) -> List[Dict]:
        for it in issues:
            if it.get("category") == "bottleneck" and it.get("code") == "critical_node_overload":
                return it.get("affected_nodes", []) or []
        return []

    @staticmethod
    def _reconstruct_from_heuristic(heur: Dict) -> List[Dict]:
        """Привести heuristic-форму к unified issues[] (раздел 5.2 гайда)."""
        issues: List[Dict] = []
        bn = heur.get("bottleneck", {}) or {}
        if bn.get("present"):
            issues.append(
                {
                    "category": "bottleneck",
                    "code": "critical_node_overload",
                    "title": "Перегрузка критических устройств",
                    "affected_nodes": bn.get("offending_nodes", []) or [],
                    "affected_edges": [],
                }
            )
        sec = heur.get("security", {}) or {}
        cls = int(sec.get("class", 0))
        if cls >= 1 and sec.get("issue_a"):
            issues.append(
                {
                    "category": "security",
                    "code": "unprotected_hosts",
                    "title": "Unprotected hosts (no firewall and no IDS/IPS in topology)",
                    "affected_nodes": sec.get("issue_a", {}).get("nodes", []) or [],
                    "affected_edges": [],
                }
            )
        if cls >= 2 and sec.get("issue_b"):
            issues.append(
                {
                    "category": "security",
                    "code": "printer_router_connection",
                    "title": "Printer directly connected to a router",
                    "affected_nodes": sec.get("issue_b", {}).get("nodes", []) or [],
                    "affected_edges": sec.get("issue_b", {}).get("edges", []) or [],
                }
            )
        return issues

    def to_dict(self) -> Dict[str, Any]:
        """Компактный нормализованный словарь для передачи в другой код."""
        return {
            "score": self.score,
            "bottleneck_predicted": self.bottleneck_predicted,
            "bottleneck_probability": self.bottleneck_probability,
            "security_class": self.security_class,
            "security_label": self.security_label,
            "security_probabilities": self.security_probabilities,
            "shape": self.shape,
            "issues": self.issues,
            "offending_nodes": self.offending_nodes,
            "comparison": self.comparison,
            "summary": self.summary,
        }

    def brief(self) -> str:
        """Человекочитаемый текстовый отчёт."""
        lines = [
            f"Score: {self.score:.3f}/1.000",
            f"Bottleneck: predicted={self.bottleneck_predicted} "
            f"(p={self.bottleneck_probability:.2f})",
            f"Security: class={self.security_class} ({self.security_label})",
            f"Response shape: {self.shape}",
            f"Issues: {len(self.issues)}",
        ]
        for it in self.issues:
            nodes = it.get("affected_nodes", []) or []
            edges = it.get("affected_edges", []) or []
            ids = [n.get("id") for n in nodes] or [e.get("source") for e in edges]
            lines.append(f"  - [{it.get('category')}] {it.get('code')}: {it.get('title')}")
            if ids:
                lines.append(f"      affected: {ids}")
        if self.summary:
            lines.append("")
            lines.append(self.summary)
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTTP-вызов.
# ---------------------------------------------------------------------------

def _post(url: str, payload: Dict[str, Any], timeout: int) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read().decode("utf-8")
            return json.loads(data)
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            detail = None
        raise LinktelligenceError(
            f"HTTP {e.code} от {url}", status=e.code, detail=detail
        ) from e
    except urllib.error.URLError as e:
        raise LinktelligenceError(f"сеть недоступна: {e.reason}") from e
    except Exception as exc:  # noqa: BLE001
        raise LinktelligenceError(str(exc)) from exc


def analyze(topology: Dict[str, Any], base_url: str = "http://localhost:8000",
            timeout: int = 30) -> Verdict:
    """
    Главная функция: POST {base_url}/api/analyze с топологией -> Verdict.

    topology: {"nodes": [...], "edges": [...]}
    base_url: корень сервиса (по умолчанию локальный инстанс)
    timeout: таймаут запроса в секундах
    """
    if not isinstance(topology, dict) or "nodes" not in topology:
        raise LinktelligenceError("topology должна быть dict с ключом 'nodes'")
    url = base_url.rstrip("/") + "/api/analyze"
    data = _post(url, topology, timeout)
    return Verdict(data)


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------

def _cli(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="linktelligence_client",
        description="Клиент Linktelligence API: нормализованный вердикт.",
    )
    p.add_argument("topology", help="JSON-файл топологии {nodes, edges}")
    p.add_argument("--url", default="http://localhost:8000", help="базовый URL сервиса")
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--json", action="store_true", help="вывести нормализованный JSON")
    args = p.parse_args(argv)

    with open(args.topology) as f:
        topology = json.load(f)

    try:
        v = analyze(topology, base_url=args.url, timeout=args.timeout)
    except LinktelligenceError as e:
        print(f"ОШИБКА: {e}", file=sys.stderr)
        if e.status is not None:
            print(f"  HTTP-код: {e.status}", file=sys.stderr)
        if e.detail is not None:
            print(f"  detail: {json.dumps(e.detail, ensure_ascii=False)}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(v.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(v.brief())
    return 0


if __name__ == "__main__":
    sys.exit(_cli())