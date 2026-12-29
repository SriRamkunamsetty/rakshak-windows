"""Offline MITRE ATT&CK lookup and tactic-by-technique matrix builder."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .models import Alert

_DATA_FILE = Path(__file__).parent / "data" / "mitre_attack.json"
_CACHE: dict[str, Any] | None = None


def _load() -> dict[str, Any]:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(_DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def lookup(technique_id: str) -> dict[str, str]:
    """Return human-readable metadata for a technique ID (never crashes on unknown IDs)."""
    tid = technique_id.strip().upper()
    info = _load()["techniques"].get(tid)
    if info:
        return {"id": tid, **info}
    base = tid.split(".", 1)[0]
    parent = _load()["techniques"].get(base)
    if parent:
        return {"id": tid, "name": parent["name"], "tactic": parent["tactic"],
                "desc": parent["desc"]}
    return {"id": tid, "name": "Unmapped technique" if tid and tid != "-" else "-",
            "tactic": "Other", "desc": "No local ATT&CK description is bundled for this ID."}


def matrix(alerts: list[Alert]) -> dict[str, Any]:
    """Build a tactic x technique coverage heatmap from open alerts."""
    data = _load()
    open_alerts = [a for a in alerts if a.status == "open"]
    counts = Counter(a.technique.upper() for a in open_alerts if a.technique.startswith("T"))
    severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    worst: dict[str, str] = {}
    samples: dict[str, list[dict[str, str]]] = {}
    for alert in open_alerts:
        tid = alert.technique.upper()
        if not tid.startswith("T"):
            continue
        prev = worst.get(tid)
        if prev is None or severity_rank[alert.severity.value] > severity_rank[prev]:
            worst[tid] = alert.severity.value
        samples.setdefault(tid, []).append({"id": alert.id, "title": alert.title})

    tactic_map: dict[str, list[dict[str, Any]]] = {t["name"]: [] for t in data["tactics"]}
    tactic_map["Other"] = []
    seen: set[str] = set()
    for tid, info in sorted(data["techniques"].items()):
        seen.add(tid)
        tactic = info["tactic"] if info["tactic"] in tactic_map else "Other"
        tactic_map[tactic].append({
            "id": tid,
            "name": info["name"],
            "desc": info["desc"],
            "count": counts.get(tid, 0),
            "severity": worst.get(tid, ""),
            "alerts": samples.get(tid, [])[:10],
        })
    for tid, count in sorted(counts.items()):
        if tid not in seen:
            meta = lookup(tid)
            tactic = meta["tactic"] if meta["tactic"] in tactic_map else "Other"
            tactic_map[tactic].append({
                "id": tid, "name": meta["name"], "desc": meta["desc"],
                "count": count, "severity": worst.get(tid, ""),
                "alerts": samples.get(tid, [])[:10],
            })
    columns = [
        {"id": t["id"], "name": t["name"], "platform": t["platform"],
         "hits": sum(cell["count"] for cell in tactic_map[t["name"]]),
         "techniques": tactic_map[t["name"]]}
        for t in data["tactics"]
    ]
    if tactic_map["Other"]:
        columns.append({"id": "OTHER", "name": "Other", "platform": "other",
                        "hits": sum(cell["count"] for cell in tactic_map["Other"]),
                        "techniques": tactic_map["Other"]})
    return {
        "total_hits": sum(counts.values()),
        "unique_techniques": len(counts),
        "tactics": columns,
    }
