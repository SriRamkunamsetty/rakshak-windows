"""Incident graph: which alerts share an address, account, program or file."""

from __future__ import annotations

import re
from typing import Any

from .models import Alert

MAX_ALERTS = 150
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


_IGNORED = {"", "system", "local", "database", "unknown"}


def entities(alert: Alert) -> set[str]:
    found = {alert.entity} if alert.entity.lower() not in _IGNORED else set()
    for text in [alert.entity, alert.why, *alert.evidence]:
        found.update(_IP.findall(text))
    for part in re.split(r"[@>]", alert.entity):
        token = part.strip()
        if token and token != alert.entity and token.lower() not in _IGNORED:
            found.add(token)
    return found


def build(alerts: list[Alert]) -> dict[str, Any]:
    """Connected alerts form one incident. Links are shared facts, not guesses."""
    open_alerts = [a for a in alerts if a.status == "open" and a.source != "Self-test"][:MAX_ALERTS]
    groups: list[tuple[set[str], list[Alert]]] = []
    for alert in open_alerts:
        keys = entities(alert) or {alert.id}
        members, rest = [alert], []
        for group_keys, group_alerts in groups:
            if group_keys & keys:
                keys |= group_keys
                members += group_alerts
            else:
                rest.append((group_keys, group_alerts))
        groups = [*rest, (keys, members)]
    order = ["low", "medium", "high", "critical"]
    incidents = []
    for keys, members in groups:
        worst = max((a.severity.value for a in members), key=order.index)
        shared = sorted(k for k in keys if sum(k in entities(a) for a in members) > 1)
        incidents.append({
            "severity": worst, "shared": shared,
            "techniques": sorted({a.technique for a in members if a.technique.startswith("T")}),
            "sources": sorted({a.source for a in members}),
            "alerts": [{"id": a.id, "title": a.title, "severity": a.severity.value,
                        "entity": a.entity, "first_seen": a.first_seen}
                       for a in sorted(members, key=lambda a: a.first_seen)],
        })
    incidents.sort(key=lambda i: (-order.index(i["severity"]), -len(i["alerts"])))
    return {"incidents": incidents}
