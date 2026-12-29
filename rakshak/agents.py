"""5-agent evidence-backed investigation workflow.

Works 100% offline using deterministic logic over real stored records (zero fabricated facts).
Streams each agent step over the Engine event bus (and thus WebSocket).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from . import graph, mitre
from .engine import Engine
from .models import Alert, new_id
from .safelist import SafeList
from .storage import Store

Publish = Callable[[dict[str, Any]], None]


def _step(inv_id: str, index: int, name: str, summary: str,
          findings: list[str], publish: Publish) -> dict[str, Any]:
    record = {
        "step": index,
        "agent": name,
        "summary": summary,
        "findings": findings,
        "ts": time.time(),
    }
    publish({"type": "investigation", "data": {"id": inv_id, **record}})
    return record


def investigate(alert_id: str, store: Store, engine: Engine,
                safelist: SafeList | None = None) -> dict[str, Any]:
    """Run all 5 investigation agents against a stored alert and persist the dossier."""
    alert: Alert | None = store.alert(alert_id)
    if not alert:
        raise KeyError("Alert not found")
    inv_id = new_id()
    publish = engine.publish
    steps: list[dict[str, Any]] = []

    # 1. Triage Agent
    is_selftest = alert.source == "Self-test"
    triage_notes = [
        f"Severity: {alert.severity.value.upper()} (observed {alert.count}x)",
        f"Source: {alert.source}",
        f"Status: {alert.status}",
    ]
    if is_selftest:
        triage_notes.append("Alert originates from the built-in self-test, not a live threat.")
    steps.append(_step(
        inv_id, 1, "Triage Agent",
        f"Classified '{alert.title}' as {alert.severity.value} priority.",
        triage_notes, publish,
    ))

    # 2. Evidence & Correlation Agent
    all_alerts = store.alerts(300)
    clustered = graph.build(all_alerts)["incidents"]
    matching_inc = next(
        (inc for inc in clustered if any(a["id"] == alert.id for a in inc["alerts"])), None
    )
    corr_notes = list(alert.evidence[:5])
    if matching_inc and len(matching_inc["alerts"]) > 1:
        corr_notes.append(
            f"Linked to {len(matching_inc['alerts']) - 1} other open alert(s) via: "
            + (", ".join(matching_inc["shared"]) or "shared entity")
        )
    else:
        corr_notes.append("No other open alerts share an entity with this alert right now.")
    steps.append(_step(
        inv_id, 2, "Evidence & Correlation Agent",
        f"Reviewed {len(alert.evidence)} evidence line(s) across {len(all_alerts)} stored alerts.",
        corr_notes, publish,
    ))

    # 3. Intel & MITRE Agent
    tech = mitre.lookup(alert.technique)
    intel_notes = [
        f"ATT&CK: {tech['id']} — {tech['name']} ({tech['tactic']})",
        tech["desc"],
    ]
    hits: list[str] = []
    for entity in sorted(graph.entities(alert)):
        if src := store.ioc_source(entity.lower()):
            hits.append(f"{entity} matched threat list '{src}'")
        elif src := store.ioc_source(entity):
            hits.append(f"{entity} matched threat list '{src}'")
    intel_notes += hits or ["No matching entries in your local threat intelligence lists."]
    steps.append(_step(
        inv_id, 3, "Intel & MITRE Agent",
        f"Mapped to {tech['id']} ({tech['name']}); {len(hits)} IOC match(es).",
        intel_notes, publish,
    ))

    # 4. Impact & Risk Agent
    related_count = len(matching_inc["alerts"]) if matching_inc else 1
    confidence = "high" if (alert.count >= 3 or hits or related_count >= 2) else "medium"
    if is_selftest:
        confidence = "low (test data)"
    impact_notes = [
        f"Primary entity: {alert.entity or 'unknown'}",
        f"Related alerts in incident: {related_count}",
        f"Confidence: {confidence} (based only on recorded host observations; no attribution).",
    ]
    if alert.severity.value in ("high", "critical"):
        impact_notes.append("Uncertain: static/event telemetry cannot prove full lateral spread.")
    steps.append(_step(
        inv_id, 4, "Impact & Risk Agent",
        f"Estimated {alert.severity.value} risk with {confidence} confidence.",
        impact_notes, publish,
    ))

    # 5. Response Advisor Agent
    advice_notes = [alert.next_step]
    recommended_action: dict[str, str] | None = None
    if alert.action and not is_selftest:
        a_type, target = alert.action["type"], alert.action["target"]
        if a_type == "block_ip" and safelist and (reason := safelist.ip_reason(target)):
            advice_notes.append(f"Refused auto-recommendation to block {target}: {reason}.")
        else:
            recommended_action = alert.action
            advice_notes.append(
                f"Suggested approval-gated action: {a_type.replace('_', ' ')} -> {target}"
            )
    else:
        advice_notes.append("No automated containment action is required for this record.")
    steps.append(_step(
        inv_id, 5, "Response Advisor Agent",
        "Produced safe, approval-gated response guidance.",
        advice_notes, publish,
    ))

    result = {
        "id": inv_id,
        "created": time.time(),
        "alert_id": alert.id,
        "title": alert.title,
        "severity": alert.severity.value,
        "confidence": confidence,
        "technique": tech,
        "ioc_matches": hits,
        "recommended_action": recommended_action,
        "steps": steps,
    }
    store.put("investigation", result)
    return result
