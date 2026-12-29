"""On-device, explainable behaviour analytics (UEBA) backed by SQLite baselines.

No opaque ML weights: learns per-user sign-in hours, per-host parent-child process pairs
and per-process outbound ports. Alerts only after a warmup period so initial use stays quiet.
"""

from __future__ import annotations

import datetime as dt
import json
import time
from typing import Any

from .models import Event, Finding, Kind, Severity
from .storage import Store

DEFAULT_WARMUP_EVENTS = 25
MAX_KNOWN_ITEMS = 500


class BehaviourEngine:
    """Learns normal host behaviour and emits explainable anomalies."""

    def __init__(self, store: Store, *, warmup: int = DEFAULT_WARMUP_EVENTS) -> None:
        self._store = store
        self._warmup = max(1, warmup)
        self._cache: dict[tuple[str, str], dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        with self._store.transaction() as db:
            for entity, feature, state in db.execute(
                "SELECT entity, feature, state FROM ueba_baselines"
            ):
                self._cache[(entity, feature)] = json.loads(state)

    def _save(self, entity: str, feature: str, state: dict[str, Any]) -> None:
        self._cache[(entity, feature)] = state
        with self._store.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO ueba_baselines(entity, feature, state, updated) "
                "VALUES(?, ?, ?, ?)",
                (entity, feature, json.dumps(state), time.time()),
            )

    def _observe(self, entity: str, feature: str, value: str) -> tuple[bool, int, int]:
        """Record value and return (is_new_after_warmup, total_observations, unique_values)."""
        key = (entity, feature)
        state = self._cache.get(key) or {"total": 0, "items": {}}
        items: dict[str, int] = state["items"]
        is_new = value not in items and state["total"] >= self._warmup
        state["total"] = int(state["total"]) + 1
        if value in items or len(items) < MAX_KNOWN_ITEMS:
            items[value] = int(items.get(value, 0)) + 1
        self._save(entity, feature, state)
        return is_new, state["total"], len(items)

    def inspect(self, event: Event) -> list[Finding]:
        findings: list[Finding] = []
        if event.kind is Kind.LOGON_SUCCESS:
            user = str(event.data.get("user", "")).lower()
            if user and user not in ("-", "system", "unknown"):
                hour = str(dt.datetime.fromtimestamp(event.ts).astimezone().hour)
                is_new, total, _ = self._observe(f"user:{user}", "login_hour", hour)
                if is_new:
                    findings.append(Finding(
                        "ueba_login_hour", "Unusual sign-in hour for account",
                        Severity.LOW, "T1078", user,
                        f"{user} normally never signs in during hour {hour}:00 "
                        f"(learned from {total - 1} prior sign-ins).",
                        "Confirm with the user that this sign-in was expected.",
                    ))
        elif event.kind is Kind.PROCESS_START:
            parent = str(event.data.get("parent", "")).lower()
            name = str(event.data.get("name", "")).lower()
            if parent and name and parent != "unknown" and name != "log line":
                pair = f"{parent}>{name}"
                is_new, total, _ = self._observe("host", "parent_child", pair)
                if is_new and parent in ("winword.exe", "excel.exe", "powerpnt.exe",
                                         "outlook.exe", "acrord32.exe", "services.exe",
                                         "wmiprvse.exe"):
                    findings.append(Finding(
                        "ueba_rare_spawn", "Rare parent-child program launch",
                        Severity.MEDIUM, "T1204.002", pair,
                        f"{pair} has not been seen before across {total - 1} prior launches.",
                        "Verify that this launch is part of normal work.",
                        {"type": "stop_process", "target": str(event.data.get("pid", ""))}
                        if event.data.get("pid") else None,
                    ))
        elif event.kind is Kind.NETWORK_CONNECT:
            process = str(event.data.get("process", "")).lower()
            port = str(event.data.get("port", ""))
            if process and port and process != "unknown":
                is_new, total, _ = self._observe(f"proc:{process}", "dest_port", port)
                if is_new and port not in ("80", "443"):
                    findings.append(Finding(
                        "ueba_rare_port", "Program used an unusual outbound port",
                        Severity.LOW, "T1071", f"{process}:{port}",
                        f"{process} connected to port {port} for the first time "
                        f"(baseline: {total - 1} connections).",
                        "Check whether this program should use this port.",
                    ))
        return findings

    def summary(self) -> dict[str, Any]:
        total_obs = sum(int(s.get("total", 0)) for s in self._cache.values())
        ready = sum(1 for s in self._cache.values() if int(s.get("total", 0)) >= self._warmup)
        return {
            "baselines": len(self._cache),
            "ready": ready,
            "warmup_target": self._warmup,
            "observations": total_obs,
            "entries": [
                {"entity": entity, "feature": feature, "total": int(s.get("total", 0)),
                 "unique": len(s.get("items", {})),
                 "ready": int(s.get("total", 0)) >= self._warmup}
                for (entity, feature), s in sorted(self._cache.items())[:50]
            ],
        }
