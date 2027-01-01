"""Opt-in Fleet View agent forwarder (sends summaries only; never raw files)."""

from __future__ import annotations

import json
import platform
from typing import Any

from rakshak.net import fetch


class FleetAgent:
    """Forwards host health and alert metadata to an enrolled Fleet View server over HTTPS."""

    def __init__(self, server_url: str, host_token: str) -> None:
        self._base = server_url.rstrip("/")
        self._token = host_token
        self._allow_local = self._base.startswith(("http://127.0.0.1", "http://localhost"))

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        raw = fetch(
            f"{self._base}{path}",
            payload,
            {"Authorization": f"Bearer {self._token}"},
            timeout=10,
            allow_local_http=self._allow_local,
        )
        return json.loads(raw.decode("utf-8"))

    def send_heartbeat(
        self,
        *,
        version: str = "0.3.0",
        open_alerts: int = 0,
        critical_alerts: int = 0,
        high_alerts: int = 0,
        cve_matches: int = 0,
        collectors_running: int = 0,
        collectors_total: int = 5,
    ) -> dict[str, Any]:
        return self._post("/api/heartbeat", {
            "version": version,
            "os_version": platform.platform()[:120],
            "open_alerts": open_alerts,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "cve_matches": cve_matches,
            "collectors_running": collectors_running,
            "collectors_total": collectors_total,
        })

    def forward_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/alerts", {
            "id": str(alert["id"])[:64],
            "title": str(alert["title"])[:200],
            "severity": str(alert["severity"]).lower(),
            "technique": str(alert.get("technique", ""))[:32],
            "entity": str(alert.get("entity", ""))[:200],
            "source": str(alert.get("source", ""))[:80],
            "ts": float(alert.get("last_seen") or alert.get("ts") or 0.0),
        })
