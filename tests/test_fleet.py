"""Tests for the optional rakshak_fleet central console & opt-in agent forwarder."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from rakshak_fleet.agent import FleetAgent
from rakshak_fleet.server import create_app


def test_fleet_enroll_heartbeat_alerts_and_proposals(tmp_path):
    app = create_app(db_path=tmp_path / "fleet.db", admin_token="adm-secret")
    client = TestClient(app)
    admin_hdr = {"Authorization": "Bearer adm-secret"}

    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/hosts").status_code == 401

    enr = client.post("/api/enroll", headers=admin_hdr, json={
        "host_id": "pc-01", "hostname": "LAB-WIN11-01", "os_version": "Windows 11",
    })
    assert enr.status_code == 200
    host_hdr = {"Authorization": f"Bearer {enr.json()['host_token']}"}

    assert client.post("/api/heartbeat", json={"open_alerts": 1}).status_code == 401
    hb = client.post("/api/heartbeat", headers=host_hdr, json={
        "version": "0.3.0", "open_alerts": 3, "critical_alerts": 1,
        "high_alerts": 2, "cve_matches": 4, "collectors_running": 5, "collectors_total": 5,
    })
    assert hb.status_code == 200 and hb.json()["ok"] is True

    al = client.post("/api/alerts", headers=host_hdr, json={
        "id": "a1", "title": "LSASS memory access", "severity": "critical",
        "technique": "T1003.001", "entity": "procdump.exe", "source": "Sysmon",
    })
    assert al.status_code == 200

    prop = client.post("/api/proposals", headers=admin_hdr, json={
        "host_id": "pc-01", "action_type": "block_ip",
        "target": "185.220.101.5", "reason": "Repeated brute force",
    })
    assert prop.status_code == 200
    assert prop.json()["status"] == "pending_local_approval"

    host_props = client.get("/api/proposals", headers=host_hdr).json()
    assert len(host_props) == 1 and host_props[0]["target"] == "185.220.101.5"

    ov = client.get("/api/overview", headers=admin_hdr).json()
    assert ov["hosts_total"] == 1 and ov["hosts_online"] == 1
    assert ov["open_alerts"] == 3 and ov["critical_alerts"] == 1
    assert ov["forwarded_alerts"] == 1 and ov["pending_proposals"] == 1


def test_fleet_agent_forwards_summaries_only(monkeypatch):
    seen = []

    def fake_fetch(url, payload, headers, **kw):
        seen.append((url, payload, headers, kw.get("allow_local_http")))
        return json.dumps({"ok": True}).encode()

    monkeypatch.setattr("rakshak_fleet.agent.fetch", fake_fetch)
    agent = FleetAgent("https://fleet.example.com", "host-tok")
    agent.send_heartbeat(open_alerts=2, critical_alerts=1)
    agent.forward_alert({
        "id": "al-9", "title": "Suspicious APK", "severity": "high",
        "technique": "T1417.002", "entity": "com.rksk.test", "raw_file": b"NEVER_SENT",
    })
    assert len(seen) == 2
    assert seen[0][3] is False  # HTTPS required for non-loopback
    assert "raw_file" not in seen[1][1]
    assert seen[1][2]["Authorization"] == "Bearer host-tok"
