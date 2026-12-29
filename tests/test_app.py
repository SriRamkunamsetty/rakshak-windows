"""Behaviour, security and accessibility tests."""

import io
import json
import zipfile

import pytest
from conftest import AUTH, TOKEN

from rakshak.api import UI_DIR
from rakshak.collectors.eventlog import parse_event_xml
from rakshak.collectors.files import FileCollector
from rakshak.detection import Detector
from rakshak.engine import Engine
from rakshak.models import Event, Kind, Severity
from rakshak.response import ActionError, validate_ip
from rakshak.scanner import parse_log, scan_file
from rakshak.storage import Store


def failed(ip: str, ts: float) -> Event:
    return Event(Kind.LOGON_FAILED, "t", "failed", {"ip": ip}, ts)


def test_brute_force_needs_five_failures_in_a_minute():
    detector = Detector()
    assert not any(detector.inspect(failed("8.8.8.8", i)) for i in range(4))
    assert detector.inspect(failed("8.8.8.8", 4))[0].rule_id == "brute_force"
    assert not Detector().inspect(failed("8.8.8.8", 500))


def test_slow_failures_are_not_brute_force():
    detector = Detector()
    assert not any(detector.inspect(failed("8.8.8.8", i * 120)) for i in range(10))


def test_success_after_failures_is_critical():
    detector = Detector()
    for i in range(5):
        detector.inspect(failed("8.8.8.8", i))
    ok = Event(Kind.LOGON_SUCCESS, "t", "ok", {"ip": "8.8.8.8", "user": "admin"}, 6)
    assert detector.inspect(ok)[0].severity is Severity.CRITICAL


def test_normal_log_lines_raise_nothing():
    lines = """2026-12-26T09:00:00 host sshd[1]: Accepted publickey for alice from 10.0.0.4
2026-12-26T09:05:00 host CRON[2]: (root) CMD (run-parts /etc/cron.hourly)
2026-12-26T09:06:00 host systemd[1]: Started Daily apt download activities.
10.0.0.7 - - "GET /index.html HTTP/1.1" 200 1024"""
    detector = Detector()
    assert [f for e in parse_log(lines, "t") for f in detector.inspect(e)] == []


def test_iso_log_keeps_attacker_ip():
    event = parse_log("2026-12-26T10:00:00 sshd: Failed password for root from 185.220.101.5", "t")[0]
    assert event.data["ip"] == "185.220.101.5"


def test_dangerous_command_is_detected():
    event = Event(Kind.PROCESS_START, "t", "x", {"cmdline": "vssadmin delete shadows /all"})
    assert Detector().inspect(event)[0].rule_id == "shadow_delete"


def test_alerts_merge_and_survive_restart(services):
    store, _, engine, _, paths = services
    for i in range(8):
        engine.submit(failed("8.8.4.4", 1000 + i))
    engine.drain()
    reopened = Store(paths.database)
    assert [a.count for a in reopened.alerts()] == [4]
    reopened.close()


def test_audit_detects_tampering(services):
    store, audit, *_ = services
    audit.record("a", "one", {})
    audit.record("a", "two", {})
    assert audit.verify() == (True, 2)
    with store.transaction() as db:
        db.execute("UPDATE audit SET body = ? WHERE seq = 1", (json.dumps({"event": "x"}),))
    assert audit.verify()[0] is False


@pytest.mark.parametrize("ip", ["127.0.0.1", "192.168.1.1", "not-an-ip", "8.8.8.8 & del"])
def test_unsafe_addresses_are_never_blocked(ip):
    with pytest.raises(ActionError):
        validate_ip(ip)


def test_quarantine_needs_approval_and_can_be_undone(services, tmp_path):
    *_, responder, _ = services
    target = tmp_path / "bad.exe"
    target.write_bytes(b"MZ")
    action = responder.propose("quarantine", str(target), "t")
    assert target.exists()
    responder.approve(action["id"], "t")
    assert not target.exists()
    with pytest.raises(ActionError):
        responder.approve(action["id"], "t")
    responder.undo(action["id"], "t")
    assert target.read_bytes() == b"MZ"


@pytest.mark.parametrize("path", ["/api/overview", "/api/alerts", "/api/events", "/api/audit"])
def test_every_data_route_needs_the_token(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=AUTH).status_code == 200


def test_foreign_host_is_refused(client):
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400


def test_security_headers(client):
    headers = client.get("/").headers
    assert "default-src 'self'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"


def test_websocket_rejects_foreign_origin_and_bad_token(client):
    from starlette.websockets import WebSocketDisconnect

    base = {"host": "127.0.0.1:80"}
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(
            "/ws", headers={**base, "origin": "http://evil.example"}) as ws:
        ws.receive_json()
    with client.websocket_connect("/ws", headers={**base, "origin": "http://127.0.0.1:80"}) as ws:
        ws.send_text("wrong")
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()


def test_live_alert_reaches_websocket(client):
    headers = {"host": "127.0.0.1:80", "origin": "http://127.0.0.1:80"}
    with client.websocket_connect("/ws", headers=headers) as ws:
        ws.send_text(TOKEN)
        assert ws.receive_json()["type"] == "ready"
        client.post("/api/selftest", headers=AUTH)
        seen = set()
        while "alert" not in seen:
            seen.add(ws.receive_json()["type"])


def test_upload_scan(client):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("classes.dex", "sendTextMessage BIND_ACCESSIBILITY_SERVICE")
    result = client.post("/api/scan", headers=AUTH,
                         files={"file": ("a.zip", buffer.getvalue())}).json()
    assert result["score"] == 40 and result["severity"] == "medium"


def test_clean_file_has_no_findings():
    assert scan_file("a.txt", b"hello")["findings"] == []


def test_canary_change_raises_one_event(tmp_path):
    events: list[Event] = []
    collector = FileCollector(events.append, tmp_path, tmp_path / "decoy")
    collector.setup()
    (tmp_path / "decoy" / "quarterly-accounts.xlsx").write_bytes(b"encrypted")
    collector.poll()
    collector.poll()
    assert [e.kind for e in events] == [Kind.FILE_CANARY]


def test_windows_event_xml():
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<EventID>4625</EventID></System><EventData><Data Name='TargetUserName'>bob</Data>"
           "<Data Name='IpAddress'>8.8.8.8</Data></EventData></Event>")
    event = parse_event_xml(xml)
    assert event and event.kind is Kind.LOGON_FAILED and event.data["ip"] == "8.8.8.8"


def test_ui_accessibility_and_safety_basics():
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    script = (UI_DIR / "app.js").read_text(encoding="utf-8")
    views = (UI_DIR / "views.js").read_text(encoding="utf-8")
    css = (UI_DIR / "app.css").read_text(encoding="utf-8")
    assert 'lang="en"' in html and "Skip to content" in html and "aria-live" in html
    assert "prefers-reduced-motion" in css and ":focus-visible" in css
    for source in (script, views):
        assert "innerHTML" not in source and "eval(" not in source


def test_strangers_cannot_upload(client):
    assert client.post("/api/scan", files={"file": ("a.log", b"x")}).status_code == 401


def test_chunked_bodies_are_refused(client):
    assert client.post("/api/scan", headers=AUTH, content=iter([b"x"])).status_code == 411


def test_large_import_loses_nothing(services):
    store, *_ = services
    engine = Engine(store, Detector(), queue_size=2)
    engine.start()
    engine.ingest([failed("8.8.8.8", i) for i in range(50)])
    engine.drain()
    engine.stop()
    assert engine.dropped == 0 and len(store.recent_events(100)) == 50


def test_application_files_cannot_be_quarantined(services):
    *_, responder, paths = services
    with pytest.raises(ActionError, match="protected"):
        responder.propose("quarantine", str(paths.audit_key), "t")


def test_altered_decoy_is_not_overwritten_at_startup(tmp_path):
    decoy = tmp_path / "decoy" / "quarterly-accounts.xlsx"
    decoy.parent.mkdir()
    decoy.write_bytes(b"encrypted")
    events: list[Event] = []
    collector = FileCollector(events.append, tmp_path, decoy.parent)
    collector.setup()
    collector.poll()
    assert decoy.read_bytes() == b"encrypted" and events[0].kind is Kind.FILE_CANARY
