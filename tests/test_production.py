"""Tests for Phase 1-6 fixes, new production modules and previously uncovered paths."""

from __future__ import annotations

import json

import pytest
from conftest import AUTH, SAMPLE_APK
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rakshak import (
    assistant,
    cve,
    graph,
    integrity,
    intel,
    loganalysis,
    mitre,
    safelist,
    twin,
)
from rakshak.apk import diff as apk_diff
from rakshak.apk import extract, sandbox_android
from rakshak.apk.runner import analyse
from rakshak.collectors.eventlog import parse_event_xml
from rakshak.collectors.files import FileCollector
from rakshak.collectors.persistence import diff_snapshots
from rakshak.collectors.system import NetworkCollector
from rakshak.detection import Detector
from rakshak.models import Alert, Event, Kind, Severity
from rakshak.net import _is_loopback_http
from rakshak.response import ActionError
from rakshak.sigma import SigmaError, parse_rule
from rakshak.ueba import BehaviourEngine


def test_ai_settings_blank_key_preserves_existing_secret(client):
    assert client.post("/api/settings/ai", headers=AUTH,
                       json={"provider": "anthropic", "model": "m1", "key": "sk-keep"}).status_code == 200
    # Changing only model with empty key must NOT erase the saved key.
    assert client.post("/api/settings/ai", headers=AUTH,
                       json={"provider": "anthropic", "model": "m2", "key": ""}).status_code == 200
    status = client.get("/api/settings/ai", headers=AUTH).json()
    assert status["has_key"] is True and status["model"] == "m2"
    # Explicit clear_key removes it.
    client.post("/api/settings/ai", headers=AUTH,
                json={"provider": "ollama", "model": "", "clear_key": True})
    assert client.get("/api/settings/ai", headers=AUTH).json()["has_key"] is False


def test_engine_publish_isolates_failing_listener(services):
    store, _, engine, _, _ = services
    seen = []

    def boom(_msg):
        raise RuntimeError("socket closed")

    engine.subscribe(boom)
    engine.subscribe(seen.append)
    engine.publish({"type": "ping"})
    assert seen == [{"type": "ping"}]


def test_sigma_rejects_dropped_operators_and_accepts_uppercase():
    with pytest.raises(SigmaError, match="Unsupported operator"):
        parse_rule({"title": "x", "detection": {"a": {"x": "1"}, "b": {"x": "2"},
                                                "condition": "a and !b"}})
    rule = parse_rule({"title": "x", "detection": {"a": {"CommandLine|contains": "foo"},
                                                   "b": {"CommandLine|contains": "bar"},
                                                   "condition": "a AND NOT b"}})
    assert rule.matches(Event(Kind.PROCESS_START, "t", "", {"cmdline": "foo"}))
    assert not rule.matches(Event(Kind.PROCESS_START, "t", "", {"cmdline": "foo bar"}))


def test_detection_pwsh_and_domain_ioc_and_lsass(services):
    store = services[0]
    store.add_iocs(["bad.example"], "test-feed")
    det = Detector(lookup=store.ioc_source)
    assert det.inspect(Event(Kind.PROCESS_START, "t", "",
                             {"cmdline": "pwsh.exe -enc SQBFAFgAKAAxACkA"}))
    dns_hits = det.inspect(Event(Kind.DNS_QUERY, "Sysmon", "",
                                 {"domain": "c2.bad.example", "process": "a.exe"}))
    assert dns_hits and dns_hits[0].rule_id == "blocklisted_domain"
    lsass_hits = det.inspect(Event(Kind.PROCESS_ACCESS, "Sysmon", "",
                                   {"process": "dump.exe",
                                    "target_image": r"C:\Windows\System32\lsass.exe"}))
    assert lsass_hits and lsass_hits[0].severity is Severity.CRITICAL


def test_canary_permission_error_triggers_alert(tmp_path, monkeypatch):
    events = []
    collector = FileCollector(events.append, tmp_path, tmp_path / "decoy")
    collector.setup()

    def deny(_self):
        raise PermissionError("locked by ransomware")

    monkeypatch.setattr(type(collector._canary), "read_bytes", deny)
    collector._check_canaries()
    assert [e.kind for e in events] == [Kind.FILE_CANARY]


def test_loganalysis_fixes_and_uncovered_analysers():
    # Cloud scalar JSON must not crash.
    assert loganalysis.analyse("123", "cloud") == []
    # DNS multi-part TLD preserved (must NOT collapse to 'co.uk').
    dns_line = "query: " + ("a" * 45) + ".sub.example.co.uk IN A"
    res = loganalysis.analyse(dns_line, "dns")
    assert res and res[0][0].entity == "example.co.uk"
    # Email analyser.
    mail_lines = "from=phish@evil.test spf=fail attachment=invoice.exe"
    mail_res = loganalysis.analyse(mail_lines, "email")
    assert {f.rule_id for f, _, _ in mail_res} == {"mail_auth", "mail_attachment"}
    # Database analyser captures user entity.
    db_res = loganalysis.analyse("user=bob DROP TABLE users;", "database")
    assert db_res and db_res[0][0].entity == "bob"
    # Users CSV analyser.
    csv_text = "timestamp,user,action,resource,bytes\n2026-12-27T02:00:00,alice,login,srv1,2000000000"
    user_res = loganalysis.analyse(csv_text, "users")
    assert "bulk_data" in {f.rule_id for f, _, _ in user_res}


def test_intel_filters_filenames_and_replaces_feed(services):
    store = services[0]
    assert intel.parse("readme.txt invoice.pdf app.js 45.33.32.156 evil.example") == [
        "45.33.32.156", "evil.example"]
    store.replace_iocs_for_source(["1.2.3.4", "5.6.7.8"], "feed-a")
    assert store.ioc_source("1.2.3.4") == "feed-a"
    store.replace_iocs_for_source(["5.6.7.8"], "feed-a")
    assert store.ioc_source("1.2.3.4") is None
    assert store.ioc_source("5.6.7.8") == "feed-a"


def test_cve_package_lock_v1_and_epss(monkeypatch):
    v1 = json.dumps({"dependencies": {"lodash": {"version": "4.17.20"}}})
    pkgs = cve.parse_inventory("package-lock.json", v1)
    assert pkgs == [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20"}]

    def fake(url, payload=None, headers=None, **_kw):
        if url == cve.OSV_BATCH:
            return json.dumps({"results": [{"vulns": [{"id": "V1"}]}]}).encode()
        if url == cve.KEV_URL:
            return json.dumps({"vulnerabilities": []}).encode()
        if url.startswith(cve.EPSS_URL):
            return json.dumps({"data": [{"cve": "CVE-2021-1234", "epss": "0.85"}]}).encode()
        return json.dumps({"aliases": ["CVE-2021-1234"], "database_specific": {"severity": "HIGH"}}).encode()

    monkeypatch.setattr(cve, "fetch", fake)
    found = cve.scan_packages(pkgs, with_epss=True)
    assert found[0]["epss"] == 0.85


def test_mitre_names_and_matrix():
    assert mitre.lookup("T1414")["name"].startswith("Clipboard")
    assert mitre.lookup("T1429")["name"].startswith("Audio")
    mat = mitre.matrix([Alert("r", "Test", Severity.HIGH, "T1110", "1.2.3.4", "w", "n")])
    assert mat["total_hits"] == 1 and mat["unique_techniques"] == 1


def test_ueba_warmup_and_anomaly(services):
    store = services[0]
    engine = BehaviourEngine(store, warmup=3)
    for _ in range(3):
        assert engine.inspect(Event(Kind.NETWORK_CONNECT, "t", "",
                                    {"process": "app.exe", "port": 443})) == []
    hits = engine.inspect(Event(Kind.NETWORK_CONNECT, "t", "",
                                {"process": "app.exe", "port": 4444}))
    assert hits and hits[0].rule_id == "ueba_rare_port"


def test_five_agent_investigation_and_api(client, services):
    store, _, engine, _, _ = services
    alert = engine.raise_finding(
        Detector()._canary(Event(Kind.FILE_CANARY, "t", "decoy"))[0], "Files", "decoy changed")
    res = client.post(f"/api/investigations/{alert.id}", headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert len(body["steps"]) == 5 and body["technique"]["id"] == "T1486"


def test_safelist_rejects_and_disable_account_guards(services):
    store, audit, _, responder, paths = services
    sl = safelist.SafeList(store)
    sl.add("ip", "45.33.32.156", "test host")
    assert sl.ip_reason("45.33.32.156") is not None
    assert sl.ip_reason("127.0.0.1") is not None
    with pytest.raises(ActionError):
        responder.propose("disable_account", "Administrator", "t")
    with pytest.raises(ActionError):
        responder.propose("disable_account", "Guest", "t")
    # Reject action flow.
    a = responder.propose("block_ip", "93.184.216.34", "analyst", ttl_seconds=60)
    rejected = responder.reject(a["id"], "approver")
    assert rejected["status"] == "rejected"


def test_sysmon_event_xml_parsing():
    xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Channel>Microsoft-Windows-Sysmon/Operational</Channel><EventID>22</EventID></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\nslookup.exe</Data>"
        "<Data Name='QueryName'>evil.example.</Data></EventData></Event>"
    )
    ev = parse_event_xml(xml)
    assert ev and ev.kind is Kind.DNS_QUERY and ev.data["domain"] == "evil.example"


def test_persistence_diff_detects_added_and_modified():
    events = diff_snapshots(
        {"a": "1"}, {"a": "2", "b": "3"}, Kind.REGISTRY_CHANGE, "test", "registry")
    assert {e.data["change"] for e in events} == {"modified", "added"}


def test_graph_ignores_unknown_and_apk_diff_and_android_sandbox():
    res = graph.build([Alert("a", "a", Severity.HIGH, "T1110", "unknown", "w", "n"),
                       Alert("b", "b", Severity.HIGH, "T1110", "unknown", "w", "n")])
    assert len(res["incidents"]) == 2
    rep = analyse(SAMPLE_APK)
    diff = apk_diff.diff_reports(rep, {**rep, "threat_score": 50, "permissions": []})
    assert diff["threat_delta"] == -50
    dyn = sandbox_android.run_dynamic(SAMPLE_APK, "com.rksk.test")
    assert dyn["score_delta"] == 0
    assert dyn["status"] in ("not_run", "failed", "completed")


def test_dex_unterminated_string_and_apk_noise_and_loopback():
    raw = extract._Collector()
    raw.scan("https://evil.test/?r=apache.org 1.1.1.1", "cls")
    assert "https://evil.test/?r=apache.org" in raw.urls
    assert "1.1.1.1" in raw.ips
    assert _is_loopback_http("http://127.0.0.1:11434/api/chat")
    assert not _is_loopback_http("http://example.com/api/chat")


def test_assistant_ollama_mocked_and_rag(monkeypatch):
    def fake(url, payload=None, headers=None, **kw):
        assert kw.get("allow_local_http") is True
        return json.dumps({"message": {"content": "Local answer"}}).encode()

    monkeypatch.setattr(assistant, "fetch", fake)
    assert assistant.ask("ollama", "", "llama3.2", "why?", "{}") == "Local answer"
    ctx = assistant.retrieve_context("brute force", [{"title": "Brute force", "severity": "high",
                                                      "why": "x", "entity": "1.2.3.4",
                                                      "technique": "T1110"}], [])
    assert ctx and "T1110" in ctx[0]


def test_integrity_manifest_and_ed25519_signed_update(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("print(1)", encoding="utf-8")
    manifest = integrity.build_manifest(tmp_path)
    assert integrity.verify_manifest(tmp_path, manifest)["ok"] is True
    f.write_text("print(2)", encoding="utf-8")
    assert integrity.verify_manifest(tmp_path, manifest)["modified"] == ["a.py"]

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    payload = json.dumps({"version": "0.4.0", "sha256": "abc"}).encode()
    import base64

    sig = base64.b64encode(priv.sign(payload)).decode()
    assert integrity.verify_signed_update(payload, sig, pub)["version"] == "0.4.0"
    with pytest.raises(ValueError):
        integrity.verify_signed_update(b"{}", sig, pub)


def test_audit_export_endpoint_and_favicon(client, services):
    assert client.get("/favicon.ico").status_code == 200
    services[1].record("tester", "hello", {"k": "v"})
    exp = client.get("/api/audit/export", headers=AUTH).json()
    assert exp["intact"] is True and exp["checked"] >= 1 and len(exp["head_mac"]) == 64


def test_twin_rejects_invalid_port():
    with pytest.raises(ValueError, match="Invalid port"):
        twin.validate({"nodes": [{"name": "pc", "ports": [99999]}], "links": []})


def test_network_collector_snapshot_filters_loopback(monkeypatch):
    from types import SimpleNamespace

    fake_conns = [
        SimpleNamespace(raddr=SimpleNamespace(ip="127.0.0.1", port=80), status="ESTABLISHED", pid=1),
        SimpleNamespace(raddr=SimpleNamespace(ip="93.184.216.34", port=443), status="ESTABLISHED", pid=2),
    ]
    monkeypatch.setattr("rakshak.collectors.system.psutil.net_connections", lambda kind="inet": fake_conns)
    assert list(NetworkCollector._snapshot()) == [("93.184.216.34", 443, 2)]


def test_audit_export_csv_endpoint(client, services):
    services[1].record("auditor", "csv_check", {"ok": True})
    resp = client.get("/api/audit/export?format=csv", headers=AUTH)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    text = resp.text
    assert text.startswith("# intact=True ")
    import csv as _csv
    import io as _io

    rows = list(_csv.reader(_io.StringIO("\n".join(text.splitlines()[1:]))))
    assert rows[0] == ["seq", "ts", "actor", "event", "detail", "mac"]
    assert rows[1][2] == "auditor" and rows[1][3] == "csv_check"
    assert json.loads(rows[1][4]) == {"ok": True}
    assert "head_mac=" in text


def test_cli_verify_manifest(tmp_path, capsys):
    from rakshak import cli

    sample = tmp_path / "rule.yml"
    sample.write_text("title: test\n", encoding="utf-8")
    manifest = integrity.build_manifest(tmp_path)
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    assert cli.main(["verify-manifest", str(manifest_file), str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    sample.write_text("title: tampered\n", encoding="utf-8")
    assert cli.main(["verify-manifest", str(manifest_file), str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["modified"] == ["rule.yml"]


def test_service_listeners_and_download_dirs(tmp_path):
    from rakshak import service

    seen_downloads: list[str] = []
    seen_ueba: list[str] = []

    class FakeEngine:
        def __init__(self):
            self.subs = []

        def subscribe(self, fn):
            self.subs.append(fn)

        def raise_finding(self, finding, source, example):
            seen_ueba.append(source)

    class FakeJobs:
        def submit_download(self, path):
            seen_downloads.append(str(path))

    class FakeUeba:
        def inspect(self, ev):
            seen_ueba.append(ev.kind.value)
            return []

    eng = FakeEngine()
    service._wire_engine_listeners(eng, FakeJobs(), FakeUeba())
    msg = {
        "type": "event",
        "data": {"kind": "file_new", "source": "Files", "data": {"path": str(tmp_path / "a.exe")}},
    }
    for sub in eng.subs:
        sub(msg)
    assert seen_downloads == [str(tmp_path / "a.exe")]
    assert seen_ueba == ["file_new"]
    assert isinstance(service._service_download_dirs(), list)


def test_assistant_openai_compatible_and_ollama_fallback(monkeypatch):
    calls = []

    def fake(url, payload=None, headers=None, **kw):
        calls.append(url)
        if "11434" in url:
            raise assistant.NetworkError("Ollama offline")
        return json.dumps({"choices": [{"message": {"content": "Fallback API answer"}}]}).encode()

    monkeypatch.setattr(assistant, "fetch", fake)
    res = assistant.ask_with_fallback(
        "ollama", "", "llama3.2", "why?", "{}",
        fallback_provider="openai", fallback_key="sk-test", fallback_model="gpt-4o-mini",
    )
    assert res["fallback_used"] is True
    assert res["used_provider"] == "openai"
    assert res["answer"] == "Fallback API answer"
    assert any("api.openai.com" in u for u in calls)

    with pytest.raises(assistant.NetworkError, match="http"):
        assistant.ask("openai_compatible", "k", "m", "q", "{}", base_url="http://example.com/v1")


def test_ai_settings_preserves_fallback_key_and_test_endpoint(client, monkeypatch):
    r = client.post("/api/settings/ai", headers=AUTH, json={
        "provider": "ollama",
        "fallback_provider": "openai",
        "fallback_model": "gpt-4o-mini",
        "fallback_key": "sk-secret-123",
    })
    assert r.status_code == 200
    saved = client.get("/api/settings/ai", headers=AUTH).json()
    assert saved["provider"] == "ollama"
    assert saved["fallback_provider"] == "openai"
    assert saved["has_fallback_key"] is True
    assert "sk-secret-123" not in json.dumps(saved)

    # Re-save with blank fallback_key -> must preserve existing key
    client.post("/api/settings/ai", headers=AUTH, json={
        "provider": "ollama",
        "fallback_provider": "openai",
        "fallback_model": "gpt-4.1-mini",
        "fallback_key": "",
    })
    assert client.get("/api/settings/ai", headers=AUTH).json()["has_fallback_key"] is True

    monkeypatch.setattr(assistant, "test_connection",
                        lambda *a, **kw: {"ok": True, "provider": "openai", "detail": "Connected (OK)"})
    t = client.post("/api/settings/ai/test", headers=AUTH, json={"target": "fallback"})
    assert t.status_code == 200 and t.json()["ok"] is True


def test_updater_ed25519_verify_and_atomic_swap(tmp_path):
    import base64
    from pathlib import Path

    from rakshak import updater

    assert updater.is_newer("0.4.0", "0.3.0") is True
    assert updater.is_newer("0.3.0", "0.3.0") is False
    assert updater.is_newer("0.2.9", "0.3.0") is False

    target = tmp_path / "app.bin"
    target.write_bytes(b"old-version")
    staged = tmp_path / "app.new"
    staged.write_bytes(b"new-version")
    good_sha = integrity.sha256_file(staged)

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        updater.apply_verified_swap(target, staged, "0" * 64)
    assert target.read_bytes() == b"old-version"

    res = updater.apply_verified_swap(target, staged, good_sha)
    assert res["ok"] is True
    assert target.read_bytes() == b"new-version"
    assert Path(res["backup"]).read_bytes() == b"old-version"

    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
    m_bytes = json.dumps({"version": "0.4.0", "sha256": good_sha, "artifact": "app.bin"}).encode()
    m_file = tmp_path / "update-manifest.json"
    s_file = tmp_path / "update-manifest.sig"
    m_file.write_bytes(m_bytes)
    s_file.write_text(base64.b64encode(priv.sign(m_bytes)).decode(), encoding="ascii")
    assert updater.verify_local_package(target, m_file, s_file, pub_b64)["ok"] is True
