"""Sigma, log analysers, intelligence, CVE, twin, graph, reports, accounts and their routes."""

import contextlib
import json

import pytest
from conftest import AUTH, SAMPLE_APK

from rakshak import assistant, cve, desktop, graph, intel, loganalysis, reports, sandbox, twin
from rakshak.apk.runner import analyse
from rakshak.auth import Accounts, AuthError
from rakshak.collectors import system
from rakshak.detection import Detector
from rakshak.models import Alert, Event, Kind, Severity
from rakshak.net import NetworkError, fetch
from rakshak.response import ActionError
from rakshak.sigma import SigmaError, load_rules, match, parse_rule


@pytest.fixture(scope="module")
def report():
    return analyse(SAMPLE_APK)


def command(line):
    return Event(Kind.PROCESS_START, "t", line, {"cmdline": line, "name": "cmd.exe", "pid": 9})


def shipped_rules():
    from pathlib import Path

    import rakshak

    return load_rules(Path(rakshak.__file__).parent / "rules")


def test_shipped_sigma_rules_load_and_match():
    rules, errors = shipped_rules()
    assert not errors and len(rules) >= 12
    hit = match(rules, command("powershell Set-MpPreference -DisableRealtimeMonitoring $true"))
    assert hit and hit[0].severity is Severity.CRITICAL and hit[0].action["target"] == "9"
    assert match(rules, command("notepad.exe report.txt")) == []


def test_sigma_boolean_conditions():
    rule = parse_rule({"title": "x", "detection": {
        "a": {"CommandLine|contains": "net"}, "b": {"CommandLine|endswith": "/help"},
        "condition": "a and not b"}})
    assert rule.matches(command("net user bob /add"))
    assert not rule.matches(command("net user /help"))


@pytest.mark.parametrize("condition", ["__import__('os')", "a and", "b", "(a"])
def test_sigma_rejects_bad_conditions(condition):
    with pytest.raises(SigmaError):
        parse_rule({"title": "x", "detection": {"a": {"x": "1"}, "condition": condition}})


ACCESS = """185.220.101.5 - - [t] "GET /p?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 12
10.0.0.2 - - [t] "GET /index.html HTTP/1.1" 200 12"""


def test_log_types_are_recognised():
    assert loganalysis.detect_type(ACCESS) == "web"
    assert loganalysis.detect_type('{"Records": [{"eventName": "StopLogging"}]}') == "cloud"
    assert loganalysis.detect_type("Failed password for root from 1.2.3.4") == "auth"


def test_web_attack_found_and_normal_traffic_ignored():
    results = loganalysis.analyse(ACCESS, "web")
    assert [(f.rule_id, f.entity) for f, _, _ in results] == [("sqli", "185.220.101.5")]


def test_cloud_dns_and_beaconing():
    cloud = loganalysis.analyse(json.dumps({"Records": [
        {"eventName": "StopLogging", "userIdentity": {"type": "Root"}}]}), "cloud")
    assert {f.rule_id for f, _, _ in cloud} == {"StopLogging", "cloud_root"}
    tunnel = "query: a9f3k2m8q1z7x4c6v0b5n2h8j4l1p6w3e9r5t7y2.evil.example IN TXT"
    assert loganalysis.analyse(tunnel, "dns")[0][0].rule_id == "dns_encoded"
    beats = "timestamp,src,dst\n" + "\n".join(
        f"2026-12-27T10:{i:02d}:00,pc1,45.33.32.156" for i in range(8))
    assert loganalysis.analyse(beats, "connections")[0][0].rule_id == "beaconing"


def test_indicator_import_formats_and_safety():
    assert intel.parse("# c\n45.33.32.156, evil[.]example\n192.168.1.1\nhello") == [
        "45.33.32.156", "evil.example"]
    bundle = {"objects": [{"pattern": "[ipv4-addr:value = '45.33.32.156']"}]}
    assert intel.parse(json.dumps(bundle)) == ["45.33.32.156"]


def test_intel_match_raises_alert_on_connection(services):
    store = services[0]
    intel.import_text(store, "45.33.32.156", "feed-x")
    event = Event(Kind.NETWORK_CONNECT, "t", "x", {"ip": "45.33.32.156", "process": "a.exe"})
    found = Detector(lookup=store.ioc_source).inspect(event)
    assert found[0].rule_id == "blocklisted_ip" and "feed-x" in found[0].why


def test_only_https_is_fetched():
    with pytest.raises(NetworkError):
        fetch("file:///etc/passwd")


def test_inventory_parsing():
    assert cve.parse_inventory("r.txt", "django==3.2.0\n# x\nfoo>=1")[0]["name"] == "django"
    sbom = {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/%40a/b@1.0.0"}]}
    assert cve.parse_inventory("s.json", json.dumps(sbom))[0]["name"] == "@a/b"
    with pytest.raises(ValueError):
        cve.parse_inventory("s.json", "{}")


def test_exploited_vulnerabilities_come_first(monkeypatch):
    def fake(url, payload=None, headers=None):
        if url == cve.OSV_BATCH:
            return json.dumps({"results": [{"vulns": [{"id": "A"}, {"id": "B"}]}]}).encode()
        if url == cve.KEV_URL:
            return json.dumps({"vulnerabilities": [{"cveID": "CVE-2"}]}).encode()
        key = url.rsplit("/", 1)[1]
        return json.dumps({"aliases": ["CVE-2"] if key == "B" else ["CVE-1"]}).encode()

    monkeypatch.setattr(cve, "fetch", fake)
    found = cve.scan_packages([{"ecosystem": "PyPI", "name": "x", "version": "1"}])
    assert [f["id"] for f in found] == ["B", "A"] and found[0]["exploited"]


def test_program_name_matching_is_cautious():
    kev = [{"cveID": "CVE-1", "product": "Chrome", "vendorProject": "Google"},
           {"cveID": "CVE-2", "product": "Office", "vendorProject": "Microsoft"}]
    programs = [{"name": "Google Chrome", "version": "1"}, {"name": "Open Office", "version": "2"}]
    assert [f["id"] for f in cve.match_programs(programs, kev)] == ["CVE-1"]


MODEL = {"nodes": [{"name": "laptop", "ports": []}, {"name": "web", "ports": [443]},
                   {"name": "db", "ports": [3306], "critical": True},
                   {"name": "printer", "ports": [9100]}],
         "links": [["laptop", "web"], ["web", "db"], ["laptop", "printer"]]}


def test_twin_finds_path_and_best_defence():
    result = twin.simulate(MODEL, "laptop")
    assert result["reached"] == 2 and result["critical_reached"] == 1
    assert result["defences"][0]["critical_saved"] == 1
    with pytest.raises(ValueError):
        twin.simulate(MODEL, "nowhere")


def alert(rule, entity, source="s", why="w"):
    return Alert(rule, rule, Severity.HIGH, "T1110", entity, why, "n", source=source)


def test_graph_links_shared_addresses_only():
    result = graph.build([alert("a", "8.8.8.8", "ssh"), alert("b", "bob@8.8.8.8", "web"),
                          alert("c", "other.exe", "files")])
    sizes = sorted(len(i["alerts"]) for i in result["incidents"])
    assert sizes == [1, 2]


def test_pdf_survives_markup_in_file_content(report):
    hostile = {**report, "app_name": "<b>unclosed <img src=x> & ₹"}
    assert reports.apk_pdf(hostile).startswith(b"%PDF")
    assert reports.certin_pdf([alert("a", "<x>").to_dict()], {}).startswith(b"%PDF")


def test_stix_bundle_is_valid(report):
    stix2 = pytest.importorskip("stix2")
    bundle = stix2.parse(reports.apk_stix(report, 0.0), allow_custom=False)
    assert bundle.type == "bundle" and len(bundle.objects) >= 3
    assert "DestinationIp" in reports.apk_sigma(report)


def test_offline_explanation_uses_only_evidence(report):
    text = assistant.explain(report)
    assert "Likely malicious" in text and "Weaknesses alone do not" in text


def test_sandbox_config_is_locked_down(tmp_path):
    config = sandbox.prepare(tmp_path / "a & b", "../../evil<>.exe", b"MZ").read_text()
    assert "<Networking>Disable</Networking>" in config and "a &amp; b" in config
    assert "<ReadOnly>true</ReadOnly>" in config
    assert [p.name for p in tmp_path.rglob("*.exe")] == ["evil.exe"]


def test_accounts_roles_and_lockout(services):
    accounts = Accounts(services[0])
    assert accounts.user_for("").role == "admin"  # single-user mode
    with pytest.raises(AuthError):
        accounts.save("v", "longpassword1", "viewer")  # first must be admin
    accounts.save("sri", "longpassword1", "admin")
    assert accounts.user_for("") is None
    token, user = accounts.login("SRI", "longpassword1")
    assert accounts.user_for(token) == user
    with pytest.raises(AuthError):
        accounts.delete("sri") or accounts.save("sri", "longpassword1", "viewer")
    for _ in range(5):
        with pytest.raises(AuthError):
            accounts.login("guess", "x" * 12)
    with pytest.raises(AuthError, match="Too many"):
        accounts.login("guess", "x" * 12)


def test_viewer_cannot_change_anything(client):
    def post(path, session="", **kw):
        return client.post(path, headers={**AUTH, "x-session": session}, **kw)

    admin = {"name": "boss", "password": "longpassword1", "role": "admin"}
    assert post("/api/users", json=admin).status_code == 200
    assert client.get("/api/alerts", headers=AUTH).status_code == 403
    boss = post("/api/session", json=admin).json()["session"]
    assert post("/api/users", boss, json={"name": "eye", "password": "longpassword2",
                                          "role": "viewer"}).status_code == 200
    eye = post("/api/session", json={"name": "eye", "password": "longpassword2"}).json()["session"]
    assert client.get("/api/alerts", headers={**AUTH, "x-session": eye}).status_code == 200
    assert post("/api/selftest", eye).status_code == 403
    assert client.get("/api/users", headers={**AUTH, "x-session": eye}).status_code == 403


def test_apk_job_report_and_exports(client, jobs, services):
    reply = client.post("/api/scan", headers=AUTH,
                        files={"file": ("x.apk", SAMPLE_APK.read_bytes())}).json()
    jobs.drain()
    job = client.get("/api/jobs", headers=AUTH).json()[0]
    assert job["status"] == "done" and job["score"] == 100
    base = f"/api/reports/{reply['id']}"
    assert client.get(base, headers=AUTH).json()["package"] == "com.rksk.test"
    for fmt in ("pdf", "stix", "sigma"):
        assert client.get(f"{base}/{fmt}", headers=AUTH).status_code == 200
    assert client.get(base).status_code == 401
    assert any(a.rule_id == "risky_file" for a in services[0].alerts())
    assert not list(services[4].uploads.iterdir())  # uploads are not kept


def test_bad_apk_job_fails_with_reason(client, jobs):
    client.post("/api/scan", headers=AUTH, files={"file": ("x.apk", b"junk")})
    jobs.drain()
    job = client.get("/api/jobs", headers=AUTH).json()[0]
    assert job["status"] == "failed" and "APK" in job["step"]


def test_download_is_scanned_automatically(services, jobs, tmp_path):
    target = tmp_path / "game.apk"
    target.write_bytes(SAMPLE_APK.read_bytes())
    jobs.submit_download(target)
    jobs.drain()
    found = [a for a in services[0].alerts() if a.rule_id == "risky_file"]
    assert found[0].action == {"type": "quarantine", "target": str(target)} and target.exists()


def test_interrupted_job_is_marked_after_restart(services):
    from rakshak.jobs import JobQueue

    store, _, engine, _, paths = services
    store.put("job", {"id": "1", "created": 1, "name": "a", "status": "running", "step": ""})
    queue = JobQueue(store, engine, paths.uploads)
    queue.start()
    queue.stop()
    assert store.get("job", "1")["status"] == "failed"


def test_log_upload_raises_alerts(client, services):
    reply = client.post("/api/scan", headers=AUTH,
                        files={"file": ("access.log", ACCESS)}).json()
    assert reply["kind"] == "web" and reply["findings"][0]["entity"] == "185.220.101.5"
    assert client.get("/api/graph", headers=AUTH).json()["incidents"]


def test_ai_key_is_never_returned_and_certin_downloads(client, services):
    client.post("/api/settings/ai", headers=AUTH,
                json={"provider": "anthropic", "key": "sk-secret"})
    assert "sk-secret" not in client.get("/api/settings/ai", headers=AUTH).text
    services[2].raise_finding(Detector()._canary(Event(Kind.FILE_CANARY, "t", "x"))[0], "t")
    ids = [services[0].alerts()[0].id]
    reply = client.post("/api/certin", headers=AUTH, json={"alert_ids": ids})
    assert reply.content.startswith(b"%PDF")



def test_one_unreadable_process_does_not_stop_monitoring(monkeypatch):
    class Fake:
        def __init__(self, pid):
            self.pid = pid

        def oneshot(self):
            return contextlib.nullcontext()

        def name(self):
            if self.pid == 1:
                raise OSError("Windows refused")  # not a psutil.Error
            return "tool.exe"

        def ppid(self):
            return 0

        def cmdline(self):
            return ["tool.exe"]

    events = []
    collector = system.ProcessCollector(events.append)
    collector._seen = set()
    monkeypatch.setattr(system.psutil, "Process", Fake)
    monkeypatch.setattr(collector, "_snapshot", lambda: {(1, 1.0), (2, 1.0)})
    collector.poll()
    collector.poll()
    assert [event.data["pid"] for event in events] == [2]  # reported once, never replayed


def test_unreadable_process_cannot_be_stopped(monkeypatch, services):
    store, audit, _, responder, _ = services

    def refuse(_pid):
        raise OSError("Windows refused")

    monkeypatch.setattr("rakshak.response.psutil.Process", refuse)
    with pytest.raises(ActionError):
        responder.propose("stop_process", "1234", "tester")


def test_failing_tray_does_not_block_shutdown():
    class Broken:
        def stop(self):
            raise OSError("no window")

    tray = desktop.Tray(on_quit=lambda: None)
    tray._icon = Broken()
    tray.stop()
