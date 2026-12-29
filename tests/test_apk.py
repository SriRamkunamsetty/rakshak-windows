"""APK analysis: the reader, the judge, false-alarm guards and hostile input."""

import copy
import io
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
from conftest import SAMPLE_APK

import rakshak
from rakshak import __main__ as app_main
from rakshak.apk import dex, runner
from rakshak.apk.extract import ApkError, extract
from rakshak.apk.judge import judge
from rakshak.apk.runner import analyse, analyse_isolated


@pytest.fixture(scope="module")
def facts():
    return extract(SAMPLE_APK)


def benign(facts):
    """The sample's facts with every suspicious thing removed."""
    clean = copy.deepcopy(facts)
    clean.update(permissions=["android.permission.INTERNET"], components=[], hits={}, yara=[],
                 bank_references=[], packers=[], embedded=[], high_entropy=[], app_name="Notes")
    clean["strings"] = {"urls": [], "ips": [], "emails": [], "secrets": []}
    clean["code"]["empty_trust_checks"] = []
    clean["certificate"] = {"signed": True, "schemes": ["v2"], "signers": []}
    return clean


def test_trojan_behaviour_is_found_with_evidence():
    report = analyse(SAMPLE_APK)
    found = {f["id"] for f in report["threats"]}
    assert {"sms_theft", "overlay", "accessibility", "bank_targets", "brand"} <= found
    assert report["verdict"] == "Likely malicious" and report["threat_score"] == 100
    theft = next(f for f in report["threats"] if f["id"] == "sms_theft")
    assert any("com.rksk.test.Sms.steal" in line for line in theft["evidence"])
    assert "trust_all" in {f["id"] for f in report["weaknesses"]}


def test_secrets_are_masked(facts):
    assert facts["strings"]["secrets"]
    assert all("…" in s["value"] and len(s["value"]) < 20 for s in facts["strings"]["secrets"])


def test_ordinary_app_is_not_called_malware(facts):
    report = judge(benign(facts))
    assert report["threat_score"] == 0 and report["threats"] == []


def test_permission_alone_is_not_theft(facts):
    clean = benign(facts)
    clean["permissions"].append("android.permission.RECEIVE_SMS")
    assert judge(clean)["threat_score"] == 0


def test_overlay_and_usage_permissions_alone_are_not_critical(facts):
    """Regression: Termux declares both and was wrongly reported as suspicious."""
    clean = benign(facts)
    clean["permissions"] += ["android.permission.SYSTEM_ALERT_WINDOW",
                             "android.permission.PACKAGE_USAGE_STATS"]
    assert judge(clean)["threat_score"] == 5


def test_library_code_does_not_count_as_app_behaviour(facts):
    clean = benign(facts)
    clean["hits"] = {"shell": {"app": [], "app_count": 0, "library_count": 3, "library": ["x"]}}
    assert judge(clean)["threats"] == []


def test_known_bad_indicator_wins(facts):
    report = judge(benign(facts), {facts["file"]["sha256"]: "my list"})
    assert report["threat_score"] == 100 and report["confidence"] == "high"


@pytest.mark.parametrize("content", [b"not a zip", b"PK\x03\x04broken"])
def test_garbage_is_refused(tmp_path, content):
    path = tmp_path / "a.apk"
    path.write_bytes(content)
    with pytest.raises(ApkError):
        analyse(path)


def test_zip_without_manifest_is_refused(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "x")
    path = tmp_path / "a.apk"
    path.write_bytes(buffer.getvalue())
    with pytest.raises(ApkError, match="AndroidManifest"):
        analyse(path)


@pytest.mark.parametrize("data", [b"", b"dex\n035\0" + b"\xff" * 200])
def test_malformed_dex_raises_cleanly(data):
    with pytest.raises(dex.DexError):
        dex.parse(data)


def test_isolated_worker_reports_progress_and_result():
    steps = []
    report = analyse_isolated(SAMPLE_APK, {}, steps.append)
    assert report["package"] == "com.rksk.test" and "Hashing" in steps


def _die_without_answering(*_args):
    os._exit(3)


def test_dead_scan_worker_is_noticed_quickly(monkeypatch):
    monkeypatch.setattr(runner, "_child", _die_without_answering)
    started = time.monotonic()
    with pytest.raises(ApkError, match="stopped unexpectedly"):
        runner.analyse_isolated(SAMPLE_APK, {}, timeout=60)
    assert time.monotonic() - started < 30


def test_windowed_app_without_console_can_still_print(monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    rakshak.ensure_streams()
    sys.stderr.write("library start-up message")
    print("ok")


def test_apk_engine_loads_without_a_console():
    """What the packaged scan worker does: no stderr, then import androguard."""
    code = "import sys; sys.stdout = sys.stderr = None; import rakshak.apk.runner"
    result = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).parents[1],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    assert result.returncode == 0


def test_selftest_passes_on_the_malware_like_sample():
    assert app_main.selftest(SAMPLE_APK)
