"""Turn an APK file into plain facts. Parsing only; the content is never executed."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import math
import re
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from androguard.core.apk import APK
from loguru import logger

from . import dex
from .knowledge import APIS, BANK_PACKAGES, LIBRARIES, PACKERS, STRINGS

logger.disable("androguard")

NS = "{http://schemas.android.com/apk/res/android}"
MAX_UNPACKED = 600 * 1024 * 1024
MAX_MEMBERS = 30_000
MAX_MEMBER_SCAN = 40 * 1024 * 1024
MAX_EVIDENCE = 8
MAX_LIST = 100

_URL = re.compile(r"(?:https?|wss?|ftp)://[A-Za-z0-9._~:/?#@!$&'()*+,;=%\-]{4,300}")
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{2,64}@[\w-]{2,}(?:\.[\w-]{2,})+")
_SECRETS = {
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Google API key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "Telegram bot token": re.compile(r"(?<!\d)\d{8,10}:AA[A-Za-z0-9_\-]{33}"),
    "Stripe live key": re.compile(r"sk_live_[0-9A-Za-z]{20,}"),
    "Slack token": re.compile(r"xox[abp]-[0-9A-Za-z\-]{10,}"),
    "Private key": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
}
# Namespaces and documentation links found in ordinary apps.
_NOISE = ("schemas.android.com", "www.w3.org", "apache.org", "xmlpull.org", "xml.org",
          "ns.adobe.com", "json-schema.org", "developer.android.com", "schema.org")
_ARCH = {0x03: "x86", 0x28: "arm", 0x3E: "x86_64", 0xB7: "arm64"}
_COMPRESSED = (b"\x89PNG", b"\xff\xd8\xff", b"PK\x03\x04", b"\x1f\x8b", b"RIFF", b"OggS",
               b"GIF8", b"\x00\x01\x00\x00", b"OTTO", b"wOF", b"ID3")

Progress = Callable[[str], None]


class ApkError(ValueError):
    """The upload is not an APK that can be analysed safely."""


def check_container(path: Path) -> None:
    """Refuse corrupt files and decompression bombs before any parser sees them."""
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
    except (zipfile.BadZipFile, OSError) as error:
        raise ApkError("The file is not a readable APK (ZIP) archive") from error
    if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_UNPACKED:
        raise ApkError("The archive expands to more than the safe limit")
    if not any(m.filename == "AndroidManifest.xml" for m in members):
        raise ApkError("No AndroidManifest.xml: this is not an Android app")


def hashes(path: Path) -> dict[str, Any]:
    digests = {name: hashlib.new(name, usedforsecurity=False) for name in ("md5", "sha1", "sha256")}
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            size += len(chunk)
            for digest in digests.values():
                digest.update(chunk)
    return {"size": size, **{name: d.hexdigest() for name, d in digests.items()}}


def extract(path: Path, progress: Progress = lambda _: None) -> dict[str, Any]:
    """Return every fact the judge needs, as JSON-serialisable values."""
    check_container(path)
    progress("Hashing")
    facts: dict[str, Any] = {"file": hashes(path), "errors": []}
    progress("Reading manifest and certificate")
    try:
        apk = APK(str(path))
        if not apk.is_valid_APK():
            raise ApkError("The Android manifest could not be decoded")
        facts.update(_manifest(apk))
    except ApkError:
        raise
    except Exception as error:  # hostile input can break any parser step
        raise ApkError(f"Could not parse the APK: {type(error).__name__}") from error
    try:
        facts["certificate"] = _certificate(apk)
    except Exception as error:
        facts["certificate"] = {"signed": False, "schemes": [], "signers": []}
        facts["errors"].append(f"Certificate could not be read: {type(error).__name__}")
    _content(path, facts, progress)
    return facts


def _manifest(apk: APK) -> dict[str, Any]:
    root = apk.get_android_manifest_xml()
    app = root.find("application")
    target = int(apk.get_target_sdk_version() or apk.get_min_sdk_version() or 1)
    flag = lambda name: app.get(NS + name) if app is not None else None  # noqa: E731
    components = []
    for node in (app if app is not None else []):
        if node.tag not in ("activity", "activity-alias", "service", "receiver", "provider"):
            continue
        filters = node.findall("intent-filter")
        actions = [a.get(NS + "name", "") for f in filters for a in f.findall("action")]
        links = [f"{d.get(NS + 'scheme')}://{d.get(NS + 'host', '')}"
                 for f in filters for d in f.findall("data") if d.get(NS + "scheme")]
        declared = node.get(NS + "exported")
        exported = declared == "true" if declared is not None else \
            bool(filters) and node.tag != "provider"
        components.append({
            "type": node.tag, "name": node.get(NS + "name", ""), "exported": exported,
            "permission": node.get(NS + "permission") or flag("permission") or "",
            "actions": actions, "links": links,
        })
    try:
        app_name = apk.get_app_name() or ""
    except Exception:  # a broken resource table must not stop the analysis
        app_name = ""
    return {
        "package": apk.get_package() or "", "app_name": str(app_name)[:200],
        "version_name": str(apk.get_androidversion_name() or ""),
        "version_code": str(apk.get_androidversion_code() or ""),
        "min_sdk": int(apk.get_min_sdk_version() or 1), "target_sdk": target,
        "main_activity": apk.get_main_activity() or "",
        "permissions": sorted(set(apk.get_permissions())),
        "components": components,
        "flags": {"debuggable": flag("debuggable") == "true",
                  "allow_backup": flag("allowBackup") != "false",
                  "cleartext": flag("usesCleartextTraffic") == "true"
                  or (flag("usesCleartextTraffic") is None and target < 28),
                  "network_security_config": flag("networkSecurityConfig") is not None,
                  "test_only": flag("testOnly") == "true"},
    }


def _certificate(apk: APK) -> dict[str, Any]:
    schemes = [name for name, present in (("v1", apk.is_signed_v1()), ("v2", apk.is_signed_v2()),
                                          ("v3", apk.is_signed_v3())) if present]
    signers = []
    for cert in apk.get_certificates():
        validity = cert["tbs_certificate"]["validity"]
        start, end = validity["not_before"].native, validity["not_after"].native
        signers.append({
            "subject": cert.subject.human_friendly, "issuer": cert.issuer.human_friendly,
            "sha256": cert.sha256.hex(), "hash_algorithm": cert.hash_algo,
            "key_type": cert.public_key.algorithm, "key_bits": cert.public_key.bit_size,
            "valid_from": start.date().isoformat(), "valid_to": end.date().isoformat(),
            "expired": end < dt.datetime.now(dt.UTC),
            "debug": "Android Debug" in cert.subject.human_friendly,
            "self_signed": cert.subject == cert.issuer,
        })
    return {"signed": bool(schemes), "schemes": schemes, "signers": signers}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values())


class _Collector:
    """Accumulates indicators from many text sources, remembering where each was seen."""

    def __init__(self) -> None:
        self.urls: dict[str, str] = {}
        self.ips: dict[str, str] = {}
        self.emails: dict[str, str] = {}
        self.secrets: dict[tuple[str, str], str] = {}

    def scan(self, text: str, where: str) -> None:
        if "://" in text:
            for url in _URL.findall(text):
                cleaned = url.rstrip(".,;)'")
                host = (urlsplit(cleaned).hostname or "").lower()
                if host and not any(host == n or host.endswith(f".{n}") for n in _NOISE):
                    self.urls.setdefault(cleaned, where)
        if text.count(".") >= 3:
            for candidate in _IP.findall(text):
                try:
                    address = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if address.is_global and not candidate.startswith("0.") \
                        and not candidate.endswith(".0.0"):
                    self.ips.setdefault(candidate, where)
        if "@" in text:
            for email in _EMAIL.findall(text):
                if not email.lower().endswith((".png", ".jpg", ".so")):
                    self.emails.setdefault(email, where)
        for kind, pattern in _SECRETS.items():
            for value in pattern.findall(text):
                # Never store the whole secret in reports.
                self.secrets.setdefault((kind, f"{value[:6]}…{value[-4:]}"), where)

    @staticmethod
    def rows(found: dict[str, str]) -> list[dict[str, str]]:
        return [{"value": v, "where": w} for v, w in list(found.items())[:MAX_LIST]]


def _is_library(caller: str) -> bool:
    return caller.startswith(LIBRARIES)


def _pretty(reference: str) -> str:
    cls, _, method = reference.partition("->")
    return f"{cls.lstrip('L').rstrip(';').replace('/', '.')}.{method}"


def _record(hits: dict[str, Any], capability: str, caller: str, what: str) -> None:
    bucket = hits.setdefault(capability, {"app": [], "library": [], "app_count": 0,
                                          "library_count": 0})
    side = "library" if _is_library(caller) else "app"
    bucket[f"{side}_count"] += 1
    if len(bucket[side]) < MAX_EVIDENCE:
        bucket[side].append(f"{_pretty(caller)} → {what}")


def _scan_dex(name: str, data: bytes, facts: dict[str, Any], found: _Collector) -> None:
    parsed = dex.parse(data)
    code = facts["code"]
    code["classes"] += len(parsed.classes)
    code["methods"] += parsed.method_count
    code["short_names"] += sum(1 for c in parsed.classes if len(c.rsplit("/", 1)[-1]) <= 3)
    code["empty_trust_checks"] += [_pretty(c) for c in parsed.empty_trust_checks][:MAX_EVIDENCE]
    wanted = {f"{cls}->{method}": cap for cap, rules in APIS.items()
              for cls, methods in rules for method in methods}
    whole = {cls: cap for cap, rules in APIS.items() for cls, methods in rules if not methods}
    for callee, callers in parsed.calls.items():
        capability = wanted.get(callee) or whole.get(callee.partition("->")[0])
        if capability:
            for caller in sorted(callers):
                _record(facts["hits"], capability, caller, _pretty(callee))
    for text in parsed.strings:
        users = parsed.string_users.get(text)
        where = _pretty(min(users)) if users else name
        found.scan(text, where)
        for capability, needles in STRINGS.items():
            if users and any(needle in text for needle in needles):
                for caller in sorted(users):
                    _record(facts["hits"], capability, caller, f'"{text[:80]}"')
        if text in BANK_PACKAGES and users and text != facts["package"]:
            facts["bank_references"].add(text)


def _members(path: Path) -> Iterable[tuple[zipfile.ZipInfo, bytes]]:
    total_read = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir() or info.file_size > MAX_MEMBER_SCAN:
                continue
            try:
                with archive.open(info) as stream:
                    data = stream.read(MAX_MEMBER_SCAN + 1)
                if len(data) > MAX_MEMBER_SCAN:
                    continue
                total_read += len(data)
                if total_read > MAX_UNPACKED:
                    raise ApkError("The archive expands to more than the safe limit")
                yield info, data
            except ApkError:
                raise
            except Exception:  # noqa: S112 (corrupt entries are common in malware)  # nosec B112
                continue


def _content(path: Path, facts: dict[str, Any], progress: Progress) -> None:
    facts["code"] = {"dex_files": 0, "classes": 0, "methods": 0, "short_names": 0,
                     "empty_trust_checks": []}
    facts.update(hits={}, native=[], embedded=[], high_entropy=[], packers=[], yara=[],
                 bank_references=set())
    found = _Collector()
    scanner = _yara()
    for info, data in _members(path):
        name = info.filename
        is_code = re.fullmatch(r"classes\d*\.dex", name)
        if is_code:
            progress(f"Analysing code: {name}")
            facts["code"]["dex_files"] += 1
            try:
                _scan_dex(name, data, facts, found)
            except dex.DexError as error:
                facts["errors"].append(f"{name}: {error}")
        elif name.startswith("lib/") and data[:4] == b"\x7fELF" and len(data) > 20:
            progress("Inspecting native libraries")
            strings = re.findall(rb"[ -~]{6,300}", data)
            facts["native"].append({"path": name, "size": len(data),
                                    "arch": _ARCH.get(data[18], str(data[18])),
                                    "jni_exports": sum(s.startswith(b"Java_") for s in strings)})
            for text in strings:
                found.scan(text.decode("ascii"), name)
        elif name.startswith(("assets/", "res/raw/")):
            if data[:4] == b"dex\n" or data[:4] == b"\x7fELF" or (
                    data[:2] == b"PK" and b"classes.dex" in data):
                facts["embedded"].append(name)
            elif len(data) > 8192 and not data.startswith(_COMPRESSED) and entropy(data) > 7.9:
                facts["high_entropy"].append(name)
            elif len(data) < 2_000_000:
                found.scan(data.decode("utf-8", "replace"), name)
        for marker, vendor in PACKERS.items():
            if name.startswith(("lib/", "assets/")) and marker in name \
                    and vendor not in facts["packers"]:
                facts["packers"].append(vendor)
        if scanner and (is_code or name.startswith(("lib/", "assets/"))):
            try:
                for match in scanner.match(data=data, timeout=30):
                    if match.rule not in {m["rule"] for m in facts["yara"]}:
                        facts["yara"].append({"rule": match.rule, "file": name, **match.meta})
            except Exception as error:
                facts["errors"].append(f"YARA skipped {name}: {type(error).__name__}")
    facts["strings"] = {"urls": found.rows(found.urls), "ips": found.rows(found.ips),
                        "emails": found.rows(found.emails),
                        "secrets": [{"kind": k, "value": v, "where": w}
                                    for (k, v), w in list(found.secrets.items())[:MAX_LIST]]}
    facts["bank_references"] = sorted(facts["bank_references"])


def _yara() -> Any:
    try:
        import yara
    except ImportError:
        return None
    source = (Path(__file__).parent / "rules" / "rakshak.yar").read_text(encoding="utf-8")
    return yara.compile(source=source, includes=False)

