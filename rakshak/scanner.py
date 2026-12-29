"""Static checks for uploaded files and log parsing. Files are never executed."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from typing import Any

from .config import MAX_LOG_LINES
from .models import Event, Kind, Severity

MAX_UNPACKED_BYTES = 300 * 1024 * 1024
MAX_MEMBERS = 10_000

# (label, byte marker, points, plain-language meaning)
_INDICATORS: tuple[tuple[str, bytes, int, str], ...] = (
    ("SMS sending", b"sendTextMessage", 15, "Can send text messages."),
    ("SMS reading", b"android.provider.Telephony.SMS_RECEIVED", 20, "Can read one-time codes."),
    ("Accessibility control", b"BIND_ACCESSIBILITY_SERVICE", 25, "Can read and tap the screen."),
    ("Screen overlay", b"SYSTEM_ALERT_WINDOW", 15, "Can draw fake screens over apps."),
    ("Code loading", b"DexClassLoader", 15, "Can load extra code after install."),
    ("Shell commands", b"Ljava/lang/Runtime;", 5, "References the system command interface."),
    ("Bot channel", b"api.telegram.org/bot", 20, "Contains a Telegram bot address."),
    ("Device admin", b"BIND_DEVICE_ADMIN", 15, "Can ask to be a device administrator."),
)

_SSH = re.compile(
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>\S{1,64}) "
    r"from (?P<ip>[0-9a-fA-F.:]{3,45})"
)
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")


def severity_for(score: int) -> Severity:
    """The only mapping from a 0-100 score to severity."""
    if score >= 75:
        return Severity.CRITICAL
    if score >= 50:
        return Severity.HIGH
    return Severity.MEDIUM if score >= 25 else Severity.LOW


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values())


def scan_file(name: str, content: bytes) -> dict[str, Any]:
    """Inspect a file, including ZIP/APK members, within strict size limits."""
    chunks = [content]
    notes: list[str] = []
    if content.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                members = archive.infolist()
                if len(members) > MAX_MEMBERS or \
                        sum(m.file_size for m in members) > MAX_UNPACKED_BYTES:
                    raise ValueError("Archive is too large when unpacked")
                total_read = 0
                for member in members:
                    if member.filename.lower().endswith(
                            (".dex", ".xml", ".js", ".ps1", ".vbs", ".bat", ".hta")) \
                            and not member.flag_bits & 0x1:
                        with archive.open(member) as stream:
                            data = stream.read(MAX_UNPACKED_BYTES - total_read + 1)
                        total_read += len(data)
                        if total_read > MAX_UNPACKED_BYTES:
                            raise ValueError("Archive is too large when unpacked")
                        chunks.append(data)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as error:
            raise ValueError("The archive is damaged or unsupported") from error
    elif content.startswith(b"MZ"):
        notes.append("Windows program. Check its publisher and scan it with Microsoft Defender.")
    findings = []
    for label, marker, points, meaning in _INDICATORS:
        wide = marker.decode().encode("utf-16-le")
        if any(marker in chunk or wide in chunk for chunk in chunks):
            findings.append({"label": label, "points": points, "meaning": meaning})
    from . import yara_scan

    seen_rules = set()
    for chunk in chunks:
        for hit in yara_scan.scan_bytes(chunk):
            if hit["rule"] not in seen_rules:
                seen_rules.add(hit["rule"])
                findings.append({"label": hit["label"], "points": hit["points"],
                                 "meaning": hit["meaning"]})
    score = min(100, sum(f["points"] for f in findings))
    return {
        "name": name,
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "entropy": round(_entropy(content[:1_000_000]), 2),
        "score": score,
        "severity": severity_for(score).value,
        "findings": findings,
        "notes": notes,
        "limitations": "Static indicators only. No findings does not prove a file is safe.",
    }


def parse_log(text: str, source: str) -> list[Event]:
    """Convert SSH sign-in lines and command lines into events. Other lines are ignored."""
    events: list[Event] = []
    for line in text.splitlines()[:MAX_LOG_LINES]:
        line = line.strip()[:4096]
        if not line:
            continue
        extra: dict[str, Any] = {}
        stamp = _ISO.search(line)
        if stamp:
            try:
                extra["ts"] = dt.datetime.fromisoformat(stamp.group().replace(" ", "T")).timestamp()
            except ValueError:
                pass
        match = _SSH.search(line)
        if match:
            kind = Kind.LOGON_FAILED if match["result"] == "Failed" else Kind.LOGON_SUCCESS
            data = {"user": match["user"], "ip": match["ip"]}
        else:
            kind, data = Kind.PROCESS_START, {"cmdline": line, "name": "log line"}
        events.append(Event(kind, source, line[:300], data, **extra))
    return events
