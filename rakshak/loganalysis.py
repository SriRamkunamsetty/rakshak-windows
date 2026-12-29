"""Analysers for imported logs: web, DNS, database, email, cloud, user activity, connections."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import math
import re
import statistics
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import unquote_plus

from .config import MAX_LOG_LINES
from .detection import block_action
from .models import Finding, Severity

Analyser = Callable[[list[str]], "Findings"]

_IP = r"(?:\d{1,3}\.){3}\d{1,3}"
_ACCESS = re.compile(rf'^({_IP}) .*?"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+)[^"]*" (\d{{3}})')
_WEB_ATTACKS = (
    ("sqli", "SQL injection attempt", "T1190",
     re.compile(r"union\s+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+"
                r"|sleep\(\d+\)|information_schema", re.I)),
    ("xss", "Cross-site scripting attempt", "T1190",
     re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("traversal", "Path traversal attempt", "T1083",
     re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini", re.I)),
    ("cmdi", "Command injection attempt", "T1059",
     re.compile(r"[;|`]\s*(cat|wget|curl|whoami|id|powershell)\b|\$\(", re.I)),
    ("jndi", "Log4Shell exploit attempt", "T1190", re.compile(r"\$\{jndi:", re.I)),
)
_SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nuclei", re.I)
_DOMAIN = re.compile(r"\b((?:[A-Za-z0-9_-]{1,63}\.){1,10}[A-Za-z]{2,24})\b")
_SQL = (
    ("db_injection", "SQL injection in database queries", "T1190", Severity.HIGH,
     re.compile(r"union\s+(all\s+)?select|'\s*or\s*'?1'?\s*=\s*'?1", re.I)),
    ("db_destroy", "Destructive database command", "T1485", Severity.HIGH,
     re.compile(r"\b(drop\s+(table|database)|truncate\s+table)\b", re.I)),
    ("db_grant", "Broad database privileges granted", "T1098", Severity.HIGH,
     re.compile(r"\bgrant\s+all\b", re.I)),
    ("db_export", "Data written out of the database", "T1005", Severity.HIGH,
     re.compile(r"into\s+(out|dump)file|\bcopy\s+\w+\s+to\s+'", re.I)),
)
_RISKY_ATTACHMENT = re.compile(r"[\w.-]+\.(?:exe|scr|js|vbs|hta|iso|img|lnk|docm|xlsm|apk)\b", re.I)
_CLOUD = {
    "StopLogging": ("Cloud audit logging stopped", Severity.CRITICAL, "T1562.008"),
    "DeleteTrail": ("Cloud audit trail deleted", Severity.CRITICAL, "T1562.008"),
    "CreateAccessKey": ("New cloud access key", Severity.MEDIUM, "T1098.001"),
    "DeactivateMFADevice": ("MFA device removed", Severity.HIGH, "T1556.006"),
    "DeleteBucket": ("Storage bucket deleted", Severity.HIGH, "T1485"),
}


class Findings:
    """Collects findings, merging repeats of the same rule and entity."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], tuple[Finding, int, str]] = {}

    def add(self, rule: str, title: str, severity: Severity, technique: str, entity: str,
            why: str, step: str, example: str = "") -> None:
        key = (rule, entity)
        if key in self._items:
            finding, count, first = self._items[key]
            self._items[key] = (finding, count + 1, first)
        else:
            action = block_action(entity)
            self._items[key] = (Finding(rule, title, severity, technique, entity[:200], why, step,
                                        action), 1, example[:300])

    def results(self) -> list[tuple[Finding, int, str]]:
        return sorted(self._items.values(), key=lambda item: -item[1])[:200]


def web(lines: list[str]) -> Findings:
    out, missing = Findings(), Counter[str]()
    for line in lines:
        match = _ACCESS.search(line)
        if not match:
            continue
        ip, path, status = match.groups()
        decoded = unquote_plus(unquote_plus(path))
        for rule, title, technique, pattern in _WEB_ATTACKS:
            if pattern.search(decoded):
                succeeded = status.startswith("2")
                out.add(rule, title, Severity.HIGH if succeeded else Severity.MEDIUM, technique, ip,
                        f"Requests from {ip} carry attack patterns"
                        + (" and the server answered with success." if succeeded else "."),
                        "Block the address and check the targeted page.", line)
        if _SCANNERS.search(line):
            out.add("scanner", "Automated attack scanner", Severity.MEDIUM, "T1595.002", ip,
                    f"{ip} identifies itself as a scanning tool.", "Block the address.", line)
        if status == "404":
            missing[ip] += 1
    for ip, count in missing.items():
        if count >= 30:
            out.add("forced_browsing", "Probing for hidden pages", Severity.MEDIUM, "T1595.003", ip,
                    f"{count} requests for pages that do not exist.", "Block the address.")
    return out


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


_MULTI_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "co.jp", "co.nz",
    "co.za", "com.br", "com.cn", "com.sg", "org.sg", "com.mx",
}


def _reg_domain(labels: list[str]) -> str:
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def dns(lines: list[str]) -> Findings:
    out = Findings()
    children: defaultdict[str, set[str]] = defaultdict(set)
    for line in lines:
        for name in _DOMAIN.findall(line):
            labels = name.lower().split(".")
            if len(labels) < 2:
                continue
            parent = _reg_domain(labels)
            parent_depth = len(parent.split("."))
            children[parent].add(name.lower())
            first = labels[0]
            if len(labels) > parent_depth \
                    and (len(first) > 40 or (len(first) > 20 and _entropy(first) > 3.8)):
                out.add("dns_encoded", "Encoded data in DNS names", Severity.HIGH, "T1071.004",
                        parent, "Long random-looking subdomains can smuggle data out.",
                        "Find the device making these queries.", line)
    for parent, names in children.items():
        if len(names) >= 50:
            out.add("dns_volume", "Very many subdomains of one domain", Severity.MEDIUM,
                    "T1048.003", parent, f"{len(names)} different names under {parent}.",
                    "Check whether this service is expected.")
    return out


def database(lines: list[str]) -> Findings:
    out, denied = Findings(), Counter[str]()
    for line in lines:
        user_match = re.search(r"(?:user|account)[=:\s]+'?\"?([\w.@-]+)", line, re.I)
        actor = user_match.group(1) if user_match else "database"
        for rule, title, technique, severity, pattern in _SQL:
            if pattern.search(line):
                out.add(rule, title, severity, technique, actor,
                        "Review who ran this statement.", "Verify it was approved.", line)
        pattern = r"(?:Access denied|authentication failed) for user '?\"?([\w.@-]+)"
        if match := re.search(pattern, line, re.I):
            denied[match.group(1)] += 1
    for user, count in denied.items():
        if count >= 5:
            out.add("db_bruteforce", "Repeated database sign-in failures", Severity.HIGH, "T1110",
                    user, f"{count} failures for {user}.", "Check the source and rotate the password.")
    return out


def email(lines: list[str]) -> Findings:
    out, bulk = Findings(), defaultdict(set)
    for line in lines:
        sender = re.search(r"from[=:]\s*<?([\w.+-]+@[\w.-]+)", line, re.I)
        who = sender.group(1) if sender else "unknown sender"
        if failed := re.findall(r"\b(spf|dkim|dmarc)=(?:fail|softfail)", line, re.I):
            out.add("mail_auth", "Sender failed email authentication", Severity.MEDIUM, "T1566",
                    who, f"Failed checks: {', '.join(failed)}. The sender may be forged.",
                    "Do not click links or open attachments.", line)
        if attachment := _RISKY_ATTACHMENT.search(line):
            out.add("mail_attachment", "Risky attachment type", Severity.HIGH, "T1566.001", who,
                    f"Attachment {attachment.group()} can run code.", "Delete the message.", line)
        if recipient := re.search(r"to[=:]\s*<?([\w.+-]+@[\w.-]+)", line, re.I):
            bulk[who].add(recipient.group(1))
    for who, recipients in bulk.items():
        if len(recipients) >= 20:
            out.add("mail_bulk", "One sender mailing many people", Severity.MEDIUM, "T1566", who,
                    f"{len(recipients)} recipients.", "Check for a phishing campaign.")
    return out


def cloud(lines: list[str]) -> Findings:
    """AWS CloudTrail, as one JSON document or one record per line."""
    out = Findings()
    try:
        parsed = json.loads("\n".join(lines))
        if isinstance(parsed, dict):
            records = parsed.get("Records", [parsed])
        elif isinstance(parsed, list):
            records = parsed
        else:
            records = []
    except json.JSONDecodeError:
        records = []
        for line in lines:
            try:
                parsed_line = json.loads(line)
                if isinstance(parsed_line, dict):
                    records.append(parsed_line)
            except json.JSONDecodeError:
                continue
    if not isinstance(records, list):
        records = []
    for record in records:
        if not isinstance(record, dict):
            continue
        name = str(record.get("eventName", ""))
        identity = record.get("userIdentity") or {}
        user = str(identity.get("userName") or identity.get("type") or "unknown")
        source = str(record.get("sourceIPAddress", "unknown"))
        example = f"{name} by {user} from {source}"
        if name in _CLOUD:
            title, severity, technique = _CLOUD[name]
            out.add(name, title, severity, technique, user, f"{name} from {source}.",
                    "Confirm this change was planned.", example)
        if identity.get("type") == "Root":
            out.add("cloud_root", "Root account used", Severity.HIGH, "T1078.004", source,
                    "The root account should almost never be used.", "Verify and enable MFA.", example)
        extra = record.get("additionalEventData") or {}
        if name == "ConsoleLogin" and extra.get("MFAUsed") == "No":
            out.add("cloud_no_mfa", "Console sign-in without MFA", Severity.MEDIUM, "T1078.004",
                    user, f"Signed in from {source} without a second factor.", "Require MFA.", example)
        blob = json.dumps(record.get("requestParameters") or {})
        if "AllUsers" in blob:
            out.add("cloud_public", "Resource made public", Severity.CRITICAL, "T1530", user,
                    f"{name} grants access to everyone.", "Remove public access.", example)
        if "AdministratorAccess" in blob:
            out.add("cloud_admin", "Administrator policy attached", Severity.HIGH, "T1098", user,
                    f"{name} grants full control.", "Verify this change was approved.", example)
    return out


def _rows(lines: list[str]) -> Iterable[dict[str, str]]:
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        yield {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if k}


def _time(value: str) -> dt.datetime | None:
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone() if parsed.tzinfo else parsed
    except ValueError:
        return None


def users(lines: list[str]) -> Findings:
    """CSV columns: timestamp,user,action,resource,bytes."""
    out, hosts, volume = Findings(), defaultdict(set), Counter[str]()
    for row in _rows(lines):
        user, when = row.get("user", "unknown"), _time(row.get("timestamp", ""))
        action = row.get("action", "").lower()
        if when and when.hour < 5 and ("login" in action or "logon" in action):
            out.add("odd_hours", "Sign-in at unusual hours", Severity.LOW, "T1078", user,
                    "Sign-in between midnight and 5 am.", "Confirm with the user.", str(row))
        if row.get("resource") and ("login" in action or "logon" in action):
            hosts[user].add(row["resource"])
        if row.get("bytes", "").isdigit():
            volume[user] += int(row["bytes"])
    for user, seen in hosts.items():
        if len(seen) >= 5:
            out.add("many_hosts", "One account signing in to many computers", Severity.HIGH,
                    "T1021", user, f"{len(seen)} different computers.", "Check for lateral movement.")
    for user, total in volume.items():
        if total >= 1_000_000_000:
            out.add("bulk_data", "Unusually large data transfer", Severity.HIGH, "T1048", user,
                    f"{total / 1e9:.1f} GB moved.", "Verify what was transferred.")
    return out


def connections(lines: list[str]) -> Findings:
    """CSV columns: timestamp,src,dst. Finds machine-like regular call-backs."""
    out, series = Findings(), defaultdict(list)
    for row in _rows(lines):
        when = _time(row.get("timestamp", ""))
        if when and row.get("dst"):
            series[(row.get("src", "?"), row["dst"])].append(when.timestamp())
    for (src, dst), stamps in series.items():
        if len(stamps) < 6:
            continue
        stamps.sort()
        gaps = [b - a for a, b in zip(stamps, stamps[1:], strict=False)]
        mean = statistics.fmean(gaps)
        if mean >= 5 and statistics.pstdev(gaps) / mean < 0.15:
            out.add("beaconing", "Regular call-back pattern", Severity.HIGH, "T1071.001", dst,
                    f"{src} contacts {dst} every {mean:.0f} seconds ({len(stamps)} times).",
                    "Check the program making these connections.")
    return out


ANALYSERS: dict[str, Analyser] = {"web": web, "dns": dns, "database": database, "email": email,
                                  "cloud": cloud, "users": users, "connections": connections}


def detect_type(text: str) -> str:
    """Best guess from the first lines. 'auth' covers sign-in and command logs."""
    head = text[:5000]
    first = head.split("\n", 1)[0].lower().replace(" ", "")
    if '"eventName"' in head:
        return "cloud"
    if first.startswith("timestamp,src,dst"):
        return "connections"
    if first.startswith("timestamp,user"):
        return "users"
    if _ACCESS.search(head) or re.search(rf'^{_IP} .*?"(GET|POST) ', head, re.M):
        return "web"
    if re.search(r"\b(spf|dkim|dmarc)=", head, re.I):
        return "email"
    if re.search(r"\bquery(\[|:)|\bIN\s+(A|AAAA|TXT)\b", head):
        return "dns"
    if re.search(
            r"\b(select\s+.+?\s+from|insert\s+into|grant\s+all|drop\s+(table|database)"
            r"|truncate\s+table)\b", head, re.I):
        return "database"
    return "auth"


def analyse(text: str, kind: str) -> list[tuple[Finding, int, str]]:
    lines = [line[:8192] for line in text.splitlines()[:MAX_LOG_LINES]]
    return ANALYSERS[kind](lines).results()


def describe(results: list[tuple[Finding, int, str]]) -> list[dict[str, Any]]:
    return [{"title": f.title, "severity": f.severity.value, "entity": f.entity, "why": f.why,
             "count": count} for f, count, _ in results]
