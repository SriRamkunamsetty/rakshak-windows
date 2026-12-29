"""Deterministic detection rules. Each finding states why and what to do next."""

from __future__ import annotations

import ipaddress
import re
import statistics
from collections import OrderedDict, deque
from collections.abc import Callable
from pathlib import PureWindowsPath

from .models import Event, Finding, Kind, Severity
from .sigma import Rule, match

BRUTE_FORCE_ATTEMPTS = 5
BRUTE_FORCE_WINDOW = 60.0
BEACON_SAMPLES = 6
MAX_TRACKED_KEYS = 5_000

_COMMANDS: tuple[tuple[str, re.Pattern[str], str, str, Severity], ...] = tuple(
    (rule, re.compile(pattern, re.IGNORECASE), title, technique, severity)
    for rule, pattern, title, technique, severity in (
        ("shadow_delete", r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete",
         "Backup copies are being deleted", "T1490", Severity.CRITICAL),
        ("encoded_powershell",
         r"(powershell|pwsh)(\.exe)?.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}",
         "Hidden PowerShell command", "T1059.001", Severity.HIGH),
        ("download_exec", r"certutil.*-urlcache|bitsadmin.*/transfer|(iwr|irm|downloadstring).*\|\s*iex",
         "File downloaded by a system tool", "T1105", Severity.HIGH),
        ("credential_dump", r"sekurlsa|comsvcs\.dll.*minidump|procdump.*lsass",
         "Possible password theft from memory", "T1003.001", Severity.CRITICAL),
    )
)
_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_RISKY_SUFFIXES = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".com", ".hta"}
_DOCUMENT_SUFFIXES = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
_SIMPLE_KINDS: dict[Kind, tuple[str, str, Severity, str, str]] = {
    Kind.SERVICE_INSTALLED: ("New Windows service installed", "T1543.003", Severity.MEDIUM,
                             "Services start automatically and are used to persist.",
                             "Confirm that you installed this software."),
    Kind.TASK_CREATED: ("New scheduled task", "T1053.005", Severity.MEDIUM,
                        "Scheduled tasks can restart malware.", "Check who created the task."),
    Kind.USER_CREATED: ("New user account", "T1136.001", Severity.MEDIUM,
                        "An unexpected account can give lasting access.",
                        "Disable the account if nobody requested it."),
    Kind.ADMIN_ADDED: ("Account added to Administrators", "T1098", Severity.HIGH,
                       "Administrators control the whole PC.", "Verify this change was approved."),
    Kind.LOG_CLEARED: ("Security log was cleared", "T1070.001", Severity.CRITICAL,
                       "Attackers clear logs to hide what they did.",
                       "Disconnect from the network and investigate."),
}


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def block_action(ip: str) -> dict[str, str] | None:
    return {"type": "block_ip", "target": ip} if is_public_ip(ip) else None


class Detector:
    """Stateful rule engine. Call `inspect` from a single thread."""

    def __init__(self, blocklist: frozenset[str] = frozenset(), rules: list[Rule] | None = None,
                 lookup: Callable[[str], str | None] = lambda _: None) -> None:
        self._blocklist = blocklist
        self._rules = rules or []
        self._lookup = lookup  # threat intelligence: indicator -> name of the list
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._connections: OrderedDict[str, deque[float]] = OrderedDict()
        self._handlers: dict[Kind, Callable[[Event], list[Finding]]] = {
            Kind.LOGON_FAILED: self._logon_failed,
            Kind.LOGON_SUCCESS: self._logon_success,
            Kind.PROCESS_START: self._process,
            Kind.NETWORK_CONNECT: self._network,
            Kind.FILE_NEW: self._file,
            Kind.FILE_CANARY: self._canary,
            Kind.DNS_QUERY: self._dns_query,
            Kind.REGISTRY_CHANGE: self._persistence,
            Kind.STARTUP_CHANGE: self._persistence,
            Kind.PROCESS_ACCESS: self._process_access,
        }

    @staticmethod
    def _touch(table: OrderedDict[str, deque[float]], key: str, maxlen: int) -> deque[float]:
        """LRU lookup that evicts only the stalest key, never active attackers."""
        bucket = table.get(key)
        if bucket is None:
            bucket = deque(maxlen=maxlen)
            table[key] = bucket
        table.move_to_end(key)
        while len(table) > MAX_TRACKED_KEYS:
            table.popitem(last=False)
        return bucket

    def inspect(self, event: Event) -> list[Finding]:
        sigma_hits = match(self._rules, event)
        handler = self._handlers.get(event.kind)
        if handler:
            return handler(event) + sigma_hits
        if event.kind in _SIMPLE_KINDS:
            title, technique, severity, why, step = _SIMPLE_KINDS[event.kind]
            entity = str(event.data.get("name", "system"))
            return [Finding(event.kind.value, title, severity, technique, entity, why, step),
                    *sigma_hits]
        return sigma_hits

    def _recent_failures(self, key: str, now: float) -> int:
        return sum(1 for ts in self._failures.get(key, ()) if now - ts <= BRUTE_FORCE_WINDOW)

    def _logon_failed(self, event: Event) -> list[Finding]:
        ip = str(event.data.get("ip") or "local")
        self._touch(self._failures, ip, 50).append(event.ts)
        attempts = self._recent_failures(ip, event.ts)
        if attempts < BRUTE_FORCE_ATTEMPTS:
            return []
        return [Finding(
            "brute_force", "Repeated failed sign-ins", Severity.HIGH, "T1110", ip,
            f"{attempts} failed sign-ins from {ip} within one minute.",
            "Block the address if you do not recognise it, and check the account.",
            block_action(ip),
        )]

    def _logon_success(self, event: Event) -> list[Finding]:
        ip = str(event.data.get("ip") or "local")
        if self._recent_failures(ip, event.ts) < BRUTE_FORCE_ATTEMPTS:
            return []
        user = str(event.data.get("user", "unknown"))
        return [Finding(
            "brute_force_success", "Sign-in succeeded after repeated failures", Severity.CRITICAL,
            "T1078", f"{user}@{ip}", "A password was probably guessed.",
            "Reset the password now and block the address.", block_action(ip),
        )]

    def _process(self, event: Event) -> list[Finding]:
        command = str(event.data.get("cmdline", ""))[:8192]
        name = str(event.data.get("name", "")).lower()
        parent = str(event.data.get("parent", "")).lower()
        pid = str(event.data.get("pid", ""))
        action = {"type": "stop_process", "target": pid} if pid else None
        findings = [
            Finding(rule, title, severity, technique, name or "process",
                    f"Command seen: {command[:200]}",
                    "Stop the process if you did not run this.", action)
            for rule, pattern, title, technique, severity in _COMMANDS
            if pattern.search(command)
        ]
        if parent in _OFFICE and name in _SHELLS:
            findings.append(Finding(
                "office_shell", "A document opened a command shell", Severity.HIGH, "T1204.002",
                f"{parent} > {name}", "Office files should not start command tools.",
                "Close the document and stop the process.", action,
            ))
        return findings

    def _network(self, event: Event) -> list[Finding]:
        ip = str(event.data.get("ip", ""))
        process = str(event.data.get("process", "unknown"))
        findings: list[Finding] = []
        listed = "your blocklist" if ip in self._blocklist else self._lookup(ip)
        if listed:
            findings.append(Finding(
                "blocklisted_ip", "Connection to a known bad address", Severity.CRITICAL, "T1071",
                ip, f"{process} connected to {ip}, which is listed in {listed}.",
                "Block the address and check the program.", block_action(ip),
            ))
        if not is_public_ip(ip):
            return findings
        key = f"{process}>{ip}"
        history = self._touch(self._connections, key, BEACON_SAMPLES)
        history.append(event.ts)
        if len(history) == BEACON_SAMPLES:
            stamps = list(history)
            gaps = [b - a for a, b in zip(stamps, stamps[1:], strict=False)]
            mean = statistics.fmean(gaps)
            if mean >= 5 and statistics.pstdev(gaps) / mean < 0.1:
                findings.append(Finding(
                    "beaconing", "Regular call-back pattern", Severity.MEDIUM, "T1071.001", key,
                    f"{process} reconnects to {ip} every {mean:.0f} seconds.",
                    "Check whether this program is expected to phone home.", block_action(ip),
                ))
        return findings

    def _file(self, event: Event) -> list[Finding]:
        path = str(event.data.get("path", ""))
        suffixes = [s.lower() for s in PureWindowsPath(path).suffixes]
        if len(suffixes) >= 2 and suffixes[-1] in _RISKY_SUFFIXES \
                and suffixes[-2] in _DOCUMENT_SUFFIXES:
            return [Finding(
                "double_extension", "File disguised as a document", Severity.HIGH, "T1036.007",
                path, "The name looks like a document but the file runs as a program.",
                "Do not open it. Quarantine the file.",
                {"type": "quarantine", "target": path},
            )]
        return []

    def _canary(self, event: Event) -> list[Finding]:
        path = str(event.data.get("path", ""))
        return [Finding(
            "canary", "Decoy file was changed or removed", Severity.CRITICAL, "T1486", path,
            "Nothing normal touches this file; ransomware may be running.",
            "Disconnect from the network and find the process changing files.",
        )]

    def _dns_query(self, event: Event) -> list[Finding]:
        domain = str(event.data.get("domain", "")).strip(".").lower()
        process = str(event.data.get("process", "unknown"))
        if not domain:
            return []
        # Walk parent domains so a listed apex domain matches subdomains too.
        labels = domain.split(".")
        candidates = [".".join(labels[i:]) for i in range(max(0, len(labels) - 1))]
        for candidate in candidates:
            if listed := self._lookup(candidate):
                return [Finding(
                    "blocklisted_domain", "DNS query for a known bad domain",
                    Severity.HIGH, "T1071.004", domain,
                    f"{process} looked up {domain} (matched {candidate} in {listed}).",
                    "Inspect the process and block its remote address if unexpected.",
                )]
        return []

    def _persistence(self, event: Event) -> list[Finding]:
        name = str(event.data.get("name", "startup"))
        value = str(event.data.get("value", ""))[:200]
        change = str(event.data.get("change", "changed"))
        is_startup = event.kind is Kind.STARTUP_CHANGE
        return [Finding(
            "startup_change" if is_startup else "registry_persistence",
            "New or changed startup item" if is_startup else "Autostart registry entry changed",
            Severity.HIGH if not is_startup else Severity.MEDIUM,
            "T1547.001", name,
            f"Persistence entry was {change}: {value or name}",
            "Confirm that you installed or updated this software.",
            {"type": "quarantine", "target": name} if is_startup and change == "added" else None,
        )]

    def _process_access(self, event: Event) -> list[Finding]:
        target = str(event.data.get("target_image", "")).lower()
        process = str(event.data.get("process", "unknown"))
        if target.endswith("\\lsass.exe"):
            return [Finding(
                "lsass_access", "Process accessed Windows credential memory (LSASS)",
                Severity.CRITICAL, "T1003.001", process,
                f"{process} opened {event.data.get('target_image')} "
                f"(access {event.data.get('granted_access', '?')}).",
                "Stop the process immediately if unexpected and reset passwords.",
            )]
        return []
