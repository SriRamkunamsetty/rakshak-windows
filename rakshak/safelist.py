"""Dynamic safe list protecting this PC's own IPs, gateways, DNS, paths and critical accounts."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from typing import Any

import psutil

from .storage import Store

VALID_KINDS = ("ip", "cidr", "domain", "hash", "path", "user", "process")
_CACHE_TTL = 60.0
_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def discover_host_ips() -> set[str]:
    """All IPv4/IPv6 addresses assigned to local interfaces."""
    found: set[str] = {"127.0.0.1", "::1"}
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                raw = (addr.address or "").split("%", 1)[0]
                try:
                    found.add(str(ipaddress.ip_address(raw)))
                except ValueError:
                    continue
    except (psutil.Error, OSError):
        pass
    return found


def discover_gateways_and_dns() -> tuple[set[str], set[str]]:
    """Read default gateways and configured DNS servers without using a shell."""
    gateways: set[str] = set()
    dns_servers: set[str] = set()
    if sys.platform != "win32":
        resolv = Path("/etc/resolv.conf")
        if resolv.is_file():
            for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.strip().startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        dns_servers.add(parts[1])
        return gateways, dns_servers
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    try:
        out = subprocess.run(  # nosec B603
            [str(system32 / "route.exe"), "print", "-4"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":  # nosec B104
                if _IP_RE.fullmatch(parts[2]):
                    gateways.add(parts[2])
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        out = subprocess.run(  # nosec B603
            [str(system32 / "ipconfig.exe"), "/all"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
        in_dns = False
        for line in out.splitlines():
            if "DNS Servers" in line:
                in_dns = True
                dns_servers.update(_IP_RE.findall(line.split(":", 1)[-1]))
            elif in_dns:
                if line.startswith(" ") and _IP_RE.search(line) and ":" not in line:
                    dns_servers.update(_IP_RE.findall(line))
                else:
                    in_dns = False
    except (OSError, subprocess.SubprocessError):
        pass
    return gateways, dns_servers


class SafeList:
    """Combines automatically discovered protected infrastructure with user-managed entries."""

    def __init__(self, store: Store, extra_ips: frozenset[str] = frozenset()) -> None:
        self._store = store
        self._extra_ips = extra_ips
        self._last_refresh = 0.0
        self._host_ips: set[str] = set()
        self._gateways: set[str] = set()
        self._dns: set[str] = set()
        self.refresh(force=True)

    def refresh(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_refresh < _CACHE_TTL:
            return
        self._host_ips = discover_host_ips()
        self._gateways, self._dns = discover_gateways_and_dns()
        self._last_refresh = now

    def auto_protected(self) -> dict[str, list[str]]:
        self.refresh()
        return {
            "host_ips": sorted(self._host_ips),
            "gateways": sorted(self._gateways),
            "dns_servers": sorted(self._dns),
            "static_ips": sorted(self._extra_ips),
        }

    def list(self) -> list[dict[str, Any]]:
        with self._store.transaction() as db:
            rows = db.execute(
                "SELECT kind, value, note, created FROM safelist ORDER BY kind, value"
            ).fetchall()
        return [{"kind": k, "value": v, "note": n, "created": c} for k, v, n, c in rows]

    def add(self, kind: str, value: str, note: str = "") -> dict[str, Any]:
        kind = kind.strip().lower()
        value = value.strip()
        if kind not in VALID_KINDS:
            raise ValueError(f"Kind must be one of: {', '.join(VALID_KINDS)}")
        if not value or len(value) > 512:
            raise ValueError("Value must be between 1 and 512 characters")
        if kind == "ip":
            value = str(ipaddress.ip_address(value))
        elif kind == "cidr":
            value = str(ipaddress.ip_network(value, strict=False))
        else:
            value = value.lower()
        created = time.time()
        with self._store.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO safelist(kind, value, note, created) VALUES(?, ?, ?, ?)",
                (kind, value, note[:200], created),
            )
        return {"kind": kind, "value": value, "note": note[:200], "created": created}

    def remove(self, kind: str, value: str) -> None:
        with self._store.transaction() as db:
            db.execute("DELETE FROM safelist WHERE kind = ? AND value = ?",
                       (kind.strip().lower(), value.strip().lower()))

    def protected_ips(self) -> frozenset[str]:
        self.refresh()
        user_ips = {e["value"] for e in self.list() if e["kind"] == "ip"}
        return frozenset(self._host_ips | self._gateways | self._dns | self._extra_ips | user_ips)

    def ip_reason(self, value: str) -> str | None:
        """Return why an IP must never be blocked, or None when it is safe to block."""
        self.refresh()
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return "Not a valid IP address"
        normalized = str(addr)
        if not addr.is_global:
            return "Local, private, loopback and reserved addresses are never blocked"
        if normalized in self._host_ips:
            return "This IP belongs to this computer"
        if normalized in self._gateways:
            return "This IP is your default network gateway"
        if normalized in self._dns:
            return "This IP is one of your configured DNS servers"
        if normalized in self._extra_ips:
            return "This IP is on the built-in safe list"
        for entry in self.list():
            if entry["kind"] == "ip" and entry["value"] == normalized:
                return f"Protected by your safe list ({entry['note'] or 'allowlisted'})"
            if entry["kind"] == "cidr":
                try:
                    if addr in ipaddress.ip_network(entry["value"], strict=False):
                        return f"Protected by safe-list range {entry['value']}"
                except ValueError:
                    continue
        return None

    def is_allowed(self, kind: str, value: str) -> bool:
        low = value.strip().lower()
        return any(e["kind"] == kind and e["value"] == low for e in self.list())
