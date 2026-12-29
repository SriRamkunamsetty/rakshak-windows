"""New processes and new outbound connections, using psutil."""

from __future__ import annotations

import ipaddress

import psutil

from ..models import Event, Kind
from .base import Collector


def _is_loopback(value: str) -> bool:
    """Traffic that never leaves the PC is noise, including this app's own."""
    address = ipaddress.ip_address(value)
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


def _name(pid: int | None) -> str:
    if not pid:
        return "unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError):
        return "unknown"


class ProcessCollector(Collector):
    name = "Processes"
    interval = 1.0

    def setup(self) -> None:
        self._seen = self._snapshot()

    @staticmethod
    def _snapshot() -> set[tuple[int, float]]:
        return {(p.pid, p.info["create_time"] or 0.0)
                for p in psutil.process_iter(["create_time"])}

    def poll(self) -> None:
        current = self._snapshot()
        new, self._seen = current - self._seen, current  # a failure must never replay events
        for pid, _ in new:
            try:
                process = psutil.Process(pid)
                with process.oneshot():
                    name, parent = process.name(), _name(process.ppid())
                    try:
                        command = " ".join(process.cmdline())[:8192]
                    except (psutil.AccessDenied, OSError):
                        command = ""
            except (psutil.Error, OSError):  # Windows can refuse to describe some processes
                continue
            self.submit(Event(Kind.PROCESS_START, self.name, f"{parent} started {name}",
                              {"pid": pid, "name": name, "parent": parent, "cmdline": command}))


class NetworkCollector(Collector):
    name = "Network"
    interval = 2.0

    def setup(self) -> None:
        self._seen = set(self._snapshot())

    @staticmethod
    def _snapshot() -> dict[tuple[str, int, int], None]:
        return {(c.raddr.ip, c.raddr.port, c.pid or 0): None
                for c in psutil.net_connections(kind="inet")
                if c.raddr and c.status == psutil.CONN_ESTABLISHED
                and not _is_loopback(c.raddr.ip)}

    def poll(self) -> None:
        current = set(self._snapshot())
        for ip, port, pid in current - self._seen:
            process = _name(pid)
            self.submit(Event(Kind.NETWORK_CONNECT, self.name, f"{process} connected to {ip}:{port}",
                              {"ip": ip, "port": port, "pid": pid, "process": process}))
        self._seen = current
