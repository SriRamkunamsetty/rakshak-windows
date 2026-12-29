"""What-if attack path model of a network. A simulation: it never raises alerts."""

from __future__ import annotations

from collections import deque
from typing import Any

import psutil

# Ports an intruder commonly uses to move between machines.
MOVEMENT_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 135: "RPC", 139: "NetBIOS",
                  443: "HTTPS", 445: "SMB", 502: "Modbus", 1433: "SQL Server", 3306: "MySQL",
                  3389: "Remote Desktop", 5432: "PostgreSQL", 5985: "WinRM"}
MAX_NODES = 200


def this_pc() -> dict[str, Any]:
    """The real listening ports of this computer, reachable from the network."""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return {"name": "This PC", "ports": [], "critical": True, "error": "Access denied"}
    ports = sorted({c.laddr.port for c in connections
                    if c.status == psutil.CONN_LISTEN and c.laddr
                    and c.laddr.ip not in ("127.0.0.1", "::1")})
    return {"name": "This PC", "ports": ports, "critical": True}


def validate(model: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, set[str]]]:
    nodes = {n["name"]: n for n in model["nodes"][:MAX_NODES]}
    for node in nodes.values():
        bad = [p for p in node.get("ports", []) if not isinstance(p, int) or not 1 <= p <= 65535]
        if bad:
            raise ValueError(f"Invalid port number for {node['name']}: {bad[0]}")
    links: dict[str, set[str]] = {name: set() for name in nodes}
    for a, b in model["links"]:
        if a not in nodes or b not in nodes:
            raise ValueError(f"Link refers to an unknown machine: {a} - {b}")
        links[a].add(b)
        links[b].add(a)
    return nodes, links


def _spread(nodes: dict[str, dict[str, Any]], links: dict[str, set[str]], entry: str,
            blocked_port: int = 0, isolated: str = "") -> dict[str, list[str]]:
    """Breadth-first search: node -> shortest attack path from the entry point."""
    paths = {entry: [entry]}
    queue = deque([entry])
    while queue:
        current = queue.popleft()
        for target in sorted(links[current]):
            open_ports = [p for p in nodes[target].get("ports", [])
                          if p in MOVEMENT_PORTS and p != blocked_port]
            if target not in paths and target != isolated and current != isolated and open_ports:
                via = f"{target} via {MOVEMENT_PORTS[open_ports[0]]} ({open_ports[0]})"
                paths[target] = [*paths[current], via]
                queue.append(target)
    return paths


def simulate(model: dict[str, Any], entry: str) -> dict[str, Any]:
    nodes, links = validate(model)
    if entry not in nodes:
        raise ValueError("Choose an entry point that exists in the model")

    def critical(paths: dict[str, list[str]]) -> int:
        return sum(1 for n in paths if nodes[n].get("critical") and n != entry)

    paths = _spread(nodes, links, entry)
    options = []
    used = {p for n in paths for p in nodes[n].get("ports", []) if p in MOVEMENT_PORTS}
    for port in used:
        after = _spread(nodes, links, entry, blocked_port=port)
        options.append((critical(paths) - critical(after), len(paths) - len(after),
                        f"Block {MOVEMENT_PORTS[port]} (port {port}) between machines"))
    for name in paths:
        if name != entry:
            after = _spread(nodes, links, entry, isolated=name)
            options.append((critical(paths) - critical(after), len(paths) - len(after),
                            f"Isolate {name}"))
    options.sort(key=lambda o: (-o[0], -o[1], o[2]))
    return {
        "entry": entry, "reached": len(paths) - 1, "total": len(nodes) - 1,
        "critical_reached": critical(paths),
        "paths": [{"target": n, "critical": bool(nodes[n].get("critical")), "path": p}
                  for n, p in paths.items() if n != entry],
        "defences": [{"action": a, "critical_saved": c, "machines_saved": m}
                     for c, m, a in options[:5] if m > 0],
    }
