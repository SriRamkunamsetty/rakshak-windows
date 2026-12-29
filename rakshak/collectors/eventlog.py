"""Subscribe to Windows Security, System and Sysmon Operational event logs (pywin32)."""

from __future__ import annotations

import logging
import sys
import xml.etree.ElementTree as ET  # nosec B405
from pathlib import PureWindowsPath
from typing import Any

from ..models import Event, Kind
from .base import Collector

log = logging.getLogger(__name__)
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_ADMIN_GROUP_SID = "S-1-5-32-544"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
EVENT_KINDS = {
    4625: Kind.LOGON_FAILED,
    4624: Kind.LOGON_SUCCESS,
    4688: Kind.PROCESS_START,
    4698: Kind.TASK_CREATED,
    4720: Kind.USER_CREATED,
    4732: Kind.ADMIN_ADDED,
    1102: Kind.LOG_CLEARED,
    7045: Kind.SERVICE_INSTALLED,
    # Sysmon Operational event IDs
    1: Kind.PROCESS_START,
    3: Kind.NETWORK_CONNECT,
    7: Kind.IMAGE_LOAD,
    10: Kind.PROCESS_ACCESS,
    11: Kind.FILE_NEW,
    12: Kind.REGISTRY_CHANGE,
    13: Kind.REGISTRY_CHANGE,
    14: Kind.REGISTRY_CHANGE,
    22: Kind.DNS_QUERY,
    23: Kind.FILE_DELETE,
}
CHANNELS: dict[str, tuple[int, ...]] = {
    "Security": (4625, 4624, 4688, 4698, 4720, 4732, 1102),
    "System": (7045,),
    SYSMON_CHANNEL: (1, 3, 7, 10, 11, 12, 13, 14, 22, 23),
}


def _parse_sysmon(event_id: int, kind: Kind, data: dict[str, str]) -> Event:
    image = data.get("Image") or data.get("SourceImage", "")
    name = PureWindowsPath(image).name if image else "unknown"
    parent_img = data.get("ParentImage", "")
    parent = PureWindowsPath(parent_img).name if parent_img else "unknown"
    if event_id == 1:
        payload: dict[str, Any] = {
            "pid": int(data["ProcessId"]) if data.get("ProcessId", "").isdigit() else 0,
            "name": name, "image": image, "parent": parent,
            "cmdline": data.get("CommandLine", "")[:8192],
            "user": data.get("User", ""), "hashes": data.get("Hashes", ""),
            "event_id": event_id,
        }
        summary = f"Sysmon: {parent} started {name}"
    elif event_id == 3:
        port_raw = data.get("DestinationPort", "0")
        payload = {
            "ip": data.get("DestinationIp", ""),
            "port": int(port_raw) if port_raw.isdigit() else 0,
            "pid": int(data["ProcessId"]) if data.get("ProcessId", "").isdigit() else 0,
            "process": name, "image": image, "event_id": event_id,
        }
        summary = f"Sysmon: {name} connected to {payload['ip']}:{payload['port']}"
    elif event_id == 22:
        query = data.get("QueryName", "").strip(".").lower()
        payload = {
            "domain": query, "process": name, "image": image,
            "results": data.get("QueryResults", "")[:512], "event_id": event_id,
        }
        summary = f"Sysmon DNS: {name} queried {query}"
    elif event_id in (11, 23):
        target = data.get("TargetFilename", "")
        payload = {"path": target, "process": name, "image": image, "event_id": event_id}
        summary = f"Sysmon {'file' if event_id == 11 else 'delete'}: {name} -> {target}"
    elif event_id in (12, 13, 14):
        target_obj = data.get("TargetObject", "")
        payload = {
            "name": target_obj, "value": data.get("Details", "")[:512],
            "process": name, "event_id": event_id,
        }
        summary = f"Sysmon registry: {name} modified {target_obj}"
    elif event_id == 10:
        target_img = data.get("TargetImage", "")
        payload = {
            "source_image": image, "target_image": target_img, "process": name,
            "granted_access": data.get("GrantedAccess", ""), "event_id": event_id,
        }
        summary = f"Sysmon access: {name} -> {PureWindowsPath(target_img).name}"
    else:  # ID 7 image load
        loaded = data.get("ImageLoaded", "")
        payload = {
            "process": name, "image_loaded": loaded,
            "signed": data.get("Signed", ""), "event_id": event_id,
        }
        summary = f"Sysmon DLL: {name} loaded {PureWindowsPath(loaded).name}"
    return Event(kind, "Sysmon", summary, payload)


def parse_event_xml(xml: str) -> Event | None:
    """Turn one rendered Windows or Sysmon event into an Event, or None if irrelevant."""
    root = ET.fromstring(xml)  # nosec B314
    channel = root.findtext("e:System/e:Channel", "", _NS)
    event_id = int(root.findtext("e:System/e:EventID", "0", _NS))
    kind = EVENT_KINDS.get(event_id)
    if kind is None:
        return None
    data = {d.get("Name", ""): d.text or "" for d in root.iterfind("e:EventData/e:Data", _NS)}
    if channel == SYSMON_CHANNEL:
        return _parse_sysmon(event_id, kind, data)
    if kind is Kind.ADMIN_ADDED and data.get("TargetSid") != _ADMIN_GROUP_SID:
        return None
    # Only network and remote-desktop successes matter for password guessing.
    if kind is Kind.LOGON_SUCCESS and data.get("LogonType") not in {"3", "10"}:
        return None
    if event_id == 4688:
        proc = PureWindowsPath(data.get("NewProcessName", "")).name or "unknown"
        parent = PureWindowsPath(data.get("ParentProcessName", "")).name or "unknown"
        pid_hex = data.get("NewProcessId", "0")
        pid = int(pid_hex, 16) if pid_hex.startswith("0x") else (
            int(pid_hex) if pid_hex.isdigit() else 0)
        return Event(Kind.PROCESS_START, "Event Log", f"Event 4688: {parent} started {proc}", {
            "pid": pid, "name": proc, "parent": parent,
            "cmdline": data.get("CommandLine", "")[:8192],
            "user": data.get("SubjectUserName", ""), "event_id": 4688,
        })
    user = data.get("TargetUserName") or data.get("MemberName") or data.get("SubjectUserName", "")
    ip = data.get("IpAddress", "")
    name = data.get("ServiceName") or data.get("TaskName") or user or "system"
    return Event(kind, "Event Log", f"Event {event_id}: {kind.value.replace('_', ' ')} ({name})",
                 {"user": user, "ip": "" if ip == "-" else ip, "name": name, "event_id": event_id})


class EventLogCollector(Collector):
    name = "Windows Event Log"
    interval = 1.0

    def setup(self) -> None:
        if sys.platform != "win32":
            raise OSError("Available on Windows only")
        import pywintypes  # type: ignore[import-not-found]
        import win32evtlog  # type: ignore[import-not-found]

        self._api = win32evtlog
        self._subscriptions: list[Any] = []
        active: list[str] = []
        missing: list[str] = []
        for channel, ids in CHANNELS.items():
            query = "*[System[(" + " or ".join(f"EventID={i}" for i in ids) + ")]]"
            try:
                self._subscriptions.append(win32evtlog.EvtSubscribe(
                    channel, win32evtlog.EvtSubscribeToFutureEvents,
                    Query=query, Callback=self._on_event))
                active.append("Sysmon" if channel == SYSMON_CHANNEL else channel)
            except pywintypes.error:
                missing.append("Sysmon (not installed or denied)"
                               if channel == SYSMON_CHANNEL else f"{channel} (denied)")
        if not self._subscriptions:
            raise PermissionError("Run as administrator to read the event logs")
        self.detail = f"Active: {', '.join(active)}" + (
            f" · Missing: {', '.join(missing)}" if missing else "")

    def _on_event(self, action: int, _context: object, handle: object) -> None:
        if action != self._api.EvtSubscribeActionDeliver:
            return
        try:
            event = parse_event_xml(self._api.EvtRender(handle, self._api.EvtRenderEventXml))
        except (ET.ParseError, ValueError):
            log.warning("Skipped an unreadable event")
            return
        if event:
            self.submit(event)

    def teardown(self) -> None:
        self._subscriptions.clear()
