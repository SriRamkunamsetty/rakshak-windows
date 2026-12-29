"""Snapshot and diff Windows startup folders, Run keys, Winlogon, IFEO and AppInit_DLLs."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from ..models import Event, Kind
from .base import Collector, Submit

log = logging.getLogger(__name__)

# (hive_name, subkey, view_label)
_RUN_KEYS = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "64"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "64"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "64"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "32"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "32"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "default"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "default"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "default"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "64"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "64"),
)
_WINLOGON_WATCH = {"shell", "userinit", "notify", "appinit_dlls", "loadappinit_dlls"}


def _startup_dirs() -> list[Path]:
    dirs: list[Path] = []
    for base in (os.environ.get("APPDATA"), os.environ.get("ProgramData")):
        if base:
            dirs.append(Path(base) / r"Microsoft\Windows\Start Menu\Programs\Startup")
    return dirs


def read_registry_entries() -> dict[str, str]:
    """Read monitored Windows autorun registry values as a flat {key_path: value} dict."""
    if sys.platform != "win32":
        return {}
    import winreg

    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    views = {
        "64": winreg.KEY_WOW64_64KEY,
        "32": winreg.KEY_WOW64_32KEY,
        "default": 0,
    }
    snapshot: dict[str, str] = {}
    for hive_name, subkey, view_name in _RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive_name], subkey, 0,
                                winreg.KEY_READ | views[view_name]) as key:
                _, count, _ = winreg.QueryInfoKey(key)
                is_winlogon = subkey.endswith(("Winlogon", r"CurrentVersion\Windows"))
                for index in range(count):
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        if is_winlogon and name.lower() not in _WINLOGON_WATCH:
                            continue
                        snapshot[f"{hive_name}[{view_name}]\\{subkey}\\{name}"] = str(value)[:512]
                    except OSError:
                        continue
        except OSError:
            continue
    return snapshot


def read_startup_files(dirs: list[Path] | None = None) -> dict[str, str]:
    """Read startup folder entries as {path: size:mtime_ns}."""
    entries: dict[str, str] = {}
    for folder in (dirs if dirs is not None else _startup_dirs()):
        if not folder.is_dir():
            continue
        try:
            with os.scandir(folder) as it:
                for entry in it:
                    if entry.is_file(follow_symlinks=False):
                        stat = entry.stat(follow_symlinks=False)
                        entries[entry.path] = f"{stat.st_size}:{stat.st_mtime_ns}"
        except OSError:
            continue
    return entries


def diff_snapshots(previous: dict[str, str], current: dict[str, str],
                   kind: Kind, source: str, label: str) -> list[Event]:
    """Pure diff helper used by PersistenceCollector and unit tests."""
    events: list[Event] = []
    for key, value in current.items():
        if key not in previous:
            events.append(Event(
                kind, source, f"New {label}: {key}",
                {"name": key, "value": value, "change": "added"},
            ))
        elif previous[key] != value:
            events.append(Event(
                kind, source, f"Modified {label}: {key}",
                {"name": key, "value": value, "previous": previous[key], "change": "modified"},
            ))
    return events


class PersistenceCollector(Collector):
    name = "Startup & Registry"
    interval = 15.0

    def __init__(self, submit: Submit, startup_dirs: list[Path] | None = None) -> None:
        super().__init__(submit)
        self._startup_dirs = startup_dirs

    def setup(self) -> None:
        if sys.platform != "win32" and not self._startup_dirs:
            raise OSError("Available on Windows only")
        self._reg = read_registry_entries()
        self._startup = read_startup_files(self._startup_dirs)
        self.detail = f"{len(self._reg)} registry, {len(self._startup)} startup items baselined"

    def poll(self) -> None:
        reg_now = read_registry_entries()
        for event in diff_snapshots(self._reg, reg_now, Kind.REGISTRY_CHANGE,
                                    self.name, "registry persistence"):
            self.submit(event)
        self._reg = reg_now

        startup_now = read_startup_files(self._startup_dirs)
        for event in diff_snapshots(self._startup, startup_now, Kind.STARTUP_CHANGE,
                                    self.name, "startup file"):
            self.submit(event)
        self._startup = startup_now
