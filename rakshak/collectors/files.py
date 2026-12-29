"""Watch Downloads, removable drives and multi-location ransomware decoy (canary) files."""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import sys
from pathlib import Path
from typing import Any

from ..models import Event, Kind
from .base import Collector, Submit

log = logging.getLogger(__name__)
CANARY_TEXT = b"RAKSHAK decoy file. Do not edit. A change to this file raises an alert.\n"
PARTIAL_SUFFIXES = {".tmp", ".crdownload", ".part"}
MAX_CANARY_BYTES = 1024 * 1024
_DRIVE_REMOVABLE = 2


def list_removable_drives() -> list[Path]:
    """Return mounted removable USB/external drive roots on Windows."""
    if sys.platform != "win32":
        return []
    drives: list[Path] = []
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
        for idx in range(26):
            if bitmask & (1 << idx):
                root = f"{chr(65 + idx)}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == _DRIVE_REMOVABLE:  # type: ignore[attr-defined]
                    path = Path(root)
                    if path.is_dir():
                        drives.append(path)
    except OSError:
        pass
    return drives


class FileCollector(Collector):
    name = "Files"
    interval = 2.0

    def __init__(self, submit: Submit, watch: Path, canary_dir: Path,
                 extra_canary_dirs: tuple[Path, ...] = (),
                 watch_removable: bool = False) -> None:
        super().__init__(submit)
        self._watch = watch
        self._canary_dirs = [canary_dir, *extra_canary_dirs]
        self._canaries = [d / "quarterly-accounts.xlsx" for d in self._canary_dirs]
        self._canary = self._canaries[0]
        self._canary_hash = hashlib.sha256(CANARY_TEXT).hexdigest()
        self._tripped: set[str] = set()
        self._watch_removable = watch_removable
        self._observer: Any = None
        self._watched_roots: dict[str, Any] = {}

    def setup(self) -> None:
        if not self._watch.is_dir():
            raise FileNotFoundError(f"Folder not found: {self._watch}")
        for canary in self._canaries:
            try:
                canary.parent.mkdir(parents=True, exist_ok=True)
                if not canary.exists():  # an altered decoy is evidence; never overwrite it
                    canary.write_bytes(CANARY_TEXT)
            except OSError:
                log.warning("Could not place decoy file at %s", canary)
        self._seen = self._snapshot()
        self._start_watchdog()
        self.detail = self._describe()

    def _describe(self) -> str:
        mode = "watchdog" if self._observer else "polling"
        removable = len(self._watched_roots) - (1 if str(self._watch) in self._watched_roots else 0)
        suffix = f" + {max(0, removable)} removable drive(s)" if self._watch_removable else ""
        return f"Watching {self._watch} ({mode}){suffix}, {len(self._canaries)} decoy(s)"

    def _start_watchdog(self) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            return
        collector = self

        class _Handler(FileSystemEventHandler):
            def on_created(self, event: Any) -> None:
                if not event.is_directory:
                    collector._emit_new(str(event.src_path))

            def on_moved(self, event: Any) -> None:
                if not event.is_directory:
                    collector._emit_new(str(event.dest_path))

        self._handler = _Handler()
        observer = Observer()
        self._watched_roots[str(self._watch)] = observer.schedule(
            self._handler, str(self._watch), recursive=True)
        observer.start()
        self._observer = observer

    def _emit_new(self, path: str) -> None:
        if Path(path).suffix.lower() in PARTIAL_SUFFIXES:
            return
        if any(str(c) == path for c in self._canaries):
            return
        self.submit(Event(Kind.FILE_NEW, self.name, f"New file: {Path(path).name}",
                          {"path": path}))

    def _snapshot(self) -> set[str]:
        with os.scandir(self._watch) as entries:
            return {e.path for e in entries if e.is_file(follow_symlinks=False)}

    def poll(self) -> None:
        if not self._observer:
            current = self._snapshot()
            for path in current - self._seen:
                self._emit_new(path)
            self._seen = current
        if self._watch_removable and self._observer:
            self._sync_removable()
        self._check_canaries()

    def _sync_removable(self) -> None:
        current = {str(d) for d in list_removable_drives()}
        for root in current - set(self._watched_roots):
            try:
                watch = self._observer.schedule(self._handler, root, recursive=True)
                self._watched_roots[root] = watch
                self.detail = self._describe()
            except OSError:
                continue
        for root in set(self._watched_roots) - current - {str(self._watch)}:
            try:
                self._observer.unschedule(self._watched_roots.pop(root))
                self.detail = self._describe()
            except Exception:
                log.debug("Could not unschedule removable drive %s", root)

    def _check_canaries(self) -> None:
        for canary in self._canaries:
            key = str(canary)
            try:
                stat = canary.stat()
                if stat.st_size > MAX_CANARY_BYTES:
                    intact = False
                else:
                    intact = hashlib.sha256(canary.read_bytes()).hexdigest() == self._canary_hash
            except (FileNotFoundError, PermissionError, OSError):
                intact = False
            if not intact and key not in self._tripped:
                self.submit(Event(Kind.FILE_CANARY, self.name, "Decoy file changed",
                                  {"path": key}))
                self._tripped.add(key)
            elif intact and key in self._tripped:
                self._tripped.discard(key)

    def teardown(self) -> None:
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                log.exception("Failed stopping watchdog observer")
            self._observer = None
            self._watched_roots.clear()
