"""Background maintenance scheduler: firewall expiry reaper, retention, optional feed/CVE sync."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

log = logging.getLogger(__name__)


class Scheduler:
    """Runs periodic lightweight jobs cleanly without crashing the host app."""

    def __init__(self) -> None:
        self._tasks: list[tuple[str, float, Callable[[], None], float]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="scheduler", daemon=True)

    def add(self, name: str, interval_seconds: float, fn: Callable[[], None],
            *, run_immediately: bool = False) -> None:
        first_due = 0.0 if run_immediately else time.monotonic() + interval_seconds
        self._tasks.append((name, max(1.0, interval_seconds), fn, first_due))

    def start(self) -> None:
        if self._tasks:
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.wait(1.0):
            now = time.monotonic()
            for idx, (name, interval, fn, due) in enumerate(self._tasks):
                if now >= due:
                    try:
                        fn()
                    except Exception:
                        log.exception("Scheduled job '%s' failed", name)
                    self._tasks[idx] = (name, interval, fn, time.monotonic() + interval)
