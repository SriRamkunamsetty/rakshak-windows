"""Common polling-thread lifecycle and health reporting."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from ..models import Event

log = logging.getLogger(__name__)
Submit = Callable[[Event], None]


class Collector:
    name = "collector"
    interval = 2.0

    def __init__(self, submit: Submit) -> None:
        self.submit = submit
        self.state = "stopped"
        self.detail = ""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)

    def setup(self) -> None:
        """Prepare baselines. Raise to mark the collector unavailable."""

    def poll(self) -> None:
        """Look for new observations and submit them."""

    def teardown(self) -> None:
        """Release operating-system handles."""

    def status(self) -> dict[str, str]:
        return {"name": self.name, "state": self.state, "detail": self.detail}

    def _run(self) -> None:
        try:
            self.setup()
        except Exception as error:  # report, never crash the application
            self.state, self.detail = "unavailable", str(error)[:200]
            return
        self.state = "running"
        while not self._stop.wait(self.interval):
            try:
                self.poll()
                if self.state == "error":
                    self.detail = ""
                self.state = "running"
            except Exception:
                log.exception("%s failed", self.name)
                self.state, self.detail = "error", "The last check failed; retrying."
        self.teardown()
        self.state = "stopped"
