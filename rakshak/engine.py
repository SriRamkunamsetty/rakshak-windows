"""Single worker that turns events into stored, de-duplicated alerts and live messages."""

from __future__ import annotations

import logging
import queue
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from .detection import Detector
from .models import Alert, Event, Finding
from .storage import Store

log = logging.getLogger(__name__)
MERGE_WINDOW = 600.0
MAX_EVIDENCE = 10
MAX_OPEN_CACHE = 5_000
Listener = Callable[[dict[str, Any]], None]


class Engine:
    def __init__(self, store: Store, detector: Detector, queue_size: int = 10_000) -> None:
        self._store = store
        self._detector = detector
        self._queue: queue.Queue[Event | None] = queue.Queue(maxsize=queue_size)
        self._listeners: set[Listener] = set()
        self._guard = threading.Lock()
        self._open: OrderedDict[tuple[str, str, str], str] = OrderedDict()
        self._thread = threading.Thread(target=self._run, name="engine", daemon=True)
        self.dropped = 0
        self._load_open_alerts()

    def _load_open_alerts(self) -> None:
        """Warm the merge cache so restarts do not split active incidents."""
        try:
            for alert in reversed(self._store.alerts(limit=500)):
                if alert.status == "open":
                    key = (alert.rule_id, alert.entity, alert.source)
                    self._open[key] = alert.id
                    self._open.move_to_end(key)
        except Exception:
            log.exception("Could not preload open alerts")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._queue.put(None)
        self._thread.join(timeout=5)

    def submit(self, event: Event) -> None:
        """Never block a collector; count anything that cannot be queued."""
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def ingest(self, events: list[Event]) -> None:
        """Queue an import, waiting for space so that no line is lost."""
        for event in events:
            self._queue.put(event)

    def drain(self) -> None:
        """Wait until queued events are processed."""
        self._queue.join()

    def subscribe(self, listener: Listener) -> Callable[[], None]:
        with self._guard:
            self._listeners.add(listener)

        def unsubscribe() -> None:
            with self._guard:
                self._listeners.discard(listener)

        return unsubscribe

    def publish(self, message: dict[str, Any]) -> None:
        with self._guard:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(message)
            except Exception:
                # One broken or closing subscriber must never block other listeners.
                log.exception("Event listener failed")

    def raise_finding(self, finding: Finding, source: str, evidence: str = "",
                      count: int = 1) -> Alert:
        """Store an alert produced by an analysis rather than a live event."""
        alert = Alert(**asdict(finding), source=source, evidence=[evidence or finding.why],
                      count=count)
        self._store.save_alert(alert)
        self.publish({"type": "alert", "data": alert.to_dict()})
        return alert

    def _run(self) -> None:
        while True:
            event = self._queue.get()
            try:
                if event is None:
                    return
                self._process(event)
            except Exception:  # one bad event must not stop monitoring
                log.exception("Failed to process event")
            finally:
                self._queue.task_done()

    def _process(self, event: Event) -> None:
        self._store.add_event(event)
        self.publish({"type": "event", "data": event.to_dict()})
        for finding in self._detector.inspect(event):
            alert = self._merge(finding, event)
            self._store.save_alert(alert)
            self.publish({"type": "alert", "data": alert.to_dict()})

    def _merge(self, finding: Finding, event: Event) -> Alert:
        # Source is part of the key so test or imported data never merges with live data.
        key = (finding.rule_id, finding.entity, event.source)
        previous = self._store.alert(self._open.get(key, ""))
        if previous and previous.status == "open" \
                and abs(event.ts - previous.last_seen) <= MERGE_WINDOW:
            previous.count += 1
            previous.first_seen = min(previous.first_seen, event.ts)
            previous.last_seen = max(previous.last_seen, event.ts)
            previous.why = finding.why
            previous.action = finding.action
            previous.evidence = [*previous.evidence, event.summary][-MAX_EVIDENCE:]
            self._open.move_to_end(key)
            return previous
        alert = Alert(**asdict(finding), source=event.source, evidence=[event.summary],
                      first_seen=event.ts, last_seen=event.ts)
        self._open[key] = alert.id
        self._open.move_to_end(key)
        while len(self._open) > MAX_OPEN_CACHE:
            self._open.popitem(last=False)
        return alert
