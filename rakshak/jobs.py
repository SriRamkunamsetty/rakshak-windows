"""Background analysis queue. Every state change is saved, so results survive a restart."""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .apk.extract import ApkError
from .apk.runner import analyse_isolated
from .config import MAX_UPLOAD_BYTES
from .engine import Engine
from .models import Finding, Severity, new_id
from .scanner import scan_file
from .storage import Store

log = logging.getLogger(__name__)
AUTO_SCAN = {".apk", ".exe", ".dll", ".msi", ".zip", ".jar", ".scr", ".js", ".vbs", ".ps1", ".bat", ".hta"}
Analyse = Callable[..., dict[str, Any]]


class JobQueue:
    """One analysis at a time, so a scan never starves live monitoring."""

    def __init__(self, store: Store, engine: Engine, uploads: Path,
                 analyse: Analyse = analyse_isolated) -> None:
        self._store = store
        self._engine = engine
        self._uploads = uploads
        self._analyse = analyse
        self._queue: queue.Queue[tuple[dict[str, Any], Path, bool] | None] = queue.Queue(maxsize=50)
        self._stop = threading.Event()
        self._waiters: set[threading.Thread] = set()
        self._waiters_lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, name="jobs", daemon=True)

    def start(self) -> None:
        for job in self._store.all("job"):
            if job["status"] in ("queued", "running"):  # interrupted by a previous shutdown
                self._update(job, status="failed", step="Interrupted. Scan the file again.")
        self._uploads.mkdir(parents=True, exist_ok=True)
        for leftover in self._uploads.iterdir():
            leftover.unlink(missing_ok=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._waiters_lock:
            waiters = list(self._waiters)
        for t in waiters:
            t.join(timeout=3)
        self._queue.put(None)
        self._thread.join(timeout=5)

    def drain(self) -> None:
        while True:
            with self._waiters_lock:
                waiters = list(self._waiters)
            if not waiters:
                break
            for t in waiters:
                t.join()
        self._queue.join()

    def submit_upload(self, name: str, content: bytes) -> dict[str, Any]:
        path = self._uploads / new_id()
        path.write_bytes(content)
        return self._submit(name, path, temporary=True)

    def submit_download(self, path: Path) -> None:
        if path.suffix.lower() not in AUTO_SCAN or self._queue.full():
            return

        # Wait for the file to finish downloading off the main scan worker so uploads stay snappy.
        def wait_and_queue() -> None:
            current = threading.current_thread()
            try:
                self._wait_until_complete(path, stop_event=self._stop)
                if not self._stop.is_set():
                    self._submit(path.name, path, temporary=False)
            except OSError as error:
                log.warning("Skipped unstable download %s: %s", path.name, error)
            finally:
                with self._waiters_lock:
                    self._waiters.discard(current)

        waiter = threading.Thread(target=wait_and_queue, name="dl-wait", daemon=True)
        with self._waiters_lock:
            self._waiters.add(waiter)
        waiter.start()

    def _submit(self, name: str, path: Path, *, temporary: bool) -> dict[str, Any]:
        job = {"id": new_id(), "created": time.time(), "name": name, "status": "queued",
               "step": "Waiting", "source": "Upload" if temporary else "Downloads",
               "path": "" if temporary else str(path)}
        self._update(job)
        try:
            self._queue.put_nowait((job, path, temporary))
        except queue.Full:
            if temporary:
                path.unlink(missing_ok=True)
            self._update(job, status="failed", step="Too many scans waiting")
        return job

    def _update(self, job: dict[str, Any], **changes: Any) -> None:
        job.update(changes)
        self._store.put("job", job)
        self._engine.publish({"type": "job", "data": {k: job[k] for k in
                                                      ("id", "name", "status", "step")}})

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                self._process(*item)
            except Exception:  # one bad file must not stop later scans
                log.exception("Scan failed")
                if item:
                    self._update(item[0], status="failed", step="Unexpected error. See the log.")
            finally:
                if item and item[2]:
                    item[1].unlink(missing_ok=True)
                self._queue.task_done()

    def _process(self, job: dict[str, Any], path: Path, temporary: bool) -> None:
        self._update(job, status="running", step="Starting")
        try:
            if path.stat().st_size > MAX_UPLOAD_BYTES:
                raise ApkError("File is too large to scan")
            if job["name"].lower().endswith(".apk"):
                report = {"type": "apk", **self._analyse(
                    path, self._store.iocs(), lambda step: self._update(job, step=step))}
                score, sha = report["threat_score"], report["file"]["sha256"]
            else:
                report = {"type": "file", **scan_file(job["name"], path.read_bytes())}
                score, sha = report["score"], report["sha256"]
                if listed := self._store.ioc_source(sha):
                    report.update(score=100, severity="critical")
                    report["notes"] = [*report["notes"], f"Hash is listed in {listed}."]
                    score = 100
        except (ApkError, ValueError, OSError) as error:
            self._update(job, status="failed", step=str(error)[:300])
            return
        self._store.put("report", {"id": job["id"], "created": job["created"], **report})
        self._update(job, status="done", step="Finished", score=score,
                     severity=report["severity"], sha256=sha)
        self._raise_alert(job, report, score)

    def _raise_alert(self, job: dict[str, Any], report: dict[str, Any], score: int) -> None:
        if score < 40:
            return
        severity = Severity.CRITICAL if score >= 70 else Severity.HIGH
        worst = report.get("threats") or report.get("findings") or [{}]
        downloaded = job["path"]
        self._engine.raise_finding(Finding(
            "risky_file", f"Risky file: {job['name']}", severity, "T1204.002",
            downloaded or job["name"],
            report.get("verdict") or f"Indicator score {score}/100.",
            "Do not open or install it.",
            {"type": "quarantine", "target": downloaded} if downloaded else None,
        ), job["source"], str(worst[0].get("title") or worst[0].get("label") or "See the report"))

    @staticmethod
    def _wait_until_complete(path: Path, attempts: int = 60,
                             stop_event: threading.Event | None = None) -> None:
        """Wait for a download or copy to stop growing."""
        previous = -1
        for _ in range(attempts):
            if stop_event and stop_event.is_set():
                return
            size = path.stat().st_size
            if size == previous and size > 0:
                return
            previous = size
            if stop_event:
                if stop_event.wait(1):
                    return
            else:
                time.sleep(1)
        raise OSError("The file kept changing and was not scanned")
