"""Windows Service host for the two-process architecture (monitoring survives window close).

Stores data in %ProgramData%\\RAKSHAK protected by NTFS ACLs (SYSTEM + Administrators).
Install/manage from an elevated prompt:
    python -m rakshak.service install
    python -m rakshak.service start
    python -m rakshak.service stop
    python -m rakshak.service remove
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import acl, cve, sandbox
from .api import create_app
from .audit import AuditLog, load_key
from .collectors import (
    EventLogCollector,
    FileCollector,
    NetworkCollector,
    PersistenceCollector,
    ProcessCollector,
)
from .config import Paths
from .detection import Detector
from .engine import Engine
from .jobs import JobQueue
from .models import Event, Kind
from .response import Responder
from .safelist import SafeList
from .scheduler import Scheduler
from .sigma import load_rules
from .storage import Store
from .ueba import BehaviourEngine

SERVICE_NAME = "RAKSHAKService"
SERVICE_DISPLAY = "RAKSHAK Endpoint Security Service"
SERVICE_DESC = "Continuous local threat monitoring, detection and approval-gated response."


def service_data_dir() -> Path:
    override = os.environ.get("RAKSHAK_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "RAKSHAK"
    return Path.home() / ".local" / "share" / "rakshak-service"


def _service_download_dirs() -> list[Path]:
    """Return real user Downloads folders instead of LocalSystem's systemprofile."""
    if sys.platform != "win32":
        dl = Path.home() / "Downloads"
        return [dl] if dl.is_dir() else []
    users_root = Path(os.environ.get("SystemDrive", "C:") + r"\Users")
    skip = {"public", "default", "default user", "all users"}
    found: list[Path] = []
    if users_root.is_dir():
        for entry in sorted(users_root.iterdir()):
            if entry.is_dir() and entry.name.lower() not in skip:
                dl = entry / "Downloads"
                if dl.is_dir():
                    found.append(dl)
    if not found:
        fallback = Path.home() / "Downloads"
        if fallback.is_dir():
            found.append(fallback)
    return found


def _wire_engine_listeners(engine: Engine, jobs: JobQueue, ueba: BehaviourEngine) -> None:
    """Attach auto-download scanning and UEBA baseline learning to the service engine."""
    def scan_downloads(message: dict[str, Any]) -> None:
        data = message.get("data", {})
        if message.get("type") == "event" and data.get("kind") == Kind.FILE_NEW.value \
                and data.get("source") == "Files":
            jobs.submit_download(Path(data["data"]["path"]))

    def ueba_observe(message: dict[str, Any]) -> None:
        if message.get("type") != "event":
            return
        raw = message.get("data", {})
        try:
            ev_kind = Kind(raw["kind"])
        except (KeyError, ValueError):
            return
        ev = Event(ev_kind, raw.get("source", ""), raw.get("summary", ""),
                   raw.get("data") or {}, float(raw.get("ts", 0.0)))
        for finding in ueba.inspect(ev):
            engine.raise_finding(finding, f"UEBA ({ev.source})", ev.summary)

    engine.subscribe(scan_downloads)
    engine.subscribe(ueba_observe)


def run_service_loop(stop_event: threading.Event, *, port: int = 0) -> None:
    import uvicorn

    paths = Paths(service_data_dir()).create()
    acl.restrict_to_admins(paths.root)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        filename=paths.root / "service.log")
    store = Store(paths.database)
    audit = AuditLog(store, load_key(paths.audit_key))
    rules, rule_errors = load_rules(Path(__file__).parent / "rules", paths.sigma_rules)
    safelist = SafeList(store)
    ueba = BehaviourEngine(store)
    engine = Engine(store, Detector(frozenset(), rules, store.ioc_source))
    jobs = JobQueue(store, engine, paths.uploads)
    responder = Responder(store, audit, paths.quarantine, dynamic_safelist=safelist,
                          require_two_person=True)
    responder.subscribe(engine.publish)
    _wire_engine_listeners(engine, jobs, ueba)
    downloads = _service_download_dirs()
    collectors = [
        EventLogCollector(engine.submit),
        ProcessCollector(engine.submit),
        NetworkCollector(engine.submit),
        PersistenceCollector(engine.submit),
        FileCollector(engine.submit, downloads[0] if downloads else paths.uploads,
                      paths.root / "decoy", watch_removable=True),
    ]

    def scheduled_kev_check() -> None:
        settings = store.get("settings", "auto_sync") or {}
        if not settings.get("enabled"):
            return
        entries = cve.kev_entries()
        store.put("feed_status", "cisa_kev", {
            "count": len(entries), "updated_at": time.time(), "source": "service_scheduler",
        })

    scheduler = Scheduler()
    scheduler.add("firewall_ttl_reaper", 30.0, responder.reap_expired)
    scheduler.add("retention_prune", 3600.0, store.prune_old)
    scheduler.add("cve_daily_check", 86400.0, scheduled_kev_check)

    listener = socket.socket()
    listener.bind(("127.0.0.1", port))
    actual_port = listener.getsockname()[1]
    token = secrets.token_urlsafe(32)
    runtime_file = paths.root / "runtime.json"
    runtime_file.write_text(json.dumps({"port": actual_port, "token": token}), encoding="utf-8")
    acl.restrict_to_admins(runtime_file)

    app = create_app(
        token=token, port=actual_port, store=store, engine=engine, audit=audit,
        responder=responder, jobs=jobs, paths=paths, collectors=collectors,
        safelist=safelist, ueba=ueba, rule_errors=rule_errors, require_auth=True,
    )
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, ws_max_size=4096))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)

    engine.start()
    jobs.start()
    scheduler.start()
    for collector in collectors:
        collector.start()
    thread.start()
    audit.record("service", "started", {"port": actual_port, "rule_errors": len(rule_errors)})
    try:
        stop_event.wait()
    finally:
        server.should_exit = True
        scheduler.stop()
        for collector in collectors:
            collector.stop()
        jobs.stop()
        engine.stop()
        sandbox.clean(paths.sandbox)
        runtime_file.unlink(missing_ok=True)
        audit.record("service", "stopped", {})
        store.close()


if sys.platform == "win32":
    import servicemanager  # type: ignore[import-not-found]
    import win32service  # type: ignore[import-not-found]
    import win32serviceutil  # type: ignore[import-not-found]

    class RakshakWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY
        _svc_description_ = SERVICE_DESC

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self._stop_event = threading.Event()

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._stop_event.set()

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            run_service_loop(self._stop_event)


def main() -> None:
    if sys.platform != "win32":
        print("Windows Service mode is only available on Windows.", file=sys.stderr)
        sys.exit(1)
    win32serviceutil.HandleCommandLine(RakshakWindowsService)


if __name__ == "__main__":
    main()
