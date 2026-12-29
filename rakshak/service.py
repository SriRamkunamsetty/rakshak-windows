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
from pathlib import Path

from . import acl, sandbox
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
    collectors = [
        EventLogCollector(engine.submit),
        ProcessCollector(engine.submit),
        NetworkCollector(engine.submit),
        PersistenceCollector(engine.submit),
        FileCollector(engine.submit, Path.home() / "Downloads",
                      paths.root / "decoy", watch_removable=True),
    ]
    scheduler = Scheduler()
    scheduler.add("firewall_ttl_reaper", 30.0, responder.reap_expired)
    scheduler.add("retention_prune", 3600.0, store.prune_old)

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
