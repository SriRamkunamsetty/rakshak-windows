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
import traceback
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
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            try:
                run_service_loop(self._stop_event)
            except Exception:
                crash = service_data_dir() / "service-crash.log"
                crash.parent.mkdir(parents=True, exist_ok=True)
                crash.write_text(traceback.format_exc(), encoding="utf-8")
                servicemanager.LogErrorMsg(traceback.format_exc())
                raise


def _set_service_pythonpath(repo_root: str) -> None:
    """Ensure LocalSystem passes PYTHONPATH to the service python.exe process."""
    import winreg

    key_path = rf"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Environment", 0, winreg.REG_MULTI_SZ, [f"PYTHONPATH={repo_root}"])


def _install_service(repo_root: str) -> None:
    """Register RAKSHAKService directly against sys.executable (avoids venv pythonservice.exe issues)."""
    if getattr(sys, "frozen", False):
        binary_path = f'"{sys.executable}" --svc-run'
    else:
        binary_path = f'"{sys.executable}" -m rakshak.service --svc-run'
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
    try:
        try:
            existing = win32service.OpenService(scm, SERVICE_NAME, win32service.DELETE)
            try:
                win32service.DeleteService(existing)
            finally:
                win32service.CloseServiceHandle(existing)
        except Exception as error:
            logging.debug("No existing %s to replace: %s", SERVICE_NAME, error)
        svc = win32service.CreateService(
            scm,
            SERVICE_NAME,
            SERVICE_DISPLAY,
            win32service.SERVICE_ALL_ACCESS,
            win32service.SERVICE_WIN32_OWN_PROCESS,
            win32service.SERVICE_DEMAND_START,
            win32service.SERVICE_ERROR_NORMAL,
            binary_path,
            None, 0, None, None, None,
        )
        try:
            win32service.ChangeServiceConfig2(svc, win32service.SERVICE_CONFIG_DESCRIPTION, SERVICE_DESC)
        finally:
            win32service.CloseServiceHandle(svc)
    finally:
        win32service.CloseServiceHandle(scm)
    _set_service_pythonpath(repo_root)
    print(f"Installed service {SERVICE_NAME} -> {binary_path}")


def main() -> None:
    if sys.platform != "win32":
        print("Windows Service mode is only available on Windows.", file=sys.stderr)
        sys.exit(1)
    repo_root = str(Path(__file__).resolve().parents[1])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    cmd = sys.argv[1].lower() if len(sys.argv) >= 2 else ""
    if cmd == "--svc-run":
        try:
            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(RakshakWindowsService)
            servicemanager.StartServiceCtrlDispatcher()
        except Exception:
            crash = service_data_dir() / "service-crash.log"
            crash.parent.mkdir(parents=True, exist_ok=True)
            crash.write_text(traceback.format_exc(), encoding="utf-8")
            raise
        return
    if cmd == "install":
        _install_service(repo_root)
        return
    if cmd == "start":
        win32serviceutil.StartService(SERVICE_NAME)
        print(f"Started service {SERVICE_NAME}")
        return
    if cmd == "stop":
        win32serviceutil.StopService(SERVICE_NAME)
        print(f"Stopped service {SERVICE_NAME}")
        return
    if cmd == "remove":
        win32serviceutil.RemoveService(SERVICE_NAME)
        print(f"Removed service {SERVICE_NAME}")
        return
    win32serviceutil.HandleCommandLine(
        RakshakWindowsService,
        serviceClassString="rakshak.service.RakshakWindowsService",
    )


if __name__ == "__main__":
    main()
