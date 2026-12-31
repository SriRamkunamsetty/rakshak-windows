"""Start the engine, collectors, local API and desktop window."""

from __future__ import annotations

import argparse
import logging
import multiprocessing
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn

from . import acl, cve, sandbox
from .api import create_app
from .apk.extract import ApkError
from .apk.runner import analyse_isolated
from .audit import AuditLog, load_key
from .collectors import (
    EventLogCollector,
    FileCollector,
    NetworkCollector,
    PersistenceCollector,
    ProcessCollector,
)
from .config import Paths, default_data_dir
from .desktop import Tray, claim_single_instance, message_box, webview2_installed
from .detection import Detector
from .engine import Engine
from .jobs import JobQueue
from .models import Kind
from .response import Responder
from .safelist import SafeList
from .scheduler import Scheduler
from .sigma import load_rules
from .storage import Store
from .ueba import BehaviourEngine


def _quit(server: uvicorn.Server, in_browser: bool) -> None:
    server.should_exit = True
    if not in_browser:
        import webview  # type: ignore[import-not-found]

        for window in webview.windows:
            window.destroy()


def selftest(sample: Path) -> bool:
    """Check that the installed program can really analyse an APK. Used by build.ps1."""
    try:
        report = analyse_isolated(sample, {}, timeout=180)
    except (ApkError, OSError) as error:
        logging.error("Self-test failed: %s", error)
        return False
    logging.info("Self-test: %s, threat %s/100", report["verdict"], report["threat_score"])
    return report["threat_score"] >= 70


def main() -> None:
    multiprocessing.freeze_support()  # needed by the packaged exe for scan workers
    parser = argparse.ArgumentParser(prog="rakshak")
    parser.add_argument("--browser", action="store_true", help="open in the default browser")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--selftest", type=Path, help="analyse a test APK and exit")
    parser.add_argument("--require-auth", action="store_true",
                        help="require creating an admin account before access")
    args = parser.parse_args()
    if args.selftest:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                            filename=Paths(default_data_dir()).create().root / "rakshak.log")
        sys.exit(0 if selftest(args.selftest) else 1)
    if not claim_single_instance():
        message_box("RAKSHAK is already running. Look for its shield icon near the clock.")
        return
    if not args.browser and not webview2_installed():
        message_box("RAKSHAK needs the Microsoft Edge WebView2 Runtime.\n\n"
                    "Install it from https://developer.microsoft.com/microsoft-edge/webview2/ "
                    "and open RAKSHAK again.")
        return
    paths = Paths(default_data_dir()).create()
    acl.restrict_to_admins(paths.root, allow_current_user=True)
    # The packaged window has no console, so it logs to a file instead.
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        filename=None if args.browser else paths.root / "rakshak.log")
    blocklist_file = paths.root / "blocklist.txt"
    blocklist = frozenset(blocklist_file.read_text(encoding="utf-8").split()) \
        if blocklist_file.exists() else frozenset()
    store = Store(paths.database)
    audit = AuditLog(store, load_key(paths.audit_key))
    rules, rule_errors = load_rules(Path(__file__).parent / "rules", paths.sigma_rules)
    for err in rule_errors:
        logging.warning("Sigma rule error: %s", err)
    safelist = SafeList(store)
    ueba = BehaviourEngine(store)
    engine = Engine(store, Detector(blocklist, rules, store.ioc_source))
    jobs = JobQueue(store, engine, paths.uploads)
    responder = Responder(store, audit, paths.quarantine, dynamic_safelist=safelist)
    responder.subscribe(engine.publish)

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
        from .models import Event

        ev = Event(ev_kind, raw.get("source", ""), raw.get("summary", ""),
                   raw.get("data") or {}, float(raw.get("ts", 0.0)))
        for finding in ueba.inspect(ev):
            engine.raise_finding(finding, f"UEBA ({ev.source})", ev.summary)

    collectors = [
        EventLogCollector(engine.submit),
        ProcessCollector(engine.submit),
        NetworkCollector(engine.submit),
        FileCollector(engine.submit, Path.home() / "Downloads",
                      Path.home() / "Documents" / "RAKSHAK-decoy",
                      extra_canary_dirs=(Path.home() / "Desktop" / "RAKSHAK-decoy",),
                      watch_removable=True),
        PersistenceCollector(engine.submit),
    ]

    def scheduled_kev_check() -> None:
        settings = store.get("settings", "auto_sync") or {}
        if not settings.get("enabled"):
            return
        entries = cve.kev_entries()
        store.put("feed_status", "cisa_kev", {
            "count": len(entries), "updated_at": time.time(), "source": "scheduler",
        })

    scheduler = Scheduler()
    scheduler.add("firewall_ttl_reaper", 30.0, responder.reap_expired)
    scheduler.add("retention_prune", 3600.0, store.prune_old)
    scheduler.add("cve_daily_check", 86400.0, scheduled_kev_check)

    listener = socket.socket()
    listener.bind(("127.0.0.1", args.port))
    port = listener.getsockname()[1]
    token = secrets.token_urlsafe(32)
    app = create_app(token=token, port=port, store=store, engine=engine, audit=audit,
                     responder=responder, jobs=jobs, paths=paths, collectors=collectors,
                     safelist=safelist, ueba=ueba, rule_errors=rule_errors,
                     require_auth=args.require_auth)
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, ws_max_size=4096))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)

    paused = [False]

    def show_window() -> None:
        if not args.browser:
            import webview  # type: ignore[import-not-found]

            for win in webview.windows:
                win.restore()
                win.show()

    def toggle_pause() -> bool:
        paused[0] = not paused[0]
        return paused[0]

    tray = Tray(on_quit=lambda: _quit(server, args.browser),
                on_show=show_window if not args.browser else None,
                on_toggle_pause=toggle_pause)
    engine.subscribe(scan_downloads)
    engine.subscribe(ueba_observe)
    engine.subscribe(tray.notify)
    engine.start()
    jobs.start()
    scheduler.start()
    tray.start()
    for collector in collectors:
        collector.start()
    thread.start()
    audit.record("system", "started", {"rule_errors": len(rule_errors)})
    url = f"http://127.0.0.1:{port}/#token={token}"
    try:
        if args.browser:
            print(f"RAKSHAK is running. Private link (do not share): {url}")
            webbrowser.open(url)
            thread.join()
        else:
            import webview  # type: ignore[import-not-found]

            webview.settings["ALLOW_DOWNLOADS"] = True  # report exports
            webview.create_window("RAKSHAK", url, width=1280, height=820, min_size=(900, 600))
            webview.start(private_mode=True)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        scheduler.stop()
        for collector in collectors:
            collector.stop()
        jobs.stop()
        tray.stop()
        engine.stop()
        sandbox.clean(paths.sandbox)
        audit.record("system", "stopped", {})
        store.close()


if __name__ == "__main__":
    main()
