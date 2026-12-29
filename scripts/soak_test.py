"""Soak and latency test harness for RAKSHAK (default short smoke; --hours 72 for release gate)."""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rakshak.config import Paths  # noqa: E402
from rakshak.detection import Detector  # noqa: E402
from rakshak.engine import Engine  # noqa: E402
from rakshak.models import Event, Kind  # noqa: E402
from rakshak.storage import Store  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--hours", type=float, default=0.0)
    parser.add_argument("--rate", type=float, default=50.0, help="events per second")
    args = parser.parse_args()
    duration = args.hours * 3600 if args.hours > 0 else args.seconds

    proc = psutil.Process()
    start_rss = proc.memory_info().rss
    sent = 0
    with tempfile.TemporaryDirectory() as tmp:
        paths = Paths(Path(tmp)).create()
        store = Store(paths.database)
        engine = Engine(store, Detector(lookup=store.ioc_source))
        engine.start()
        deadline = time.monotonic() + duration
        interval = 1.0 / max(1.0, args.rate)
        try:
            while time.monotonic() < deadline:
                engine.submit(Event(
                    Kind.PROCESS_START, "Soak", f"cmd {sent}",
                    {"pid": sent % 5000, "name": "notepad.exe",
                     "parent": "explorer.exe", "cmdline": "notepad.exe doc.txt"},
                ))
                sent += 1
                time.sleep(interval)
            engine.drain()
        finally:
            engine.stop()
            store.close()
    end_rss = proc.memory_info().rss
    delta_mb = (end_rss - start_rss) / (1024 * 1024)
    print(f"Soak done: {sent} events, dropped={engine.dropped}, rss_delta={delta_mb:+.2f} MB")
    return 0 if engine.dropped == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
