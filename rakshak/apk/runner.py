"""Run the analysis in a separate process so hostile input cannot stall or crash the app."""

from __future__ import annotations

import multiprocessing
import time
from collections.abc import Callable
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from .extract import ApkError, extract
from .judge import judge

TIMEOUT_SECONDS = 600
_CHECK_SECONDS = 0.5


def analyse(path: Path, known_bad: dict[str, str] | None = None,
            progress: Callable[[str], None] = lambda _: None) -> dict[str, Any]:
    """Analyse in this process."""
    return judge(extract(path, progress), known_bad)


def _child(pipe: Connection, path: Path) -> None:
    try:
        facts = extract(path, lambda step: pipe.send(("step", step)))
        pipe.send(("done", facts))
    except ApkError as error:
        pipe.send(("error", str(error)))
    except MemoryError:
        pipe.send(("error", "The app is too large to analyse on this computer"))
    except Exception as error:  # report, never hang the parent
        pipe.send(("error", f"Analysis failed: {type(error).__name__}"))


def analyse_isolated(path: Path, known_bad: dict[str, str],
                     progress: Callable[[str], None] = lambda _: None,
                     timeout: float = TIMEOUT_SECONDS) -> dict[str, Any]:
    context = multiprocessing.get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    # Only pass the file path to the worker; match IOCs in the parent to avoid pickling 200k rows.
    worker = context.Process(target=_child, args=(send, path), daemon=True)
    worker.start()
    send.close()
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if not receive.poll(_CHECK_SECONDS):
                # A worker that dies while starting never closes the pipe, so ask the process too.
                if not worker.is_alive() and not receive.poll(0):
                    raise ApkError("The analysis process stopped unexpectedly")
                continue
            kind, value = receive.recv()
            if kind == "step":
                progress(value)
            elif kind == "done":
                return judge(value, known_bad)
            else:
                raise ApkError(value)
        raise ApkError("Analysis took too long and was stopped")
    except EOFError as error:
        raise ApkError("The analysis process stopped unexpectedly") from error
    finally:
        receive.close()
        worker.join(2)
        if worker.is_alive():
            worker.kill()
