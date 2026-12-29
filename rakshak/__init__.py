"""RAKSHAK for Windows: on-device threat detection and guided response."""

import os
import sys

__version__ = "0.3.0"


def ensure_streams() -> None:
    """A windowed Windows app has no console, so sys.stdout and sys.stderr are None.

    Libraries that print while loading (androguard does) would then crash. This runs on
    package import, so it also covers the separate scan process.
    """
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))  # noqa: SIM115


ensure_streams()
