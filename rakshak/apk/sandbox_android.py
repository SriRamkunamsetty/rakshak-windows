"""Honest Android dynamic analysis wrapper using adb (and optional Frida).

Never simulates dynamic results (B19 invariant): if no emulator/device is connected,
reports status='not_run' with score_delta=0.
"""

from __future__ import annotations

import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any


def adb_path() -> str | None:
    return shutil.which("adb")


def detect_devices() -> list[str]:
    adb = adb_path()
    if not adb:
        return []
    try:
        out = subprocess.run(  # nosec B603
            [adb, "devices"], capture_output=True, text=True, timeout=10, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    devices: list[str] = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    return devices


def status() -> dict[str, Any]:
    adb = adb_path()
    devices = detect_devices() if adb else []
    frida_available = shutil.which("frida") is not None
    return {
        "adb_installed": bool(adb),
        "devices": devices,
        "frida_installed": frida_available,
        "ready": bool(adb and devices),
        "note": (
            f"{len(devices)} Android device(s)/emulator(s) ready."
            if devices else
            "Dynamic analysis not run: install Android Studio Emulator / adb and start an emulator."
        ),
    }


def run_dynamic(apk_path: Path, package: str, *, duration_s: int = 20) -> dict[str, Any]:
    """Install and observe an APK inside a connected disposable Android emulator."""
    info = status()
    if not info["ready"]:
        return {
            "status": "not_run",
            "score_delta": 0,
            "reason": info["note"],
            "events": [],
        }
    adb = str(adb_path())
    serial = info["devices"][0]
    events: list[str] = []
    try:
        subprocess.run([adb, "-s", serial, "logcat", "-c"], timeout=10, check=False)  # nosec B603
        install = subprocess.run(  # nosec B603
            [adb, "-s", serial, "install", "-r", str(apk_path)],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if install.returncode != 0:
            return {
                "status": "failed",
                "score_delta": 0,
                "reason": (install.stderr or install.stdout).strip()[:200] or "Install refused",
                "events": [],
            }
        subprocess.run(  # nosec B603
            [adb, "-s", serial, "shell", "monkey", "-p", package,
             "-c", "android.intent.category.LAUNCHER", "1"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        dump = subprocess.run(  # nosec B603
            [adb, "-s", serial, "logcat", "-d", "-t", "200"],
            capture_output=True, text=True, timeout=max(15, duration_s), check=False,
        )
        events = [line[:240] for line in dump.stdout.splitlines() if package in line][:100]
    except (OSError, subprocess.SubprocessError) as error:
        return {"status": "failed", "score_delta": 0, "reason": str(error)[:200], "events": events}
    finally:
        subprocess.run(  # nosec B603
            [adb, "-s", serial, "uninstall", package],
            capture_output=True, timeout=20, check=False,
        )
    return {
        "status": "completed",
        "device": serial,
        "score_delta": 0,
        "note": "Observed runtime logcat in emulator (package uninstalled afterward). "
                "Human review required.",
        "events": events,
    }
