"""Windows-only desktop pieces: start-up checks, tray icon and pop-up notifications."""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)
_WEBVIEW2 = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
_ALREADY_EXISTS = 183


def webview2_installed() -> bool:
    """Without it the window library falls back to Internet Explorer, which cannot run this UI."""
    if sys.platform != "win32":
        return True
    import winreg

    for hive, path in ((winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\{_WEBVIEW2}"),
                       (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\{_WEBVIEW2}"),
                       (winreg.HKEY_CURRENT_USER, rf"SOFTWARE\{_WEBVIEW2}")):
        try:
            with winreg.OpenKey(hive, path) as key:
                if winreg.QueryValueEx(key, "pv")[0] not in ("", "0.0.0.0"):  # nosec B104
                    return True
        except OSError:
            continue
    return False


def claim_single_instance(name: str = "RAKSHAK-single-instance") -> bool:
    """False when another copy is already running in this Windows session."""
    if sys.platform != "win32":
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW(None, False, f"Local\\{name}")  # held until the process ends
    return ctypes.get_last_error() != _ALREADY_EXISTS


def message_box(text: str) -> None:
    """Tell the user why the app is not opening; the packaged app has no console."""
    if sys.platform == "win32":
        ctypes.windll.user32.MessageBoxW(None, text, "RAKSHAK", 0x30)
    else:
        log.warning(text)


class Tray:
    def __init__(self, on_quit: Callable[[], None],
                 on_show: Callable[[], None] | None = None,
                 on_toggle_pause: Callable[[], bool] | None = None) -> None:
        self._on_quit = on_quit
        self._on_show = on_show
        self._on_toggle_pause = on_toggle_pause
        self._paused = False
        self._icon: Any = None

    def start(self) -> None:
        if sys.platform != "win32":
            return
        try:
            import pystray
            from PIL import Image, ImageDraw

            image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            draw.rounded_rectangle((2, 2, 62, 62), radius=14, fill="#1e1b4b", outline="#6366f1", width=2)
            draw.polygon([(32, 9), (51, 16), (48, 39), (32, 54), (16, 39), (13, 16)], fill="#4f46e5")
            draw.polygon([(32, 9), (32, 54), (16, 39), (13, 16)], fill="#06b6d4")
            draw.line([(23, 32), (30, 39), (42, 24)], fill="#ffffff", width=5)
            items = []
            if self._on_show:
                items.append(pystray.MenuItem("Open RAKSHAK", lambda *_: self._on_show(),
                                              default=True))
            if self._on_toggle_pause:
                def toggle(*_: Any) -> None:
                    self._paused = bool(self._on_toggle_pause and self._on_toggle_pause())

                items.append(pystray.MenuItem(
                    lambda _: "Resume alerts" if self._paused else "Pause alerts", toggle))
            items.append(pystray.MenuItem("Quit RAKSHAK", lambda *_: self._on_quit()))
            menu = pystray.Menu(*items)
            self._icon = pystray.Icon("RAKSHAK", image, "RAKSHAK is monitoring", menu)
            threading.Thread(target=self._icon.run, name="tray", daemon=True).start()
        except Exception:  # notifications are a convenience; monitoring must go on
            log.exception("Tray icon could not start")

    def notify(self, message: dict[str, Any]) -> None:
        """Engine listener: pop up for new high and critical alerts."""
        data = message.get("data", {})
        if not self._paused and self._icon and message.get("type") == "alert" \
                and data.get("count") == 1 and data.get("severity") in ("high", "critical"):
            try:
                self._icon.notify(data["why"][:200], f"RAKSHAK: {data['title']}"[:60])
            except Exception:
                log.exception("Notification failed")

    def stop(self) -> None:
        if self._icon:
            try:
                self._icon.stop()
            except Exception:  # must not block the rest of shutdown
                log.exception("Tray icon could not stop")
