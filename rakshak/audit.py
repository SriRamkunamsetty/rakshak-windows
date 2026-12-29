"""Append-only audit ledger chained with HMAC-SHA256.

Editing or deleting a row in the middle breaks verification. An administrator
who can read the key could rebuild the chain, so export copies for strong proof.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

from .storage import Store

_GENESIS = "0" * 64


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def dpapi(data: bytes, *, protect: bool) -> bytes:
    """Encrypt or decrypt with the current Windows user's DPAPI key."""
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not func(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows data protection failed")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.windll.kernel32.LocalFree(result.data)  # type: ignore[attr-defined]


def load_key(path: Path) -> bytes:
    """Read the ledger key, creating it on first run."""
    windows = sys.platform == "win32"
    if path.exists():
        stored = path.read_bytes()
        return dpapi(stored, protect=False) if windows else stored
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(dpapi(key, protect=True) if windows else key)
    return key


class AuditLog:
    def __init__(self, store: Store, key: bytes) -> None:
        self._store = store
        self._key = key

    def _mac(self, previous: str, body: str) -> str:
        return hmac.new(self._key, f"{previous}\n{body}".encode(), hashlib.sha256).hexdigest()

    def record(self, actor: str, event: str, detail: dict[str, Any]) -> None:
        body = json.dumps(
            {"ts": time.time(), "actor": actor, "event": event, "detail": detail}, sort_keys=True
        )
        with self._store.transaction() as db:
            row = db.execute("SELECT mac FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            mac = self._mac(row[0] if row else _GENESIS, body)
            db.execute("INSERT INTO audit(body, mac) VALUES(?, ?)", (body, mac))

    def entries(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._store.transaction() as db:
            rows = db.execute(
                "SELECT seq, body, mac FROM audit ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{"seq": seq, **json.loads(body), "mac": mac} for seq, body, mac in rows]

    def verify(self) -> tuple[bool, int]:
        """Return (intact, number of rows checked)."""
        previous, expected_seq, checked = _GENESIS, 1, 0
        with self._store.transaction() as db:
            for seq, body, mac in db.execute("SELECT seq, body, mac FROM audit ORDER BY seq"):
                if seq != expected_seq or not hmac.compare_digest(mac, self._mac(previous, body)):
                    return False, checked
                previous, expected_seq, checked = mac, seq + 1, checked + 1
        return True, checked
