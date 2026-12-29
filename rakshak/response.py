"""Response actions. Nothing runs without explicit approval of a proposed action."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shutil
import subprocess  # nosec B404
import sys
import threading
import time
from pathlib import Path
from typing import Any

import psutil

from . import acl
from .audit import AuditLog
from .models import new_id
from .safelist import SafeList
from .storage import Store

PROTECTED_PROCESSES = {
    "system", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "smss.exe", "svchost.exe", "explorer.exe", "msmpeng.exe", "systemd", "init",
}
PROTECTED_ACCOUNTS = {"system", "localservice", "networkservice", "defaultaccount",
                      "wdagutilityaccount", "guest"}


class ActionError(Exception):
    """A request that is unsafe or cannot be carried out."""


def validate_ip(value: str, safelist: frozenset[str] = frozenset()) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ActionError("Not a valid IP address") from error
    if not address.is_global or str(address) in safelist:
        raise ActionError("Local, private and safe-listed addresses are never blocked")
    return str(address)


def _netsh(*args: str) -> None:
    if sys.platform != "win32":
        raise ActionError("Firewall actions are available on Windows only")
    netsh = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
    result = subprocess.run(  # nosec B603
        [str(netsh), "advfirewall", "firewall", *args],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if result.returncode != 0:
        raise ActionError("Windows Firewall refused the change. Run RAKSHAK as administrator.")


def _net_user(*args: str) -> None:
    if sys.platform != "win32":
        raise ActionError("Account actions are available on Windows only")
    net_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "net.exe"
    result = subprocess.run(  # nosec B603
        [str(net_exe), "user", *args],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if result.returncode != 0:
        raise ActionError("Windows refused the account change. Run RAKSHAK as administrator.")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


class Responder:
    def __init__(self, store: Store, audit: AuditLog, quarantine_dir: Path,
                 safelist: frozenset[str] = frozenset(),
                 dynamic_safelist: SafeList | None = None,
                 require_two_person: bool = False) -> None:
        self._store = store
        self._audit = audit
        self._quarantine = quarantine_dir
        self._safelist = safelist
        self._dynamic = dynamic_safelist
        self._two_person = require_two_person
        self._lock = threading.Lock()
        self._on_change: list[Any] = []

    def subscribe(self, callback: Any) -> None:
        self._on_change.append(callback)

    def _emit(self, action: dict[str, Any]) -> None:
        for cb in list(self._on_change):
            try:
                cb({"type": "action", "data": action})
            except Exception:
                # One broken UI listener must never abort a response transition.
                _ = action

    def _validate_ip(self, value: str) -> str:
        if self._dynamic:
            reason = self._dynamic.ip_reason(value)
            if reason:
                raise ActionError(reason)
        return validate_ip(value, self._safelist)

    def propose(self, kind: str, target: str, actor: str,
                *, ttl_seconds: int = 0) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        if kind == "block_ip":
            target = self._validate_ip(target)
            if ttl_seconds < 0 or ttl_seconds > 30 * 86400:
                raise ActionError("Expiry must be between 0 (permanent) and 30 days")
        elif kind == "stop_process":
            meta = self._describe_process(target)
        elif kind == "quarantine":
            self._check_file(target)
        elif kind == "disable_account":
            target = self._check_account(target)
        else:
            raise ActionError("Unknown action type")
        action = {
            "id": new_id(), "type": kind, "target": target, "status": "proposed",
            "created": time.time(), "proposed_by": actor, "approved_by": "",
            "ttl_seconds": ttl_seconds if kind == "block_ip" else 0,
            "expires_at": None, "meta": meta,
        }
        self._store.save_action(action)
        self._audit.record(actor, "action_proposed",
                           {"type": kind, "target": target, "ttl": action["ttl_seconds"]})
        self._emit(action)
        return action

    def approve(self, action_id: str, actor: str) -> dict[str, Any]:
        return self._transition(action_id, "proposed", "done", actor, self._execute,
                                check_two_person=self._two_person)

    def reject(self, action_id: str, actor: str) -> dict[str, Any]:
        return self._transition(action_id, "proposed", "rejected", actor, lambda _: None)

    def undo(self, action_id: str, actor: str) -> dict[str, Any]:
        return self._transition(action_id, "done", "undone", actor, self._revert)

    def reap_expired(self) -> int:
        """Undo any temporary firewall blocks whose TTL has elapsed."""
        now = time.time()
        reaped = 0
        for action in self._store.actions():
            expires_at = action.get("expires_at")
            if action["status"] == "done" and action["type"] == "block_ip" \
                    and expires_at and now >= float(expires_at):
                try:
                    self._transition(action["id"], "done", "expired", "system", self._revert)
                    reaped += 1
                except ActionError:
                    continue
        return reaped

    def _transition(self, action_id: str, expected: str, result: str, actor: str,
                    operation: Any, *, check_two_person: bool = False) -> dict[str, Any]:
        with self._lock:  # prevents a double approval running an action twice
            action = self._store.action(action_id)
            if not action or action["status"] != expected:
                raise ActionError(f"Action is not {expected}")
            if check_two_person and action.get("proposed_by") == actor:
                raise ActionError("Two-person approval is enabled: a different approver must approve")
            try:
                operation(action)
            except (OSError, psutil.Error, subprocess.SubprocessError) as error:
                raise ActionError("The system rejected the action") from error
            action["status"] = result
            if result == "done":
                action["approved_by"] = actor
                if action.get("ttl_seconds"):
                    action["expires_at"] = time.time() + int(action["ttl_seconds"])
            self._store.save_action(action)
            self._audit.record(actor, f"action_{result}",
                               {"type": action["type"], "target": action["target"]})
            self._emit(action)
            return action

    def _execute(self, action: dict[str, Any]) -> None:
        kind, target = action["type"], action["target"]
        if kind == "block_ip":
            ip = self._validate_ip(target)
            name = f"name=RAKSHAK-{action['id']}"
            _netsh("add", "rule", name, "dir=out", "action=block", f"remoteip={ip}")
            try:
                _netsh("add", "rule", name, "dir=in", "action=block", f"remoteip={ip}")
            except ActionError:
                _netsh("delete", "rule", name)  # never leave a half-applied block
                raise
        elif kind == "quarantine":
            self._check_file(target)  # the file may have changed since it was proposed
            self._quarantine.mkdir(parents=True, exist_ok=True)
            original = Path(target)
            sha = _sha256(original)
            destination = self._quarantine / f"{action['id']}.quarantine"
            shutil.move(target, destination)
            acl.lock_quarantine_file(destination)
            manifest = self._quarantine / f"{action['id']}.json"
            manifest.write_text(json.dumps({
                "id": action["id"], "original_path": target, "sha256": sha,
                "quarantined_at": time.time(),
            }, indent=2), encoding="utf-8")
            acl.restrict_to_admins(manifest)
            action["meta"] = {"stored": destination.name, "manifest": manifest.name, "sha256": sha}
        elif kind == "disable_account":
            target = self._check_account(target)
            _net_user(target, "/active:no")
        else:
            current = self._describe_process(target)
            if current != action["meta"]:
                raise ActionError("That process has already ended")
            psutil.Process(int(target)).terminate()

    def _revert(self, action: dict[str, Any]) -> None:
        if action["type"] == "block_ip":
            _netsh("delete", "rule", f"name=RAKSHAK-{action['id']}")
        elif action["type"] == "quarantine":
            original = Path(action["target"])
            if original.exists():
                raise ActionError("A file already exists at the original location")
            stored = self._quarantine / action["meta"]["stored"]
            acl.unlock_quarantine_file(stored)
            shutil.move(stored, original)
            manifest_name = action["meta"].get("manifest")
            if manifest_name:
                (self._quarantine / manifest_name).unlink(missing_ok=True)
        elif action["type"] == "disable_account":
            _net_user(action["target"], "/active:yes")
        else:
            raise ActionError("A stopped process cannot be restarted")

    def _check_account(self, target: str) -> str:
        name = target.strip()
        if not name or len(name) > 64 or not all(c.isalnum() or c in "._- " for c in name):
            raise ActionError("Not a valid local Windows account name")
        low = name.lower()
        if low in PROTECTED_ACCOUNTS or low == os.environ.get("USERNAME", "").lower():
            raise ActionError("Protected or currently signed-in account cannot be disabled")
        if self._dynamic and self._dynamic.is_allowed("user", low):
            raise ActionError("This account is protected by your safe list")
        if low == "administrator":
            raise ActionError("Refusing to disable the built-in Administrator account")
        return name

    def _check_file(self, target: str) -> None:
        path = Path(target)
        if path.is_symlink() or not path.is_file():
            raise ActionError("The file no longer exists or is a link")
        roots = [os.environ.get(v) for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)",
                                             "ProgramData")]
        if sys.platform != "win32":
            roots += ["/usr", "/etc", "/bin", "/sbin", "/lib", "/boot"]
        roots.append(str(self._quarantine.parent))
        roots.append(str(Path(__file__).resolve().parent.parent))
        real = path.resolve()
        if any(real.is_relative_to(Path(root).resolve()) for root in roots if root):
            raise ActionError("System and application files are protected")
        if self._dynamic and self._dynamic.is_allowed("path", str(real)):
            raise ActionError("This path is protected by your safe list")

    @staticmethod
    def _describe_process(target: str) -> dict[str, Any]:
        try:
            pid = int(target)
            process = psutil.Process(pid)
            name, started = process.name(), process.create_time()
        except (ValueError, psutil.Error, OSError) as error:
            raise ActionError("That process is not running") from error
        if pid <= 4 or pid == os.getpid() or name.lower() in PROTECTED_PROCESSES:
            raise ActionError("This process is protected")
        return {"name": name, "started": started}
