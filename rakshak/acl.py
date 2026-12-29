"""Windows NTFS ACL hardening. Uses explicit argument lists (no shell)."""

from __future__ import annotations

import logging
import os
import subprocess  # nosec B404
import sys
from pathlib import Path

log = logging.getLogger(__name__)


def _icacls_path() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"


def _run_icacls(args: list[str]) -> bool:
    if sys.platform != "win32":
        return False
    exe = _icacls_path()
    if not exe.exists():
        return False
    try:
        result = subprocess.run(  # nosec B603
            [str(exe), *args],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if result.returncode != 0:
            log.warning("icacls failed (%s): %s", result.returncode, result.stderr.strip()[:200])
            return False
        return True
    except (OSError, subprocess.SubprocessError) as error:
        log.warning("Could not run icacls: %s", error)
        return False


def restrict_to_admins(path: Path, *, allow_current_user: bool = False) -> bool:
    """Restrict a file or directory to SYSTEM + Administrators (and optionally current user).

    Returns True when ACLs were applied, False on non-Windows or if the OS refused.
    """
    if sys.platform != "win32":
        try:
            path.chmod(0o700 if path.is_dir() else 0o600)
            return True
        except OSError:
            return False
    grant = "(OI)(CI)F" if path.is_dir() else "F"
    # Well-known SIDs avoid localized account-name issues across Windows languages:
    # *S-1-5-18 = SYSTEM, *S-1-5-32-544 = BUILTIN\Administrators
    args = [str(path), "/inheritance:r", "/grant:r", f"*S-1-5-18:{grant}", f"*S-1-5-32-544:{grant}"]
    if allow_current_user:
        user = os.environ.get("USERNAME", "")
        if user:
            args += [f"{user}:{grant}"]
    return _run_icacls(args)


def lock_quarantine_file(path: Path) -> bool:
    """Prevent normal users and non-admin malware from reading or running a quarantined file."""
    if sys.platform != "win32":
        try:
            path.chmod(0o400)
            return True
        except OSError:
            return False
    # Read/Write/Delete restricted strictly to SYSTEM and Administrators; deny Execute.
    return _run_icacls([
        str(path), "/inheritance:r",
        "/grant:r", "*S-1-5-18:(R,W,D)", "*S-1-5-32-544:(R,W,D)",
        "/deny", "*S-1-1-0:(X)",
    ])


def unlock_quarantine_file(path: Path) -> bool:
    """Reset ACLs before restoring a quarantined file back to its original folder."""
    if sys.platform != "win32":
        try:
            path.chmod(0o600)
            return True
        except OSError:
            return False
    return _run_icacls([str(path), "/reset"])
