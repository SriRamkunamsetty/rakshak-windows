"""Opt-in HTTPS update checker & verifier using Ed25519-signed manifests (zero external deps).

Never auto-executes updates without explicit signature verification, SHA-256 hash verification,
and backup-first atomic swap with rollback on failure.
"""

from __future__ import annotations

import base64
import shutil
from pathlib import Path
from typing import Any

from .integrity import sha256_file, verify_signed_update
from .net import fetch


def _version_tuple(version: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in version.strip().lstrip("vV").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def is_newer(remote_version: str, current_version: str) -> bool:
    return _version_tuple(remote_version) > _version_tuple(current_version)


def check_update(
    manifest_url: str,
    signature_url: str,
    public_key_b64: str,
    current_version: str,
) -> dict[str, Any]:
    """Fetch & cryptographically verify a remote HTTPS release manifest."""
    pub_bytes = base64.b64decode(public_key_b64.strip(), validate=True)
    manifest_bytes = fetch(manifest_url, timeout=15)
    sig_b64 = fetch(signature_url, timeout=15).decode("ascii").strip()
    verified = verify_signed_update(manifest_bytes, sig_b64, pub_bytes)
    remote = str(verified["version"])
    return {
        "update_available": is_newer(remote, current_version),
        "current_version": current_version,
        "remote_version": remote,
        "sha256": str(verified["sha256"]),
        "artifact": str(verified.get("artifact", "")),
        "manifest": verified,
    }


def apply_verified_swap(target: Path, staged: Path, expected_sha256: str) -> dict[str, Any]:
    """Verify staged file hash, back up current file, and swap atomically with rollback."""
    if not staged.is_file():
        raise FileNotFoundError(f"Staged update file not found: {staged}")
    actual = sha256_file(staged)
    if actual.lower() != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual}")
    backup = target.with_suffix(target.suffix + ".bak")
    had_existing = target.exists()
    if had_existing:
        shutil.copy2(target, backup)
    try:
        shutil.move(str(staged), str(target))
    except Exception:
        if had_existing and backup.exists():
            shutil.copy2(backup, target)
        raise
    return {
        "ok": True,
        "target": str(target),
        "backup": str(backup) if had_existing else "",
        "sha256": actual,
    }


def verify_local_package(artifact: Path, manifest_path: Path, signature_path: Path,
                         public_key_b64: str) -> dict[str, Any]:
    """Offline check: verify Ed25519 manifest signature AND artifact SHA-256 digest."""
    pub_bytes = base64.b64decode(public_key_b64.strip(), validate=True)
    manifest_bytes = manifest_path.read_bytes()
    sig_b64 = signature_path.read_text(encoding="ascii").strip()
    verified = verify_signed_update(manifest_bytes, sig_b64, pub_bytes)
    actual = sha256_file(artifact)
    if actual.lower() != str(verified["sha256"]).lower():
        raise ValueError("Artifact SHA-256 does not match signed manifest")
    return {"ok": True, "version": verified["version"], "sha256": actual, "artifact": artifact.name}
