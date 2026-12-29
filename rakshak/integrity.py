"""Self-integrity manifest checks and signed update manifest verification (Ed25519)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(root: Path, globs: tuple[str, ...] = ("*.py", "*.yml", "*.yar", "*.json",
                                                         "*.js", "*.css", "*.html")) -> dict[str, str]:
    """Produce a deterministic {relative_posix_path: sha256} integrity manifest."""
    entries: dict[str, str] = {}
    for pattern in globs:
        for path in sorted(root.rglob(pattern)):
            if path.is_file() and "__pycache__" not in path.parts:
                entries[path.relative_to(root).as_posix()] = sha256_file(path)
    return entries


def verify_manifest(root: Path, expected: dict[str, str]) -> dict[str, Any]:
    """Compare files under root against an expected SHA-256 manifest."""
    modified: list[str] = []
    missing: list[str] = []
    for rel, digest in sorted(expected.items()):
        target = (root / rel).resolve()
        if not target.is_relative_to(root.resolve()):
            missing.append(rel)
            continue
        if not target.is_file():
            missing.append(rel)
        elif sha256_file(target) != digest:
            modified.append(rel)
    return {
        "ok": not modified and not missing,
        "checked": len(expected),
        "modified": modified,
        "missing": missing,
    }


def verify_signed_update(manifest_bytes: bytes, signature_b64: str,
                         public_key_bytes: bytes) -> dict[str, Any]:
    """Verify an Ed25519-signed update manifest before any update is trusted."""
    try:
        key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        sig = base64.b64decode(signature_b64, validate=True)
        key.verify(sig, manifest_bytes)
        payload = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(payload, dict) or not payload.get("version") or not payload.get("sha256"):
            raise ValueError("Update manifest is missing version or sha256")
        return payload
    except (InvalidSignature, ValueError, TypeError) as error:
        raise ValueError(f"Update signature verification failed: {error}") from error
