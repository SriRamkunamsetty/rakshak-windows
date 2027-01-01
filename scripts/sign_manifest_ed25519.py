"""Free, zero-purchase Ed25519 signing for RAKSHAK release update manifests.

Generates a local Ed25519 keypair under %LOCALAPPDATA%\\RAKSHAK-signing (NEVER inside the repo),
signs a release manifest JSON containing version + SHA-256 of the built exe/installer, and
immediately verifies the signature using rakshak.integrity.verify_signed_update().
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rakshak import integrity  # noqa: E402


def default_key_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    else:
        base = Path.home() / ".local" / "share"
    return base / "RAKSHAK-signing"


def load_or_create_key(key_dir: Path) -> Ed25519PrivateKey:
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "ed25519_private.raw"
    pub_path = key_dir / "ed25519_public.raw"
    if priv_path.exists():
        priv = Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())
    else:
        priv = Ed25519PrivateKey.generate()
        fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(priv.private_bytes_raw())
    pub_path.write_bytes(priv.public_key().public_bytes_raw())
    return priv


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", type=Path, required=True, help="Exe or installer to hash and sign")
    parser.add_argument("--version", default="0.3.0")
    parser.add_argument("--out-dir", type=Path, default=Path("dist/RAKSHAK"))
    parser.add_argument("--key-dir", type=Path, default=default_key_dir())
    args = parser.parse_args()

    if not args.artifact.is_file():
        print(f"Artifact not found: {args.artifact}", file=sys.stderr)
        return 1

    priv = load_or_create_key(args.key_dir)
    pub_bytes = priv.public_key().public_bytes_raw()
    digest = integrity.sha256_file(args.artifact)
    manifest = {
        "version": args.version,
        "artifact": args.artifact.name,
        "size": args.artifact.stat().st_size,
        "sha256": digest,
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(manifest_bytes)).decode("ascii")

    # Verify immediately using the exact runtime verifier
    verified = integrity.verify_signed_update(manifest_bytes, sig_b64, pub_bytes)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    m_path = args.out_dir / "update-manifest.json"
    s_path = args.out_dir / "update-manifest.sig"
    p_path = args.out_dir / "update-public-key.b64"
    m_path.write_bytes(manifest_bytes)
    s_path.write_text(sig_b64, encoding="ascii")
    p_path.write_text(base64.b64encode(pub_bytes).decode("ascii"), encoding="ascii")

    print(json.dumps({
        "ok": True,
        "verified": verified,
        "manifest": str(m_path),
        "signature": str(s_path),
        "public_key": str(p_path),
        "private_key_location": str(args.key_dir / "ed25519_private.raw"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
