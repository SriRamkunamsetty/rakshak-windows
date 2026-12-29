"""Filesystem locations and limits."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_LOG_LINES = 100_000


def default_data_dir() -> Path:
    """Per-user writable folder; never next to the program files."""
    override = os.environ.get("RAKSHAK_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "RAKSHAK"
    return Path.home() / ".local" / "share" / "rakshak"


@dataclass(frozen=True)
class Paths:
    """All files the application writes."""

    root: Path

    @property
    def database(self) -> Path:
        return self.root / "rakshak.db"

    @property
    def audit_key(self) -> Path:
        return self.root / "audit.key"

    @property
    def quarantine(self) -> Path:
        return self.root / "quarantine"

    @property
    def uploads(self) -> Path:
        return self.root / "uploads"

    @property
    def sandbox(self) -> Path:
        return self.root / "sandbox"

    @property
    def sigma_rules(self) -> Path:
        return self.root / "sigma"

    def create(self) -> Paths:
        self.quarantine.mkdir(parents=True, exist_ok=True)
        self.sigma_rules.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        return self
