"""Generic YARA rule scanner for dropped files, scripts and archives.

Returns an empty list gracefully when yara-python is unavailable (e.g., Python 3.14 without
a pre-built wheel).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)
_RULES_DIR = Path(__file__).parent / "yara_rules"
_COMPILED: Any = None
_LOADED = False


def available() -> bool:
    try:
        import yara  # noqa: F401
        return True
    except ImportError:
        return False


def _rules() -> Any:
    global _COMPILED, _LOADED
    if _LOADED:
        return _COMPILED
    _LOADED = True
    try:
        import yara
    except ImportError:
        return None
    sources = {
        path.stem: path.read_text(encoding="utf-8")
        for path in sorted(_RULES_DIR.glob("*.yar"))
    } if _RULES_DIR.is_dir() else {}
    if not sources:
        return None
    try:
        _COMPILED = yara.compile(sources=sources, includes=False)
    except Exception as error:
        log.warning("Could not compile generic YARA rules: %s", error)
    return _COMPILED


def scan_bytes(data: bytes) -> list[dict[str, Any]]:
    """Run all compiled generic YARA rules against bytes (up to 40 MB)."""
    rules = _rules()
    if not rules or not data or len(data) > 40 * 1024 * 1024:
        return []
    hits: list[dict[str, Any]] = []
    try:
        for match in rules.match(data=data, timeout=15):
            meta = dict(match.meta)
            hits.append({
                "rule": match.rule,
                "label": str(meta.get("title", match.rule)),
                "points": int(meta.get("points", 25)),
                "meaning": f"YARA signature {match.rule} matched ({meta.get('technique', '-')}).",
                "technique": str(meta.get("technique", "")),
            })
    except Exception as error:
        log.warning("YARA scan failed: %s", error)
    return hits
