"""Versioned SQLite schema migrations for RAKSHAK."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

Migration = Callable[[sqlite3.Connection], None]


def _v1_core_tables(db: sqlite3.Connection) -> None:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, last_seen REAL, body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, created REAL, body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS docs(kind TEXT, id TEXT, created REAL, body TEXT NOT NULL,
      PRIMARY KEY(kind, id));
    CREATE TABLE IF NOT EXISTS iocs(value TEXT PRIMARY KEY, source TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, mac TEXT NOT NULL);
    """)


def _v2_production_tables(db: sqlite3.Connection) -> None:
    db.executescript("""
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);
    CREATE INDEX IF NOT EXISTS idx_actions_created ON actions(created DESC);
    CREATE INDEX IF NOT EXISTS idx_docs_kind_created ON docs(kind, created DESC);
    CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);

    CREATE TABLE IF NOT EXISTS safelist(
      kind TEXT NOT NULL,
      value TEXT NOT NULL,
      note TEXT NOT NULL DEFAULT '',
      created REAL NOT NULL,
      PRIMARY KEY(kind, value)
    );
    CREATE TABLE IF NOT EXISTS ueba_baselines(
      entity TEXT NOT NULL,
      feature TEXT NOT NULL,
      state TEXT NOT NULL,
      updated REAL NOT NULL,
      PRIMARY KEY(entity, feature)
    );
    CREATE TABLE IF NOT EXISTS cve_cache(
      key TEXT PRIMARY KEY,
      body TEXT NOT NULL,
      fetched REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS feed_status(
      name TEXT PRIMARY KEY,
      last_ok REAL,
      count INTEGER NOT NULL DEFAULT 0,
      last_error TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS ip_cache(
      ip TEXT PRIMARY KEY,
      body TEXT NOT NULL,
      fetched REAL NOT NULL
    );
    """)


MIGRATIONS: tuple[tuple[int, Migration], ...] = (
    (1, _v1_core_tables),
    (2, _v2_production_tables),
)


def current_version(db: sqlite3.Connection) -> int:
    db.execute(
        "CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied REAL)"
    )
    row = db.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()
    return int(row[0]) if row else 0


def migrate(db: sqlite3.Connection) -> int:
    """Apply every pending migration atomically and return the resulting version."""
    import time

    ver = current_version(db)
    for target, fn in MIGRATIONS:
        if target > ver:
            fn(db)
            db.execute("INSERT INTO schema_version(version, applied) VALUES(?, ?)",
                       (target, time.time()))
            ver = target
    return ver
