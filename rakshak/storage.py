"""Thread-safe SQLite persistence. Every change is written immediately."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .migrations import migrate
from .models import Alert, Event

MAX_EVENTS = 20_000


class Store:
    """One connection guarded by a re-entrant lock."""

    def __init__(self, path: Path) -> None:
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        with self._db:
            migrate(self._db)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._db:
            yield self._db

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def add_event(self, event: Event) -> None:
        with self.transaction() as db:
            cur = db.execute(
                "INSERT INTO events(ts, body) VALUES(?, ?)",
                (event.ts, json.dumps(event.to_dict())),
            )
            db.execute("DELETE FROM events WHERE id <= ?", ((cur.lastrowid or 0) - MAX_EVENTS,))

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self._bodies("SELECT body FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def save_alert(self, alert: Alert) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO alerts(id, last_seen, body) VALUES(?, ?, ?)",
                (alert.id, alert.last_seen, json.dumps(alert.to_dict())),
            )

    def alerts(self, limit: int = 200) -> list[Alert]:
        rows = self._bodies("SELECT body FROM alerts ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [Alert.from_dict(row) for row in rows]

    def alert(self, alert_id: str) -> Alert | None:
        rows = self._bodies("SELECT body FROM alerts WHERE id = ?", (alert_id,))
        return Alert.from_dict(rows[0]) if rows else None

    def save_action(self, action: dict[str, Any]) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO actions(id, created, body) VALUES(?, ?, ?)",
                (action["id"], action["created"], json.dumps(action)),
            )

    def actions(self) -> list[dict[str, Any]]:
        return self._bodies("SELECT body FROM actions ORDER BY created DESC LIMIT 200", ())

    def action(self, action_id: str) -> dict[str, Any] | None:
        rows = self._bodies("SELECT body FROM actions WHERE id = ?", (action_id,))
        return rows[0] if rows else None

    def put(self, kind: str, doc: dict[str, Any]) -> dict[str, Any]:
        """Insert or replace a document that has `id` and `created` keys."""
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO docs(kind, id, created, body) VALUES(?, ?, ?, ?)",
                       (kind, doc["id"], doc["created"], json.dumps(doc)))
        return doc

    def get(self, kind: str, doc_id: str) -> dict[str, Any] | None:
        rows = self._bodies("SELECT body FROM docs WHERE kind = ? AND id = ?", (kind, doc_id))
        return rows[0] if rows else None

    def all(self, kind: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._bodies(
            "SELECT body FROM docs WHERE kind = ? ORDER BY created DESC LIMIT ?", (kind, limit))

    def remove(self, kind: str, doc_id: str) -> None:
        with self.transaction() as db:
            db.execute("DELETE FROM docs WHERE kind = ? AND id = ?", (kind, doc_id))

    def add_iocs(self, values: list[str], source: str) -> None:
        with self.transaction() as db:
            db.executemany("INSERT OR REPLACE INTO iocs(value, source) VALUES(?, ?)",
                           [(value, source) for value in values])

    def replace_iocs_for_source(self, values: list[str], source: str) -> None:
        """Atomically refresh a feed so stale indicators removed upstream stop firing."""
        with self.transaction() as db:
            db.execute("DELETE FROM iocs WHERE source = ?", (source,))
            db.executemany("INSERT OR REPLACE INTO iocs(value, source) VALUES(?, ?)",
                           [(value, source) for value in values])

    def search_iocs(self, query: str, limit: int = 100) -> list[dict[str, str]]:
        term = f"%{query.strip().lower()}%"
        with self._lock:
            rows = self._db.execute(
                "SELECT value, source FROM iocs WHERE value LIKE ? OR source LIKE ? "
                "ORDER BY value LIMIT ?", (term, term, limit)).fetchall()
        return [{"value": v, "source": s} for v, s in rows]

    def ioc_source(self, value: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT source FROM iocs WHERE value = ?", (value,)).fetchone()
        return row[0] if row else None

    def iocs(self) -> dict[str, str]:
        with self._lock:
            return dict(self._db.execute("SELECT value, source FROM iocs"))

    def set_feed_status(self, name: str, *, last_ok: float | None = None,
                        count: int = 0, last_error: str = "") -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO feed_status(name, last_ok, count, last_error) "
                "VALUES(?, COALESCE(?, (SELECT last_ok FROM feed_status WHERE name = ?)), ?, ?)",
                (name, last_ok, name, count, last_error[:300]),
            )

    def feed_statuses(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT name, last_ok, count, last_error FROM feed_status ORDER BY name"
            ).fetchall()
        return [{"name": n, "last_ok": ok, "count": c, "last_error": err}
                for n, ok, c, err in rows]

    def cache_get(self, table: str, key: str, max_age: float) -> Any | None:
        import time

        if table not in ("cve_cache", "ip_cache"):
            raise ValueError("Unsupported cache table")
        col = "ip" if table == "ip_cache" else "key"
        with self._lock:
            row = self._db.execute(
                f"SELECT body, fetched FROM {table} WHERE {col} = ?", (key,)  # nosec B608
            ).fetchone()
        if not row or time.time() - row[1] > max_age:
            return None
        return json.loads(row[0])

    def cache_put(self, table: str, key: str, value: Any) -> None:
        import time

        if table not in ("cve_cache", "ip_cache"):
            raise ValueError("Unsupported cache table")
        col = "ip" if table == "ip_cache" else "key"
        with self.transaction() as db:
            db.execute(
                f"INSERT OR REPLACE INTO {table}({col}, body, fetched) VALUES(?, ?, ?)",  # nosec B608
                (key, json.dumps(value), time.time()),
            )

    def prune_old(self, *, event_days: float = 30.0) -> int:
        import time

        cutoff = time.time() - event_days * 86400
        with self.transaction() as db:
            cur = db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            return cur.rowcount or 0

    def _bodies(self, query: str, args: tuple[Any, ...]) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(row[0]) for row in self._db.execute(query, args)]
