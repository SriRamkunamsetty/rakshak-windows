"""Standalone FastAPI central Fleet View server backed by SQLite WAL.

Run optionally on a trusted LAN/mTLS collector host:
    RAKSHAK_FLEET_ADMIN_TOKEN=<secret> uvicorn rakshak_fleet.server:create_app --factory
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

STALE_AFTER_SECONDS = 300.0


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class EnrollRequest(BaseModel):
    host_id: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    hostname: str = Field(min_length=1, max_length=120)
    os_version: str = Field(default="Windows", max_length=120)


class HeartbeatRequest(BaseModel):
    version: str = Field(default="0.3.0", max_length=32)
    os_version: str = Field(default="", max_length=120)
    open_alerts: int = Field(default=0, ge=0, le=1_000_000)
    critical_alerts: int = Field(default=0, ge=0, le=1_000_000)
    high_alerts: int = Field(default=0, ge=0, le=1_000_000)
    cve_matches: int = Field(default=0, ge=0, le=100_000)
    collectors_running: int = Field(default=0, ge=0, le=50)
    collectors_total: int = Field(default=5, ge=0, le=50)


class AlertSummary(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    severity: str = Field(pattern=r"^(low|medium|high|critical)$")
    technique: str = Field(default="", max_length=32)
    entity: str = Field(default="", max_length=200)
    source: str = Field(default="", max_length=80)
    ts: float = Field(default_factory=time.time)


class ProposalRequest(BaseModel):
    host_id: str = Field(min_length=2, max_length=64)
    action_type: str = Field(pattern=r"^(block_ip|quarantine|stop_process|disable_account)$")
    target: str = Field(min_length=1, max_length=300)
    reason: str = Field(default="", max_length=400)


class FleetStore:
    """Thread-safe SQLite WAL store for enrolled hosts, forwarded alert summaries & proposals."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS hosts (
                host_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os_version TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                enrolled_at REAL NOT NULL,
                last_seen REAL,
                state_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS fleet_alerts (
                pk INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                body_json TEXT NOT NULL,
                received_at REAL NOT NULL,
                UNIQUE(host_id, alert_id)
            );
            CREATE TABLE IF NOT EXISTS proposals (
                id TEXT PRIMARY KEY,
                host_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_local_approval',
                created_at REAL NOT NULL
            );
            """
        )
        self._db.commit()

    @contextmanager
    def tx(self):
        with self._lock:
            try:
                yield self._db
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._db.close()


def create_app(db_path: Path | None = None, admin_token: str | None = None) -> FastAPI:
    token = admin_token or os.environ.get("RAKSHAK_FLEET_ADMIN_TOKEN") or secrets.token_urlsafe(32)
    store = FleetStore(db_path or Path(os.environ.get("RAKSHAK_FLEET_DB", "fleet.db")))
    app = FastAPI(title="RAKSHAK Fleet View", version="0.3.0")
    app.state.store = store
    app.state.admin_token = token

    def require_admin(authorization: str = Header(default="")) -> None:
        supplied = authorization.removeprefix("Bearer ").strip()
        if not supplied or not hmac.compare_digest(supplied, token):
            raise HTTPException(401, "Invalid admin bearer token")

    def require_host(authorization: str = Header(default="")) -> str:
        supplied = authorization.removeprefix("Bearer ").strip()
        if not supplied:
            raise HTTPException(401, "Missing host bearer token")
        digest = _hash_token(supplied)
        with store.tx() as db:
            row = db.execute(
                "SELECT host_id, token_hash FROM hosts WHERE token_hash = ?", (digest,)
            ).fetchone()
        if not row or not hmac.compare_digest(row["token_hash"], digest):
            raise HTTPException(401, "Unknown or revoked host token")
        return str(row["host_id"])

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "rakshak-fleet"}

    @app.post("/api/enroll", dependencies=[Depends(require_admin)])
    def enroll(body: EnrollRequest) -> dict[str, str]:
        host_token = secrets.token_urlsafe(32)
        with store.tx() as db:
            db.execute(
                """
                INSERT INTO hosts(host_id, hostname, os_version, token_hash, enrolled_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(host_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os_version = excluded.os_version,
                    token_hash = excluded.token_hash
                """,
                (body.host_id, body.hostname, body.os_version, _hash_token(host_token), time.time()),
            )
        return {"host_id": body.host_id, "host_token": host_token}

    @app.post("/api/heartbeat")
    def heartbeat(body: HeartbeatRequest, host_id: str = Depends(require_host)) -> dict[str, Any]:
        now = time.time()
        with store.tx() as db:
            db.execute(
                "UPDATE hosts SET last_seen = ?, os_version = COALESCE(NULLIF(?, ''), os_version), "
                "state_json = ? WHERE host_id = ?",
                (now, body.os_version, body.model_dump_json(), host_id),
            )
        return {"ok": True, "host_id": host_id, "received_at": now}

    @app.post("/api/alerts")
    def ingest_alert(body: AlertSummary, host_id: str = Depends(require_host)) -> dict[str, Any]:
        with store.tx() as db:
            db.execute(
                """
                INSERT OR REPLACE INTO fleet_alerts(host_id, alert_id, body_json, received_at)
                VALUES(?, ?, ?, ?)
                """,
                (host_id, body.id, body.model_dump_json(), time.time()),
            )
        return {"ok": True, "host_id": host_id, "alert_id": body.id}

    @app.get("/api/hosts", dependencies=[Depends(require_admin)])
    def list_hosts() -> list[dict[str, Any]]:
        now = time.time()
        with store.tx() as db:
            rows = db.execute("SELECT * FROM hosts ORDER BY hostname").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            last_seen = r["last_seen"]
            online = bool(last_seen and (now - float(last_seen)) <= STALE_AFTER_SECONDS)
            out.append({
                "host_id": r["host_id"],
                "hostname": r["hostname"],
                "os_version": r["os_version"],
                "online": online,
                "last_seen": last_seen,
                "state": json.loads(r["state_json"] or "{}"),
            })
        return out

    @app.get("/api/overview", dependencies=[Depends(require_admin)])
    def overview() -> dict[str, Any]:
        hosts = list_hosts()
        with store.tx() as db:
            total_forwarded = db.execute("SELECT COUNT(*) FROM fleet_alerts").fetchone()[0]
            pending_proposals = db.execute(
                "SELECT COUNT(*) FROM proposals WHERE status = 'pending_local_approval'"
            ).fetchone()[0]
        return {
            "hosts_total": len(hosts),
            "hosts_online": sum(1 for h in hosts if h["online"]),
            "open_alerts": sum(int(h["state"].get("open_alerts", 0)) for h in hosts),
            "critical_alerts": sum(int(h["state"].get("critical_alerts", 0)) for h in hosts),
            "cve_matches": sum(int(h["state"].get("cve_matches", 0)) for h in hosts),
            "forwarded_alerts": total_forwarded,
            "pending_proposals": pending_proposals,
        }

    @app.post("/api/proposals", dependencies=[Depends(require_admin)])
    def create_proposal(body: ProposalRequest) -> dict[str, Any]:
        """Queue a remote response proposal; execution still requires local host approval."""
        with store.tx() as db:
            exists = db.execute("SELECT 1 FROM hosts WHERE host_id = ?", (body.host_id,)).fetchone()
            if not exists:
                raise HTTPException(404, "Unknown host_id")
            pid = secrets.token_hex(8)
            now = time.time()
            db.execute(
                "INSERT INTO proposals(id, host_id, action_type, target, reason, created_at) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (pid, body.host_id, body.action_type, body.target, body.reason, now),
            )
        return {"id": pid, "status": "pending_local_approval", **body.model_dump()}

    @app.get("/api/proposals")
    def host_proposals(host_id: str = Depends(require_host)) -> list[dict[str, Any]]:
        with store.tx() as db:
            rows = db.execute(
                "SELECT id, action_type, target, reason, status, created_at "
                "FROM proposals WHERE host_id = ? ORDER BY created_at DESC",
                (host_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    return app
