"""Optional local accounts. With none, the signed-in Windows user is the administrator."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

from .storage import Store

ROLES = ("viewer", "analyst", "approver", "admin")  # each includes the rights of those before it
SESSION_SECONDS = 8 * 3600
MAX_FAILURES = 5
LOCK_SECONDS = 300
MIN_PASSWORD = 10
MAX_FAILURE_TRACKED = 5_000


class AuthError(Exception):
    """Sign-in or account change refused."""


@dataclass(frozen=True)
class User:
    name: str
    role: str

    def allows(self, needed: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(needed)


OWNER = User("local-user", "admin")


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def _valid_username(name: str) -> bool:
    return bool(name) and len(name) <= 32 and name[0].isalnum() \
        and all(c.isalnum() or c in "._-" for c in name)


class Accounts:
    def __init__(self, store: Store, *, require_auth: bool = False) -> None:
        self._store = store
        self._require_auth = require_auth
        self._sessions: dict[str, tuple[str, float]] = {}
        self._failures: dict[str, tuple[int, float]] = {}

    def enabled(self) -> bool:
        return self._require_auth or bool(self._store.all("user", 1))

    def needs_setup(self) -> bool:
        return self._require_auth and not self._store.all("user", 1)

    def prune(self) -> None:
        now = time.monotonic()
        self._sessions = {t: s for t, s in self._sessions.items() if s[1] > now}
        self._failures = {k: v for k, v in self._failures.items() if now - v[1] < LOCK_SECONDS}

    def list(self) -> list[dict[str, str]]:
        return [{"name": u["id"], "role": u["role"]} for u in self._store.all("user")]

    def save(self, name: str, password: str, role: str) -> None:
        name = name.strip().lower()
        if not _valid_username(name):
            raise AuthError("Use letters, numbers, dots, hyphens or underscores for the user name")
        if role not in ROLES:
            raise AuthError("Unknown role")
        if len(password) < MIN_PASSWORD:
            raise AuthError(f"Password needs at least {MIN_PASSWORD} characters")
        if not self._store.all("user", 1) and role != "admin":
            raise AuthError("The first account must be an administrator")
        self._keep_an_admin(name, role)
        salt = secrets.token_bytes(16)
        self._store.put("user", {"id": name, "created": time.time(), "role": role,
                                 "salt": salt.hex(), "hash": _hash(password, salt)})
        self._end_sessions(name)

    def delete(self, name: str) -> None:
        if len(self.list()) > 1:
            self._keep_an_admin(name, "viewer")
        self._store.remove("user", name)
        self._end_sessions(name)

    def login(self, name: str, password: str) -> tuple[str, User]:
        self.prune()
        name = name.strip().lower()[:32]
        count, since = self._failures.get(name, (0, 0.0))
        if count >= MAX_FAILURES and time.monotonic() - since < LOCK_SECONDS:
            raise AuthError("Too many attempts. Wait five minutes.")
        record = self._store.get("user", name)
        salt = bytes.fromhex(record["salt"]) if record else b"\0" * 16
        given = _hash(password[:256], salt)  # hashed even for unknown names, to hide which exist
        if not record or not hmac.compare_digest(given, record["hash"]):
            if len(self._failures) >= MAX_FAILURE_TRACKED:
                self._failures.pop(next(iter(self._failures)))
            self._failures[name] = (count + 1 if count < MAX_FAILURES else 1, time.monotonic())
            raise AuthError("Wrong user name or password")
        self._failures.pop(name, None)
        token = secrets.token_urlsafe(32)
        self._sessions[token] = (name, time.monotonic() + SESSION_SECONDS)
        return token, User(name, record["role"])

    def logout(self, token: str) -> None:
        self._sessions.pop(token, None)

    def user_for(self, session: str) -> User | None:
        if not self.enabled():
            return OWNER
        entry = self._sessions.get(session)
        if not entry:
            return None
        name, expires = entry
        if time.monotonic() >= expires:
            self._sessions.pop(session, None)
            return None
        record = self._store.get("user", name)
        return User(name, record["role"]) if record else None

    def _keep_an_admin(self, name: str, new_role: str) -> None:
        admins = {u["name"] for u in self.list() if u["role"] == "admin"}
        if admins == {name} and new_role != "admin":
            raise AuthError("At least one administrator is required")

    def _end_sessions(self, name: str) -> None:
        self._sessions = {t: s for t, s in self._sessions.items() if s[0] != name}
