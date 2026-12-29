"""Typed records shared by collectors, detection, storage and the API."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """The single severity scale used everywhere in the product."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Kind(str, Enum):
    """What a collector observed."""

    LOGON_FAILED = "logon_failed"
    LOGON_SUCCESS = "logon_success"
    PROCESS_START = "process_start"
    NETWORK_CONNECT = "network_connect"
    FILE_NEW = "file_new"
    FILE_CANARY = "file_canary"
    SERVICE_INSTALLED = "service_installed"
    TASK_CREATED = "task_created"
    USER_CREATED = "user_created"
    ADMIN_ADDED = "admin_added"
    LOG_CLEARED = "log_cleared"
    DNS_QUERY = "dns_query"
    REGISTRY_CHANGE = "registry_change"
    STARTUP_CHANGE = "startup_change"
    IMAGE_LOAD = "image_load"
    PROCESS_ACCESS = "process_access"
    FILE_DELETE = "file_delete"


def new_id() -> str:
    """Return an unguessable record identifier."""
    return uuid.uuid4().hex


@dataclass(frozen=True)
class Event:
    """One observation. `data` holds only JSON-serialisable values."""

    kind: Kind
    source: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "kind": self.kind.value}


@dataclass
class Finding:
    """A rule match, before it is merged into an alert."""

    rule_id: str
    title: str
    severity: Severity
    technique: str
    entity: str
    why: str
    next_step: str
    action: dict[str, str] | None = None


@dataclass
class Alert:
    """A de-duplicated incident shown to the user."""

    rule_id: str
    title: str
    severity: Severity
    technique: str
    entity: str
    why: str
    next_step: str
    action: dict[str, str] | None = None
    source: str = ""
    evidence: list[str] = field(default_factory=list)
    count: int = 1
    status: str = "open"
    id: str = field(default_factory=new_id)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "severity": self.severity.value}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Alert:
        return cls(**{**raw, "severity": Severity(raw["severity"])})
