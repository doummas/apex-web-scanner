"""Data models for out-of-band application security testing (OAST)."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field


@dataclass
class Allocation:
    """One unique, unguessable correlation identifier and its test context."""
    token: str
    scan_id: str
    test_id: str = ""
    endpoint: str = ""
    insertion_point: str = ""
    technique: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    dns_name: str = ""
    http_url: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Interaction:
    """One inbound callback observed by a callback service."""
    token: str
    kind: str                  # "dns" | "http"
    remote: str = ""
    method: str = ""
    path: str = ""
    query: str = ""
    user_agent: str = ""
    received_at: float = field(default_factory=time.time)

    def dedupe_key(self) -> tuple:
        return (self.token, self.kind, self.remote, self.method, self.path, self.query)


@dataclass
class EventRecord:
    """A stored event: duplicates increment count instead of creating new rows."""
    token: str
    kind: str
    remote: str = ""
    method: str = ""
    path: str = ""
    query: str = ""
    user_agent: str = ""
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    count: int = 1
    attributed: bool = False   # True only when the token belongs to an allocation

    def to_dict(self) -> dict:
        return asdict(self)
