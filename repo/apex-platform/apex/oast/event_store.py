"""Per-test OAST correlation store with duplicate handling, expiry and retention.

Every allocation gets a unique random token (144 bits). An event is correlated
to a test only through an exact token match on a known, unexpired allocation.
Events for unknown tokens are stored as unattributed and never produce findings.
"""
from __future__ import annotations

import secrets
import string
import threading
import time
from typing import Callable

from .models import Allocation, EventRecord, Interaction


class AllocationCapacityError(RuntimeError):
    """Too many live allocations; the caller must expire old ones first."""


class OASTEventStore:
    def __init__(self, *, ttl: float = 300.0, retention: float = 600.0,
                 max_events: int = 5000, max_allocations: int = 5000,
                 clock: Callable[[], float] | None = None) -> None:
        if ttl <= 0 or retention <= 0:
            raise ValueError("ttl and retention must be positive")
        self.ttl = float(ttl)
        self.retention = float(retention)
        self.max_events = int(max_events)
        self.max_allocations = int(max_allocations)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._allocations: dict[str, Allocation] = {}
        self._events: dict[tuple, EventRecord] = {}
        self.unattributed = 0

    # -- allocations -------------------------------------------------------
    def allocate(self, scan_id: str, *, test_id: str = "", endpoint: str = "",
                 insertion_point: str = "", technique: str = "",
                 ttl: float | None = None) -> Allocation:
        with self._lock:
            self._evict_locked()
            if len(self._allocations) >= self.max_allocations:
                raise AllocationCapacityError("OAST allocation capacity reached")
            now = self._clock()
            # Lowercase letters + digits only: DNS names are case-insensitive, so a
            # mixed-case token would not survive a DNS callback. 32 chars of 36
            # symbols is about 165 bits of entropy: unguessable and URL-safe.
            alphabet = string.ascii_lowercase + string.digits
            token = "".join(secrets.choice(alphabet) for _ in range(32))
            alloc = Allocation(token=token, scan_id=scan_id, test_id=test_id,
                               endpoint=endpoint, insertion_point=insertion_point,
                               technique=technique, created_at=now,
                               expires_at=now + float(ttl if ttl is not None else self.ttl))
            self._allocations[token] = alloc
            return alloc

    def update_urls(self, token: str, *, http_url: str = "", dns_name: str = "") -> None:
        with self._lock:
            alloc = self._allocations.get(token)
            if alloc is not None:
                if http_url:
                    alloc.http_url = http_url
                if dns_name:
                    alloc.dns_name = dns_name

    def get(self, token: str) -> Allocation | None:
        with self._lock:
            return self._allocations.get(token)

    def is_expired(self, alloc: Allocation) -> bool:
        return self._clock() > alloc.expires_at

    # -- events ------------------------------------------------------------
    def record(self, interaction: Interaction) -> EventRecord:
        """Store one callback. Exact duplicates increment count; they are not new events."""
        with self._lock:
            alloc = self._allocations.get(interaction.token)
            now = interaction.received_at or self._clock()
            key = interaction.dedupe_key()
            existing = self._events.get(key)
            if existing is not None:
                existing.count += 1
                existing.last_seen = max(existing.last_seen, now)
                return existing
            attributed = alloc is not None and now <= alloc.expires_at
            if not attributed:
                self.unattributed += 1
            rec = EventRecord(
                token=interaction.token, kind=interaction.kind, remote=interaction.remote[:120],
                method=interaction.method[:20], path=interaction.path[:300],
                query=interaction.query[:300], user_agent=interaction.user_agent[:120],
                first_seen=now, last_seen=now, count=1, attributed=attributed,
            )
            if len(self._events) >= self.max_events:
                self._prune_locked(now)
                if len(self._events) >= self.max_events:
                    # Bounded memory: drop the oldest stored event.
                    oldest = min(self._events, key=lambda k: self._events[k].last_seen)
                    self._events.pop(oldest, None)
            self._events[key] = rec
            return rec

    def events_for(self, token: str) -> list[EventRecord]:
        """Correlated events for a known, unexpired allocation (never unknown tokens)."""
        with self._lock:
            alloc = self._allocations.get(token)
            if alloc is None:
                return []
            now = self._clock()
            if now > alloc.expires_at:
                return []
            return [e for e in self._events.values()
                    if e.token == token and e.attributed and e.first_seen <= alloc.expires_at]

    def all_events(self) -> list[EventRecord]:
        with self._lock:
            return list(self._events.values())

    # -- expiry and retention ---------------------------------------------
    def _prune_locked(self, now: float) -> int:
        removed = 0
        cutoff = now - self.retention
        for key in [k for k, e in self._events.items() if e.last_seen < cutoff]:
            self._events.pop(key, None)
            removed += 1
        return removed

    def _evict_locked(self) -> None:
        now = self._clock()
        for token in [t for t, a in self._allocations.items() if now > a.expires_at]:
            self._allocations.pop(token, None)
        self._prune_locked(now)

    def expire(self, now: float | None = None) -> dict[str, int]:
        """Remove expired allocations and events past their retention period."""
        with self._lock:
            moment = self._clock() if now is None else now
            expired = [t for t, a in self._allocations.items() if moment > a.expires_at]
            for t in expired:
                self._allocations.pop(t, None)
            removed_events = self._prune_locked(moment)
            # Events of expired allocations can no longer be correlated; remove them too.
            stale_keys = [k for k, e in self._events.items()
                          if e.token not in self._allocations]
            for k in stale_keys:
                self._events.pop(k, None)
            return {"allocations_removed": len(expired),
                    "events_removed": removed_events + len(stale_keys)}

    def stats(self) -> dict:
        with self._lock:
            kinds: dict[str, int] = {}
            for e in self._events.values():
                kinds[e.kind] = kinds.get(e.kind, 0) + 1
            return {"allocations": len(self._allocations), "events": len(self._events),
                    "events_by_kind": kinds, "unattributed_callbacks": self.unattributed,
                    "ttl_seconds": self.ttl, "retention_seconds": self.retention}
