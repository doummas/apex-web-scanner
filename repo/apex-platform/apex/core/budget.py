"""Shared, auditable outbound-request budget.

HTTP client traffic and optional browser traffic acquire from the same counter.
The budget enforces scope.max_requests_per_target, records which subsystem made
each request, and retains a bounded event log for inspection.  It never grants
authorization: callers must still validate the URL against Scope first.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from .scope import OutOfScope


class ResourceBudget:
    def __init__(self, max_per_target: int, audit=None, max_events: int = 2000) -> None:
        if max_per_target is None or int(max_per_target) < 0:
            raise ValueError("max_per_target must be >= 0 (0 means no requests allowed)")
        self.max_per_target = int(max_per_target)
        self.audit = audit
        self.max_events = max_events
        self.counts: dict[str, int] = {}
        self.total = 0
        self.blocked = 0
        self.events: list[dict] = []

    def acquire(self, url: str, source: str) -> str:
        host = urlsplit(url).hostname or ""
        n = self.counts.get(host, 0) + 1
        if n > self.max_per_target:
            self.blocked += 1
            if self.audit:
                self.audit("resource_budget_exhausted", {"host": host, "source": source,
                                                          "limit": self.max_per_target})
            raise OutOfScope(f"per-target request budget exhausted for {host}")
        self.counts[host] = n
        self.total += 1
        if len(self.events) < self.max_events:
            self.events.append({"at": time.time(), "host": host, "source": source,
                                "sequence": self.total})
        return host

    def snapshot(self) -> dict:
        return {
            "policy": "shared across HTTP client and browser traffic",
            "max_requests_per_target": self.max_per_target,
            "total_acquired": self.total,
            "blocked": self.blocked,
            "counts_by_host": dict(sorted(self.counts.items())),
            "event_log_truncated": self.total > len(self.events),
            "events": list(self.events),
        }
