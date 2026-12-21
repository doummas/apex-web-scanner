"""Correlate OAST callbacks with a test allocation and decide a truthful outcome.

Absence of a callback is never reported as NEGATIVE. Only an exact token match
on a live allocation produces CONFIRMED; everything else is INCONCLUSIVE or
NOT_TESTED. DNS and HTTP interactions are reported separately.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .event_store import OASTEventStore


@dataclass
class CorrelationResult:
    token: str
    outcome: str                     # CONFIRMED | INCONCLUSIVE | NOT_TESTED
    reason: str
    scan_id: str = ""
    test_id: str = ""
    endpoint: str = ""
    insertion_point: str = ""
    technique: str = ""
    dns_events: list[dict] = field(default_factory=list)
    http_events: list[dict] = field(default_factory=list)
    interaction_kinds: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def confirmed(self) -> bool:
        return self.outcome == "CONFIRMED"


def correlate(store: OASTEventStore, token: str) -> CorrelationResult:
    """Correlate stored callbacks for ``token`` with the owning test."""
    alloc = store.get(token)
    if alloc is None:
        return CorrelationResult(token=token, outcome="NOT_TESTED",
                                 reason="unknown or expired token; the callback is not attributed to any test")
    if store.is_expired(alloc):
        return CorrelationResult(token=token, outcome="INCONCLUSIVE",
                                 reason="allocation expired; no callback observed before expiry (absence is not proof of absence)",
                                 scan_id=alloc.scan_id, test_id=alloc.test_id,
                                 endpoint=alloc.endpoint, insertion_point=alloc.insertion_point,
                                 technique=alloc.technique)
    events = store.events_for(token)
    dns = [e.to_dict() for e in events if e.kind == "dns"]
    http = [e.to_dict() for e in events if e.kind == "http"]
    kinds = sorted({e.kind for e in events})
    if http:
        return CorrelationResult(
            token=token, outcome="CONFIRMED",
            reason="application-originated HTTP callback correlated by unique token",
            scan_id=alloc.scan_id, test_id=alloc.test_id, endpoint=alloc.endpoint,
            insertion_point=alloc.insertion_point, technique=alloc.technique,
            dns_events=dns, http_events=http, interaction_kinds=kinds)
    if dns:
        return CorrelationResult(
            token=token, outcome="CONFIRMED",
            reason="DNS callback correlated by unique token (DNS interaction only)",
            scan_id=alloc.scan_id, test_id=alloc.test_id, endpoint=alloc.endpoint,
            insertion_point=alloc.insertion_point, technique=alloc.technique,
            dns_events=dns, http_events=[], interaction_kinds=kinds)
    return CorrelationResult(
        token=token, outcome="INCONCLUSIVE",
        reason="no callback observed; absence of a callback is not proof that the issue is absent",
        scan_id=alloc.scan_id, test_id=alloc.test_id, endpoint=alloc.endpoint,
        insertion_point=alloc.insertion_point, technique=alloc.technique)


async def wait_for_interaction(provider, token: str, *, timeout: float = 2.0,
                               interval: float = 0.05) -> CorrelationResult:
    """Poll a provider until a callback arrives or ``timeout`` elapses.

    Delayed callbacks within the timeout are picked up. The returned result is
    always a correlation result, never a negative verdict.
    """
    import asyncio
    deadline = asyncio.get_running_loop().time() + max(0.0, timeout)
    result = provider.correlate(token)
    while not result.confirmed and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(interval)
        result = provider.correlate(token)
    return result
