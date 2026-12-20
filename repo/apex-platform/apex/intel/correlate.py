"""Correlate a detected component+version with advisories, with documented technical matching."""
from __future__ import annotations
from dataclasses import dataclass, field
from .providers import Advisory, IntelResult
from .versions import Verdict, match


@dataclass
class Correlation:
    advisory: Advisory
    verdict: Verdict
    reason: str


@dataclass
class CorrelationReport:
    component_type: str
    component: str
    version: str | None
    version_status: str
    matches: list[Correlation] = field(default_factory=list)
    provider_status: dict[str, str] = field(default_factory=dict)   # provider -> status/note
    complete: bool = True   # False if any provider was unavailable: absence of matches must not be read as 'secure'

    def affected(self) -> list[Correlation]:
        return [m for m in self.matches if m.verdict in (Verdict.AFFECTED, Verdict.POTENTIAL)]


async def correlate(component_type: str, component: str, version: str | None, version_status: str, providers: list) -> CorrelationReport:
    rep = CorrelationReport(component_type, component, version, version_status)
    seen: set[str] = set()
    for p in providers:
        res: IntelResult = await p.lookup(component_type, component)
        rep.provider_status[p.name] = res.status + (f" ({res.note})" if res.note else "")
        if not res.usable:
            if res.status != "disabled":
                rep.complete = False
            continue
        for a in res.advisories:
            key = a.id
            if key in seen:
                continue
            seen.add(key)
            v, why = match(version, version_status, a.ranges)
            rep.matches.append(Correlation(a, v, why))
    return rep
