"""Contextual risk prioritization. CVSS, EPSS, confidence and business risk stay separate;
every priority decision is explained."""
from __future__ import annotations
from dataclasses import dataclass, field
from .findings import Finding, State, Severity, Confidence

PRIORITIES = ["P1", "P2", "P3", "P4", "P5"]


@dataclass
class RiskContext:
    asset_exposure: str = "internet"        # internet | internal | isolated
    asset_importance: str = "medium"        # low | medium | high | critical
    auth_required: bool = False
    compensating_controls: bool = False
    cvss: float | None = None
    epss: float | None = None
    kev: bool | None = None                 # None = unknown (lookup unavailable)


@dataclass
class Priority:
    priority: str
    reasons: list[str] = field(default_factory=list)
    components: dict = field(default_factory=dict)


def prioritize(f: Finding, rc: RiskContext) -> Priority:
    score = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}[f.severity]
    why = [f"base severity {f.severity.value}"]
    if rc.cvss is not None:
        why.append(f"CVSS {rc.cvss} (reported separately; not a measure of exploitability)")
        score = max(score, 4 if rc.cvss >= 9 else 3 if rc.cvss >= 7 else 2 if rc.cvss >= 4 else 1)
    if rc.kev is True:
        score += 2; why.append("listed in CISA KEV (known exploitation)")
    elif rc.kev is None and f.cve:
        why.append("CISA KEV status unknown (lookup unavailable)")
    if rc.epss is not None:
        if rc.epss >= 0.1:
            score += 1; why.append(f"EPSS {rc.epss:.3f} indicates elevated exploitation likelihood")
        else:
            why.append(f"EPSS {rc.epss:.3f} (low)")
    if f.state != State.CONFIRMED:
        score -= 1; why.append(f"state is {f.state.value}: deprioritised until verified")
    if f.confidence == Confidence.LOW:
        score -= 1; why.append("low evidence confidence")
    if rc.asset_exposure != "internet":
        score -= 1; why.append(f"asset exposure: {rc.asset_exposure}")
    if rc.asset_importance in ("high", "critical"):
        score += 1; why.append(f"asset importance {rc.asset_importance}")
    if rc.auth_required:
        score -= 1; why.append("exploitation requires authentication")
    if rc.compensating_controls:
        score -= 1; why.append("compensating controls reported")
    idx = max(0, min(4, 4 - score))
    return Priority(PRIORITIES[idx], why, {"cvss": rc.cvss, "epss": rc.epss, "kev": rc.kev, "confidence": f.confidence.value, "state": f.state.value})
