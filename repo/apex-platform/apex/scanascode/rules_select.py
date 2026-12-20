"""Rule selection over the central test registry."""
from __future__ import annotations

from ..core.registry import REGISTRY
from ..core.scope import Mode
from .schema import COSTS, MODES, RuleSelector

COST_OF_MODE = {"PASSIVE": "none", "READ_ONLY": "low", "SAFE_ACTIVE": "medium",
                "AUTHENTICATED_AUDIT": "elevated", "LAB_ONLY": "laboratory-only"}


def cost(t) -> str:
    return COST_OF_MODE.get(t.mode.name, "unknown")


def tags(t) -> set[str]:
    s = {t.domain, t.category, t.mode.name.lower(), *t.asset_types}
    if t.lab_only:
        s.add("lab-only")
    if t.manual_review:
        s.add("manual-review")
    return {x.lower() for x in s}


def _eq(values: list[str], have: list[str]) -> bool:
    hv = {h.lower() for h in have}
    return any(v.lower() in hv for v in values)


def _dims(sel: RuleSelector, t) -> list[bool]:
    """One boolean per dimension the selector actually specifies."""
    r: list[bool] = []
    if sel.ids:
        r.append(any((i.endswith("*") and t.id.startswith(i[:-1])) or i == t.id for i in sel.ids))
    if sel.tags:
        r.append(bool({x.lower() for x in sel.tags} & tags(t)))
    if sel.domains:
        r.append(t.domain.lower() in {d.lower() for d in sel.domains})
    if sel.categories:
        r.append(t.category.lower() in {c.lower() for c in sel.categories})
    if sel.cwe:
        r.append(_eq(sel.cwe, t.cwe))
    if sel.owasp:
        r.append(any(x.lower().startswith(o.lower()) for o in sel.owasp for x in t.owasp))
    if sel.mitre:
        r.append(_eq(sel.mitre, t.mitre))
    if sel.max_intrusiveness:
        r.append(int(t.mode) <= int(MODES[sel.max_intrusiveness]))
    if sel.max_cost:
        r.append(COSTS.index(cost(t)) <= COSTS.index(sel.max_cost))
    return r


def matches(sel: RuleSelector, t) -> bool:
    """Include semantics: every specified dimension must match (alternatives within a dimension)."""
    return all(_dims(sel, t))


def excluded_by(sel: RuleSelector, t) -> bool:
    """Exclude semantics: any specified dimension matching excludes the rule."""
    return any(_dims(sel, t))


def unknown_ids(sels: list[RuleSelector]) -> list[str]:
    bad = []
    for s in sels:
        for i in s.ids:
            if i.endswith("*"):
                if not any(t.startswith(i[:-1]) for t in REGISTRY.tests):
                    bad.append(i)
            elif i not in REGISTRY.tests:
                bad.append(i)
    return bad
