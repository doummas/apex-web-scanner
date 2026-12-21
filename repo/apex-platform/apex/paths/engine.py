"""Deterministic attack-path composition over findings that already exist.

This module sends no requests.  It joins recorded findings that describe
individual weaknesses into a small, ordered chain when a declared template
matches.  A path is a *composition hypothesis*: every step is an observed
finding, but no step is exercised again, so a path never claims exploitation.

Rules of the engine:

- Only CONFIRMED and POTENTIAL findings may become links.  Informational
  observations and research candidates are excluded.
- A path inherits the weakest link state: one POTENTIAL link keeps the whole
  path POTENTIAL, even when another link is CONFIRMED.
- Templates are hand-written and declarative; there is no learned ranking.
- The output is stable for the same input: sorted findings, stable path ids and
  a fixed sort order.  Running a scan twice gives the same paths.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from ..core.findings import State


@dataclass(frozen=True)
class ChainTemplate:
    """A declared chain of rules with an explicit, human-written rationale."""

    id: str
    title: str
    rules: tuple[str, ...]
    relations: tuple[str, ...]          # one label per consecutive pair
    impact: str
    precondition: str
    same_host: bool = True
    max_combinations: int = 10


TEMPLATES: tuple[ChainTemplate, ...] = (
    ChainTemplate(
        id="session-theft-reflected-xss",
        title="Reflected input and weak script controls can expose the session",
        rules=("WEB-XSS-001", "WEB-CSP-001", "WEB-COOKIE-001"),
        relations=("provides an execution context for injected markup",
                   "removes script access control on the session cookie"),
        impact="If a browser executes injected markup and the session cookie is readable "
               "by script, an attacker could act as the signed-in user.",
        precondition="The reflected parameter must reach a page a signed-in user visits, "
                     "and the cookie must belong to that session.",
    ),
    ChainTemplate(
        id="oauth-redirect-token-theft",
        title="Open redirect combined with an OAuth/OIDC configuration weakness",
        rules=("WEB-REDIR-001", "API-OIDC-001"),
        relations=("can move the authorization response to another origin",),
        impact="If the authorization server accepts the redirect target, an authorization "
               "code or token could be delivered to an attacker-controlled origin.",
        precondition="The redirect parameter must be part of the authorization request, "
                     "and the provider must not enforce a strict redirect allowlist.",
    ),
    ChainTemplate(
        id="injection-to-data-exposure",
        title="Injection signal combined with an exposed data artefact",
        rules=("WEB-SQLI-001", "WEB-EXPOSE-001"),
        relations=("can read the same data store the exposed artefact belongs to",),
        impact="Injection could permit reading or changing records that the exposed file "
               "already describes.",
        precondition="Both findings must concern the same host and the same data store.",
    ),
    ChainTemplate(
        id="ssrf-to-exposed-service",
        title="Confirmed SSRF combined with an exposed internal service",
        rules=("WEB-SSRF-002", "WEB-EXPOSE-001"),
        relations=("can reach an internal service that exposes a sensitive artefact",),
        impact="Server-side request forgery could reach services that are not directly "
               "reachable from the internet.",
        precondition="The SSRF callback confirmation and the exposure must concern the "
                     "same host.",
    ),
    ChainTemplate(
        id="api-doc-to-object-authorization",
        title="Published API description combined with an object authorization failure",
        rules=("API-DOC-001", "API-BOLA-001"),
        relations=("names the operations that the authorization failure affects",),
        impact="A publicly described API operation that fails object-level authorization "
               "could expose other users' records.",
        precondition="The BOLA finding must concern an operation in the published document.",
    ),
    ChainTemplate(
        id="wordpress-capability-to-write-route",
        title="WordPress handler without capability check and a write-capable REST route",
        rules=("WP-PHP-CAP", "WP-REST-001"),
        relations=("describes a handler family that the REST inventory exposes",),
        impact="A missing capability check on a state-changing handler could let a "
               "low-privilege user change site data through a registered REST route.",
        precondition="The source handler and the live route must belong to the same "
                     "installation; this link is inferred, not proven.",
        same_host=False,
    ),
)


class ChainStep(BaseModel):
    order: int
    finding_id: str
    rule_id: str
    title: str
    asset: str
    component: str = ""
    state: str
    confidence: str
    severity: str
    precondition: str
    effect: str
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class ChainEdge(BaseModel):
    source: str
    target: str
    relation: str
    basis: str
    evidence_ids: list[str] = Field(default_factory=list)


class AttackPath(BaseModel):
    id: str
    template: str
    title: str
    verdict: str                       # CONFIRMED or POTENTIAL (weakest link)
    weakest_state: str
    claim: str = "composed from recorded findings; exploitation was not attempted"
    score: int = 0
    steps: list[ChainStep] = Field(default_factory=list)
    edges: list[ChainEdge] = Field(default_factory=list)
    impact: str = ""
    precondition: str = ""
    limitations: list[str] = Field(default_factory=list)


def _norm_finding(raw: Any) -> dict[str, Any]:
    if hasattr(raw, "model_dump"):
        return raw.model_dump(mode="json")
    return dict(raw)


def _host(asset: str) -> str:
    try:
        parsed = urlsplit(str(asset))
    except ValueError:
        return ""
    return (parsed.hostname or "").lower()


def _state(raw: Any) -> str:
    return str(getattr(raw, "value", raw) or "").upper()


def _severity(raw: Any) -> str:
    return str(getattr(raw, "value", raw) or "info").lower()


def _eligible(f: dict[str, Any]) -> bool:
    if _state(f.get("state")) not in (State.CONFIRMED.value, State.POTENTIAL.value):
        return False
    if f.get("review_disposition") in ("rejected", "duplicate"):
        return False
    return _severity(f.get("severity")) != "info"


def _evidence(f: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for e in f.get("evidence") or []:
        if not isinstance(e, dict):
            continue
        out.append({"id": e.get("id"), "kind": e.get("kind"), "summary": e.get("summary"),
                    "source": e.get("source"), "sha256": e.get("sha256")})
    return out[:4]


def _value(f: dict[str, Any], key: str, default: Any = "") -> Any:
    value = f.get(key)
    return default if value is None else value


def _path_id(template: str, finding_ids: Iterable[str]) -> str:
    key = template + "|" + "|".join(sorted(finding_ids))
    return "APATH-" + hashlib.sha1(key.encode()).hexdigest()[:10].upper()


def _combinations(groups: list[list[dict[str, Any]]], cap: int) -> list[tuple[dict[str, Any], ...]]:
    """Deterministic, bounded cartesian product of the per-rule finding lists."""
    out: list[tuple[dict[str, Any], ...]] = []
    current: list[dict[str, Any]] = []

    def walk(i: int) -> None:
        if len(out) >= cap:
            return
        if i == len(groups):
            out.append(tuple(current))
            return
        for f in groups[i]:
            current.append(f)
            walk(i + 1)
            current.pop()
            if len(out) >= cap:
                return

    walk(0)
    return out


def compose(findings: list[Any], *, max_paths: int = 50) -> dict[str, Any]:
    """Compose attack paths from findings.  Pure function; no I/O."""
    rows = [_norm_finding(f) for f in findings]
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for f in rows:
        if not _eligible(f):
            continue
        by_rule.setdefault(str(f.get("rule_id") or ""), []).append(f)
    for bucket in by_rule.values():
        bucket.sort(key=lambda f: (str(f.get("asset") or ""), str(f.get("id") or "")))

    eligible_count = sum(len(v) for v in by_rule.values())
    paths: list[AttackPath] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    matched_templates = 0
    for tpl in TEMPLATES:
        groups = [by_rule.get(rule, []) for rule in tpl.rules]
        if not all(groups):
            continue
        matched_templates += 1
        combos = _combinations(groups, tpl.max_combinations)
        for combo in combos:
            if tpl.same_host:
                hosts = {_host(str(f.get("asset") or "")) for f in combo}
                if len(hosts) != 1 or "" in hosts:
                    continue
            key = (tpl.id, tuple(sorted(str(f.get("id") or f.get("rule_id")) for f in combo)))
            if key in seen:
                continue
            seen.add(key)
            steps = []
            for i, f in enumerate(combo):
                state = _state(f.get("state"))
                steps.append(ChainStep(
                    order=i + 1,
                    finding_id=str(f.get("id") or ""),
                    rule_id=str(f.get("rule_id") or ""),
                    title=str(f.get("title") or ""),
                    asset=str(f.get("asset") or ""),
                    component=str(f.get("component") or ""),
                    state=state,
                    confidence=str(_value(f, "confidence", "low")),
                    severity=_severity(f.get("severity")),
                    precondition=f"{tpl.precondition} This step requires: {f.get('title') or f.get('rule_id')}.",
                    effect=(tpl.relations[i - 1] if i > 0 else tpl.precondition),
                    evidence=_evidence(f),
                ))
            states = {s.state for s in steps}
            verdict = State.CONFIRMED.value if states == {State.CONFIRMED.value} else State.POTENTIAL.value
            confirmed = sum(1 for s in steps if s.state == State.CONFIRMED.value)
            score = sum({"critical": 4, "high": 3, "medium": 2, "low": 1}.get(s.severity, 0)
                        for s in steps)
            score += 2 * confirmed + len(steps)
            edges = []
            for i in range(len(steps) - 1):
                a, b = steps[i], steps[i + 1]
                edges.append(ChainEdge(
                    source=a.finding_id, target=b.finding_id, relation=tpl.relations[i],
                    basis=("same host" if tpl.same_host else "installation-level inference") +
                          "; declared template " + tpl.id,
                    evidence_ids=[e.get("id", "") for e in a.evidence + b.evidence if e.get("id")],
                ))
            limitations = [
                f"The weakest link is {verdict.lower()}, so the path is {verdict}.",
                "No step was exercised in this scan; the chain is a composition of recorded findings.",
                "A missing step is not proof that the path is impossible; it only means the link was not recorded.",
            ]
            if not tpl.same_host:
                limitations.append("This template links source code to a live route without proving they are the same deployment.")
            path = AttackPath(
                id=_path_id(tpl.id, [s.finding_id for s in steps]),
                template=tpl.id, title=tpl.title, verdict=verdict, weakest_state=verdict,
                score=score, steps=steps, edges=edges, impact=tpl.impact,
                precondition=tpl.precondition, limitations=limitations,
            )
            paths.append(path)
            if len(paths) >= max_paths:
                break
        if len(paths) >= max_paths:
            break

    paths.sort(key=lambda p: (-p.score, p.template, p.steps[0].asset if p.steps else "", p.id))
    return {
        "schema": "apex.attack_paths/1",
        "paths": [p.model_dump(mode="json") for p in paths],
        "counts": {
            "paths": len(paths),
            "confirmed": sum(1 for p in paths if p.verdict == State.CONFIRMED.value),
            "potential": sum(1 for p in paths if p.verdict != State.CONFIRMED.value),
            "eligible_findings": eligible_count,
            "templates_declared": len(TEMPLATES),
            "templates_matched": matched_templates,
        },
        "limitations": [
            "Paths are deterministic compositions of findings; they are not exploit demonstrations.",
            "Only CONFIRMED and POTENTIAL findings can be links; research candidates and hypotheses are excluded.",
            "No write or state-changing step is modelled, and no validation request is sent.",
        ],
    }


def build(ctx: Any, *, max_paths: int = 50) -> dict[str, Any]:
    """Compose paths from every finding recorded in the scan context."""
    return compose(list(ctx.store.all()), max_paths=max_paths)
