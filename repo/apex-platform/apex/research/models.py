"""Research candidate model, classification and CVE-safe reporting primitives."""
from __future__ import annotations
import hashlib
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..core.findings import Confidence, Evidence, Finding, Severity, State
from .hypotheses import Hypothesis


class Outcome(str, Enum):
    ORDINARY_BUG = "ordinary_software_bug"
    POTENTIAL_WEAKNESS = "potential_security_weakness"
    REPRODUCIBLE = "reproducible_security_vulnerability"
    KNOWN = "previously_known_vulnerability"
    POTENTIAL_NOVEL = "potential_novel_vulnerability"
    CONFIRMED_NOVEL = "confirmed_novel_vulnerability"


OUTCOME_LABEL = {
    Outcome.ORDINARY_BUG: "Ordinary software bug",
    Outcome.POTENTIAL_WEAKNESS: "Potential security weakness",
    Outcome.REPRODUCIBLE: "Reproducible security vulnerability",
    Outcome.KNOWN: "Previously known vulnerability",
    Outcome.POTENTIAL_NOVEL: "Potential novel vulnerability",
    Outcome.CONFIRMED_NOVEL: "Confirmed novel vulnerability (reviewed)",
}


class Novelty(str, Enum):
    UNASSESSED = "unassessed"
    KNOWN_MATCH = "known_advisory_match"
    NO_MATCH_FOUND = "no_matching_advisory_found"
    CONFIRMED_NOVEL = "confirmed_novel_by_review"


SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}
CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}


@dataclass
class Reproduction:
    method: str = ""
    commands: list[str] = field(default_factory=list)
    input_sha256: str = ""
    observed: str = ""
    environment: str = ""
    performed_at: float = 0.0
    performed_by: str = ""
    independent: bool = False

    def complete(self) -> bool:
        return bool(self.method and self.observed and self.input_sha256 and self.performed_by)


@dataclass
class ResearchCandidate:
    id: str
    hypothesis: Hypothesis
    outcome: Outcome = Outcome.POTENTIAL_WEAKNESS
    novelty: Novelty = Novelty.UNASSESSED
    advisory_matches: list[dict[str, Any]] = field(default_factory=list)
    cve_matches: list[str] = field(default_factory=list)
    reproduction: Reproduction = field(default_factory=Reproduction)
    verified: bool = False
    status: str = "open"            # open | needs_review | verified | disclosed | closed
    created_at: float = field(default_factory=time.time)
    notes: list[str] = field(default_factory=list)

    @property
    def rule_id(self) -> str:
        return self.hypothesis.rule_id

    def report_completeness(self) -> float:
        """Fraction of required disclosure report fields that are populated."""
        h = self.hypothesis
        fields = [
            bool(h.component), bool(h.file), bool(h.title), bool(h.potential_impact),
            bool(h.data_flow), bool(h.evidence), bool(h.potential_impact), bool(h.missing_validation),
            bool(h.cwe), bool(h.missing_verification), bool(h.trust_boundary),
        ]
        return round(sum(1 for f in fields if f) / len(fields), 2)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "rule_id": self.rule_id, "outcome": self.outcome.value,
            "outcome_label": OUTCOME_LABEL[self.outcome], "novelty": self.novelty.value,
            "status": self.status, "verified": self.verified, "created_at": self.created_at,
            "advisory_matches": self.advisory_matches, "cve_matches": self.cve_matches,
            "reproduction": self.reproduction.__dict__, "notes": self.notes,
            "report_completeness": self.report_completeness(),
            "hypothesis": self.hypothesis.to_dict(),
        }


def candidate_id(h: Hypothesis) -> str:
    return "RC-" + hashlib.sha256(f"{h.id}|{h.file}|{h.line}".encode()).hexdigest()[:12].upper()


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def advisory_matches_for(h: Hypothesis, advisories: list[dict], version: str | None = None) -> tuple[list[dict], list[str]]:
    """Correlate a hypothesis with known advisories without claiming equality.

    An advisory is a match only when its component name matches the hypothesis
    component (normalised) and either a CWE overlaps or the version falls in a
    declared range. Version matching uses the shared APEX version comparator.
    """
    matches: list[dict] = []
    cves: list[str] = []
    comp = _norm(h.component)
    for adv in advisories:
        acomp = _norm(str(adv.get("component", "")))
        if not acomp or not comp:
            continue
        if acomp != comp and acomp not in comp and comp not in acomp:
            continue
        reason = ""
        if set(adv.get("cwe") or []) & set(h.cwe):
            reason = "same component and overlapping CWE"
        if version:
            try:
                from ..intel.versions import Range, Verdict, match as vmatch
                ranges = [Range(introduced=r.get("introduced"), fixed=r.get("fixed"), last_affected=r.get("last_affected")) for r in adv.get("ranges", [])]
                verdict, why = vmatch(version, "exact", ranges)
                if verdict in (Verdict.AFFECTED, Verdict.POTENTIAL):
                    reason = (reason + "; " if reason else "") + why
            except Exception:
                pass
        if not reason:
            continue
        matches.append({"id": adv.get("id"), "component": adv.get("component"), "cwe": adv.get("cwe", []),
                        "fixed_in": adv.get("fixed_in"), "reason": reason})
        cves.extend(adv.get("cves") or [])
    return matches, sorted(set(cves))


def classify(h: Hypothesis, advisories: list[dict] | None = None, version: str | None = None) -> ResearchCandidate:
    """Create a candidate. Static evidence alone never yields a reproducible or novel outcome."""
    cand = ResearchCandidate(id=candidate_id(h), hypothesis=h)
    if advisories:
        cand.advisory_matches, cand.cve_matches = advisory_matches_for(h, advisories, version)
    if cand.advisory_matches and version:
        cand.outcome = Outcome.KNOWN
        cand.novelty = Novelty.KNOWN_MATCH
    else:
        cand.outcome = Outcome.POTENTIAL_WEAKNESS
        cand.novelty = Novelty.NO_MATCH_FOUND if advisories is not None else Novelty.UNASSESSED
    if not h.reachable:
        cand.notes.append("No registered trust boundary was found for this flow; exploitability is unproven.")
    if h.heuristic:
        cand.notes.append("Semantic parsing for this language is approximate; manual confirmation is required.")
    return cand


def mark_reproduced(cand: ResearchCandidate, reproduction: Reproduction) -> ResearchCandidate:
    """Record a laboratory reproduction. Requires a complete, attributed record."""
    if not reproduction.complete():
        raise ValueError("reproduction must include method, observed result, input hash and the person who performed it")
    cand.reproduction = reproduction
    cand.verified = bool(reproduction.independent)
    cand.status = "verified" if cand.verified else "needs_review"
    if cand.outcome == Outcome.POTENTIAL_WEAKNESS:
        cand.outcome = Outcome.REPRODUCIBLE
    elif cand.outcome == Outcome.KNOWN:
        pass
    if cand.novelty == Novelty.NO_MATCH_FOUND and cand.verified:
        cand.outcome = Outcome.POTENTIAL_NOVEL
    return cand


def confirm_novelty(cand: ResearchCandidate, reviewer: str, review_evidence: str) -> ResearchCandidate:
    """Promote to confirmed novel only with an attributed independent review.

    This is a deliberate manual gate; no automated path calls it.
    """
    if not reviewer or not review_evidence:
        raise ValueError("novelty confirmation requires a named reviewer and review evidence")
    if not cand.reproduction.complete() or not cand.reproduction.independent:
        raise ValueError("independent reproduction is required before confirming novelty")
    if cand.advisory_matches:
        raise ValueError("an advisory already matches this candidate; it cannot be confirmed as novel")
    cand.outcome = Outcome.CONFIRMED_NOVEL
    cand.novelty = Novelty.CONFIRMED_NOVEL
    cand.verified = True
    cand.status = "verified"
    cand.notes.append(f"Novelty confirmed by {reviewer}: {review_evidence[:400]}")
    return cand


def candidate_finding(cand: ResearchCandidate) -> Finding:
    h = cand.hypothesis
    ev = []
    for e in h.evidence:
        ev.append(Evidence(kind=e.get("kind", "source_flow"), summary=e.get("summary", ""),
                           detail=e.get("detail", ""), source=e.get("source", "")).seal())
    flow_txt = " -> ".join(f"{p['kind']}@{p['file']}:{p['line']}" for p in h.data_flow)
    obs = (
        f"{OUTCOME_LABEL[cand.outcome]}. {h.potential_impact} "
        f"Trust boundary: {h.trust_boundary}. "
        f"Data flow: {flow_txt}. "
        f"Missing validation: {' '.join(h.missing_validation)} "
        f"Evidence still required: {' '.join(h.missing_verification)}"
    )
    return Finding(
        rule_id=h.rule_id, title=h.title, asset=h.component or h.file,
        component=f"{h.file}:{h.line}:{h.function}", category="novel-research",
        cwe=h.cwe, cve=[], observation=obs[:6000], evidence=ev,
        state=State.RESEARCH_CANDIDATE, confidence=CONF.get(h.confidence, Confidence.LOW),
        severity=SEV.get(h.severity, Severity.MEDIUM),
        remediation="Validate in an isolated laboratory build; if confirmed, add a context-appropriate control "
                    "(parameterized queries, output encoding, path allowlist, safe deserialization) and a regression test.",
        limitations="Static hypothesis from semantic analysis. Not a confirmed vulnerability. "
                    "Requires independent reproduction and, for novel claims, review.",
        domain="research", tags=["research", h.language, h.context, cand.outcome.value],
        explanation=f"{cand.outcome.value}: generated from a semantic source-to-sink flow; static evidence never confirms.",
        source={"file": h.file, "line": h.line, "column": None, "function": h.function,
                "category": "data-flow", "rule": h.rule_id, "language": h.language,
                "call_chain": [p.get("function") for p in h.data_flow if p.get("kind") == "call"],
                "data_flow": h.data_flow,
                "root_cause_key": f"FLOW|{h.context}|{h.function}|{h.rule_id}",
                "reachable": h.reachable, "heuristic": h.heuristic,
                "provenance": "INFERRED" if h.heuristic else "OBSERVED"})
