"""Findings, evidence, and the deterministic verification policy.

Central rule: a finding may only be CONFIRMED when its detection rule declares a
verification policy and the collected evidence satisfies it. Anything else is
downgraded. Confidence (how strong the evidence is) and severity (impact if true)
are separate. Confidence is ordinal, NOT a calibrated probability.
"""
from __future__ import annotations
import hashlib, re, time, uuid
from enum import Enum
from pydantic import BaseModel, Field


class State(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    INFORMATIONAL = "INFORMATIONAL"
    # Research states sit outside the confirmed/potential ladder. They exist so
    # hypotheses and independently reproduced candidates are visible without
    # ever being counted as confirmed vulnerabilities.
    RESEARCH_CANDIDATE = "RESEARCH_CANDIDATE"
    RESEARCH_VALIDATED = "RESEARCH_VALIDATED"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ReviewDisposition(str, Enum):
    """Analyst decision, kept separate from the detector's verification state."""
    OPEN = "open"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"
    DUPLICATE = "duplicate"
    RISK_ACCEPTED = "risk_accepted"


SEV_ORDER = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}

_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization|cookie|x-api-key|api[_-]?key|token|secret|password)(\"?\s*[:=]\s*\"?(?:(?:bearer|basic|token)\s+)?)([^\s\"',;]{6,})"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]


def redact(text: str, limit: int = 1500) -> str:
    """Remove credential-like values from evidence before persistence."""
    out = text[:limit]
    out = _SECRET_PATTERNS[0].sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", out)
    out = _SECRET_PATTERNS[1].sub("[REDACTED-AWS-KEY-ID]", out)
    return out


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    kind: str                       # http_exchange | dns | tls | source_snippet | version | note
    summary: str
    detail: str = ""                # redacted
    source: str = ""                # URL / file:line / resolver
    independent_key: str = ""       # evidence with distinct keys corroborate one another
    sha256: str = ""
    collected_at: float = Field(default_factory=time.time)
    redaction_applied: bool = False
    redacted_fields: list[str] = Field(default_factory=list)
    integrity_algorithm: str = "sha256"

    def seal(self) -> "Evidence":
        # Redact every free-text field before hashing.  The hash therefore covers
        # the sealed representation that reviewers actually see.
        changed: list[str] = []
        for field in ("summary", "detail", "source"):
            raw = getattr(self, field)
            sealed = redact(raw)
            if sealed != raw:
                changed.append(field)
            setattr(self, field, sealed)
        self.redaction_applied = bool(changed)
        self.redacted_fields = changed
        self.sha256 = hashlib.sha256((self.summary + self.detail + self.source).encode()).hexdigest()
        if not self.independent_key:
            self.independent_key = self.kind + ":" + self.source
        return self


# Evidence shapes that may support a hypothesis but cannot, by themselves,
# establish that a vulnerability is exploitable.  The quality gate enforces this
# centrally so a future detector cannot silently confirm one of these patterns.
NON_CONFIRMING_TAGS = {
    "reflection-only": "reflection or echo of controlled input",
    "version-only": "affected version or banner match without exploit evidence",
    "error-signature": "error-message differential only",
    "internal-entity-only": "internal DTD entity processing only",
    "stored-html-only": "stored HTML without browser execution",
    "parameter-name-only": "parameter-name heuristic only",
    "serialized-signature": "serialized-object signature only",
    "static-pattern": "static source pattern only",
    "header-reflection": "Host header reflection only",
}


class DetectionQuality(BaseModel):
    """Transparent quality assessment attached to every verified finding.

    These are rule-based checks, not calibrated probabilities.  A passing check
    means the stated evidence shape meets the rule's declared policy; it does not
    mean the finding is a true positive in the real world.
    """
    rule_id: str
    policy: dict = Field(default_factory=dict)
    status: str = "limited"                  # pass | limited | downgraded
    evidence_total: int = 0
    independent_evidence: int = 0
    evidence_kinds: list[str] = Field(default_factory=list)
    evidence_sources: int = 0
    checks: list[dict] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    confidence_basis: list[str] = Field(default_factory=list)
    original_state: State = State.POTENTIAL
    effective_state: State = State.POTENTIAL
    downgraded: bool = False
    note: str = "Checks are deterministic and rule-based; they are not calibrated probabilities."


class Finding(BaseModel):
    id: str = ""
    rule_id: str
    title: str
    asset: str
    component: str = ""
    category: str
    cwe: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)
    observation: str
    test_conditions: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    verification_method: str = ""
    state: State = State.POTENTIAL
    confidence: Confidence = Confidence.LOW
    severity: Severity = Severity.INFO
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    limitations: str = ""
    domain: str = "web"
    tags: list[str] = Field(default_factory=list)
    explanation: str = ""          # why this state/priority (filled by engine)
    first_seen: float = Field(default_factory=time.time)
    last_observed: float = 0.0
    review_disposition: ReviewDisposition = ReviewDisposition.OPEN
    quality_context: dict = Field(default_factory=dict)   # baseline/control observations supplied by a detector
    detection_quality: dict = Field(default_factory=dict) # filled by verify(); never a probability
    # Optional structured detail.  Reports show "Not recorded" when absent and
    # never synthesize values into these fields.
    risk: dict = Field(default_factory=dict)
    remediation_detail: dict = Field(default_factory=dict)
    # Structured source location and provenance for native source findings.
    source: dict = Field(default_factory=dict)

    def fingerprint(self) -> str:
        """Dedup key: same rule on same asset/component."""
        return hashlib.sha256(f"{self.rule_id}|{self.asset}|{self.component}".encode()).hexdigest()[:16]


class VerificationPolicy(BaseModel):
    """Declared per rule. Determines the highest state the rule may reach."""
    can_confirm: bool = False
    min_independent_evidence: int = 1
    deterministic: bool = False        # directly observable fact (e.g. header absent)
    static_only: bool = False          # static analysis never confirms on its own
    confirm_criteria: str = ""
    min_evidence_kinds: int = 0        # 0 = no diversity requirement beyond independent keys
    # Research validation always requires a human/independent reproduction review;
    # no automated rule may set this on its own.
    allows_research_validation: bool = False


class VerificationResult(BaseModel):
    finding_id: str
    from_state: State
    to_state: State
    reason: str
    independent_evidence: int


def _assess_quality(f: Finding, policy: VerificationPolicy, n_indep: int) -> tuple[DetectionQuality, str]:
    """Evaluate evidence shape and declared quality context.

    Returns the assessment and, when the gate must lower a claim, the reason.
    It never raises a state and never turns a hypothesis into a finding.
    """
    start = f.state
    checks: list[dict] = []
    limitations: list[str] = []
    basis: list[str] = []
    kinds = sorted({e.kind for e in f.evidence})
    sources = len({e.source for e in f.evidence if e.source})
    total = len(f.evidence)

    def check(cid: str, status: str, detail: str) -> None:
        checks.append({"id": cid, "status": status, "detail": detail})

    if total == 0:
        check("evidence.present", "fail", "no evidence attached")
        limitations.append("No evidence supports this finding.")
    else:
        check("evidence.present", "pass", f"{total} evidence item(s)")
    if n_indep < max(1, policy.min_independent_evidence):
        check("evidence.independence", "warn" if f.state != State.CONFIRMED else "fail",
              f"{n_indep} independent key(s); policy requires {max(1, policy.min_independent_evidence)}")
    else:
        check("evidence.independence", "pass", f"{n_indep} independent key(s) for {total} item(s)")
    if total > n_indep:
        check("evidence.correlation", "warn", f"{total - n_indep} item(s) share an independence key and are correlated")
        limitations.append("Repeated observations from the same evidence key are not independent confirmation.")
    if policy.min_evidence_kinds and len(kinds) < policy.min_evidence_kinds:
        check("evidence.diversity", "fail" if f.state == State.CONFIRMED else "warn",
              f"{len(kinds)} evidence kind(s); policy requires {policy.min_evidence_kinds}")
    elif len(kinds) > 1:
        check("evidence.diversity", "pass", f"evidence kinds: {', '.join(kinds)}")
    else:
        check("evidence.diversity", "info", f"single evidence kind: {kinds[0] if kinds else 'none'}")
    if total > 1 and sources == 1:
        check("evidence.sources", "warn", "all evidence comes from one source; corroboration is limited to that response")
        limitations.append("Multiple observations from one source are correlated, not independent sources.")
    elif sources > 1:
        check("evidence.sources", "pass", f"{sources} distinct evidence source(s)")

    bad_tags = sorted(set(f.tags) & set(NON_CONFIRMING_TAGS))
    if bad_tags:
        detail = "; ".join(f"{t}: {NON_CONFIRMING_TAGS[t]}" for t in bad_tags)
        check("claim.non_confirming_evidence", "fail" if f.state == State.CONFIRMED else "info", detail)
        if f.state == State.CONFIRMED:
            limitations.append("The observed evidence shape cannot establish exploitability: " + detail + ".")
    else:
        check("claim.evidence_shape", "pass", "no non-confirming-only evidence tag is present")

    ctx = f.quality_context or {}
    if "baseline_stable" in ctx:
        stable = bool(ctx.get("baseline_stable"))
        check("baseline.stability", "pass" if stable else "warn",
              "repeated baseline responses were stable" if stable else "baseline responses varied between samples")
        if not stable:
            limitations.append("Baseline responses were not stable; differential conclusions are weaker.")
    if ctx.get("control") in ("clean", "no_signature"):
        check("control.clean", "pass", "benign control did not show the tested signal")
    elif ctx.get("control") in ("dirty", "signature"):
        check("control.clean", "fail", "benign control also showed the tested signal")
        limitations.append("A benign control produced the same signal, so the differential is not specific.")
    if ctx.get("interference"):
        check("environment.interference", "warn", f"possible intermediary/WAF interference: {ctx['interference']}")
        limitations.append("An intermediary or WAF may have influenced the response.")
    if ctx.get("soft404"):
        check("baseline.soft404", "warn", "target returns success for nonexistent paths")
        limitations.append("A catch-all/soft-404 response weakens path-existence evidence.")

    # Quality downgrade rules.  These are deliberately narrow: they only block
    # confirmation when the finding itself declares an evidence shape that the
    # directive says cannot establish exploitation, or when a supplied control
    # invalidates the differential.
    gate_reason = ""
    if f.state == State.CONFIRMED:
        if bad_tags:
            gate_reason = "quality gate: non-confirming evidence cannot establish a confirmed vulnerability (" + ", ".join(bad_tags) + ")"
            f.state = State.POTENTIAL
        elif policy.min_evidence_kinds and len(kinds) < policy.min_evidence_kinds:
            gate_reason = f"quality gate: requires {policy.min_evidence_kinds} evidence kinds, found {len(kinds)}"
            f.state = State.POTENTIAL
        elif ctx.get("control") in ("dirty", "signature"):
            gate_reason = "quality gate: benign control reproduced the signal; differential is not specific"
            f.state = State.POTENTIAL
        elif ctx.get("baseline_stable") is False and f.category in ("injection", "exposure", "xxe"):
            gate_reason = "quality gate: unstable baseline prevents a reliable differential conclusion"
            f.state = State.POTENTIAL
        elif ctx.get("soft404") and f.category == "exposure":
            gate_reason = "quality gate: soft-404 behaviour is not controlled"
            f.state = State.POTENTIAL

    if f.state == State.CONFIRMED:
        basis.append("declared verification policy satisfied")
        if policy.deterministic:
            basis.append("deterministic observation")
    elif f.state == State.POTENTIAL:
        basis.append("hypothesis or limited observation; not independently verified")
    else:
        basis.append("observation without confirmation claim")
    if f.confidence == Confidence.HIGH and f.state != State.CONFIRMED:
        basis.append("confidence is ordinal, not a calibrated probability")

    status = "downgraded" if gate_reason else ("pass" if f.state == State.CONFIRMED else "limited")
    q = DetectionQuality(rule_id=f.rule_id, policy=policy.model_dump(mode="json"), status=status,
                         evidence_total=total, independent_evidence=n_indep, evidence_kinds=kinds,
                         evidence_sources=sources, checks=checks, limitations=limitations,
                         confidence_basis=basis, original_state=start, effective_state=f.state,
                         downgraded=bool(gate_reason))
    return q, gate_reason


def verify(f: Finding, policy: VerificationPolicy) -> VerificationResult:
    """Apply the quality gate and verification policy; downgrade unsupported claims.

    Never upgrades beyond the policy.  Every finding receives a transparent
    detection_quality assessment even when its state does not change.
    """
    n_indep = len({e.independent_key for e in f.evidence})
    start = f.state
    reason = "state unchanged"
    quality, gate_reason = _assess_quality(f, policy, n_indep)
    if gate_reason:
        reason = gate_reason
    if f.state in (State.RESEARCH_CANDIDATE, State.RESEARCH_VALIDATED):
        # Research states never pass through the confirmation ladder. A candidate
        # only reaches RESEARCH_VALIDATED with an explicit review policy and
        # corroborating independent evidence; a validated claim is still not a
        # confirmed vulnerability.
        if f.state == State.RESEARCH_VALIDATED:
            if policy.static_only or not policy.allows_research_validation:
                f.state = State.RESEARCH_CANDIDATE
                reason = "research validation requires explicit reproduction review; downgraded to candidate"
            elif n_indep < max(1, policy.min_independent_evidence):
                f.state = State.RESEARCH_CANDIDATE
                reason = f"research validation needs {max(1, policy.min_independent_evidence)} independent reproductions, has {n_indep}"
            else:
                reason = "research validation criteria met; not a confirmed vulnerability"
        elif not f.evidence:
            reason = "research candidate recorded without evidence"
        quality.effective_state = f.state
        quality.status = "downgraded" if quality.downgraded else "limited"
        f.detection_quality = quality.model_dump(mode="json")
        f.verification_method = f.verification_method or "research review"
        f.explanation = f"{f.state.value}: {reason}. Independent evidence items: {n_indep}."
        return VerificationResult(finding_id=f.id, from_state=start, to_state=f.state, reason=reason,
                                  independent_evidence=n_indep)
    if f.state == State.CONFIRMED:
        if not policy.can_confirm or policy.static_only:
            f.state, reason = State.POTENTIAL, "rule is not permitted to confirm (static/heuristic)"
        elif not f.evidence:
            f.state, reason = State.POTENTIAL, "no evidence attached"
        elif n_indep < policy.min_independent_evidence and not policy.deterministic:
            f.state, reason = State.POTENTIAL, (
                f"needs {policy.min_independent_evidence} independent evidence items, has {n_indep}")
        else:
            reason = f"verification criteria met: {policy.confirm_criteria or 'deterministic observation'}"
    if f.state == State.POTENTIAL and not f.evidence:
        f.state, reason = State.INFORMATIONAL, "no supporting evidence; recorded as observation only"
    if f.state != State.CONFIRMED and f.confidence == Confidence.HIGH and (not policy.deterministic or quality.downgraded):
        f.confidence = Confidence.MEDIUM
    # Reflect any state/confidence adjustment made after the initial assessment.
    quality.effective_state = f.state
    quality.status = "downgraded" if quality.downgraded else ("pass" if f.state == State.CONFIRMED else "limited")
    if quality.downgraded:
        quality.limitations.append("Confirmation was withheld by the central detection-quality gate.")
    f.detection_quality = quality.model_dump(mode="json")
    f.verification_method = f.verification_method or policy.confirm_criteria
    f.explanation = f"{f.state.value}: {reason}. Independent evidence items: {n_indep}."
    return VerificationResult(finding_id=f.id, from_state=start, to_state=f.state, reason=reason,
                              independent_evidence=n_indep)


class FindingStore:
    """In-scan collection with deduplication and corroboration merging."""

    def __init__(self) -> None:
        self._by_fp: dict[str, Finding] = {}

    def add(self, f: Finding) -> Finding:
        for e in f.evidence:
            e.seal()
        fp = f.fingerprint()
        if fp in self._by_fp:
            ex = self._by_fp[fp]
            seen = {e.sha256 for e in ex.evidence}
            for e in f.evidence:
                if e.sha256 not in seen:
                    ex.evidence.append(e)
            if SEV_ORDER[f.severity] > SEV_ORDER[ex.severity]:
                ex.severity = f.severity
            if f.state == State.CONFIRMED and ex.state != State.CONFIRMED:
                ex.state = State.CONFIRMED
            elif f.state == State.RESEARCH_VALIDATED and ex.state == State.RESEARCH_CANDIDATE:
                ex.state = State.RESEARCH_VALIDATED
            return ex
        f.id = "APX-" + fp[:10].upper()
        self._by_fp[fp] = f
        return f

    def all(self) -> list[Finding]:
        return sorted(self._by_fp.values(), key=lambda x: (-SEV_ORDER[x.severity], x.rule_id, x.asset))
