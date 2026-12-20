"""Responsible disclosure and CVE record-keeping with hard human gates.

Nothing here contacts a vendor, publishes content or assigns a CVE. It records
state, drafts reports from complete candidates, and refuses transitions that
skip review. A CVE identifier is stored only when an authorized assigner
supplies one; APEX never generates or guesses identifiers.
"""
from __future__ import annotations
import re
import time
from dataclasses import dataclass, field
from enum import Enum

from .models import Outcome, ResearchCandidate

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class DisclosureState(str, Enum):
    DRAFT = "draft"
    READY_FOR_REVIEW = "ready_for_review"
    APPROVED_TO_CONTACT = "approved_to_contact"
    VENDOR_CONTACTED = "vendor_contacted"
    VENDOR_RESPONDED = "vendor_responded"
    FIX_COORDINATED = "fix_coordinated"
    PUBLIC_DISCLOSURE_APPROVED = "public_disclosure_approved"
    PUBLISHED = "published"
    CLOSED = "closed"
    WITHDRAWN = "withdrawn"


TRANSITIONS = {
    DisclosureState.DRAFT: {DisclosureState.READY_FOR_REVIEW, DisclosureState.WITHDRAWN},
    DisclosureState.READY_FOR_REVIEW: {DisclosureState.APPROVED_TO_CONTACT, DisclosureState.DRAFT, DisclosureState.WITHDRAWN},
    DisclosureState.APPROVED_TO_CONTACT: {DisclosureState.VENDOR_CONTACTED, DisclosureState.WITHDRAWN},
    DisclosureState.VENDOR_CONTACTED: {DisclosureState.VENDOR_RESPONDED, DisclosureState.CLOSED, DisclosureState.WITHDRAWN},
    DisclosureState.VENDOR_RESPONDED: {DisclosureState.FIX_COORDINATED, DisclosureState.CLOSED, DisclosureState.WITHDRAWN},
    DisclosureState.FIX_COORDINATED: {DisclosureState.PUBLIC_DISCLOSURE_APPROVED, DisclosureState.CLOSED},
    DisclosureState.PUBLIC_DISCLOSURE_APPROVED: {DisclosureState.PUBLISHED},
    DisclosureState.PUBLISHED: {DisclosureState.CLOSED},
    DisclosureState.CLOSED: set(),
    DisclosureState.WITHDRAWN: set(),
}


@dataclass
class TimelineEntry:
    at: float
    actor: str
    action: str
    note: str = ""


@dataclass
class DisclosureRecord:
    id: str
    candidate_id: str
    state: DisclosureState = DisclosureState.DRAFT
    vendor: str = ""
    contact: str = ""
    summary: str = ""
    timeline: list[TimelineEntry] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    approved_by: str = ""
    publication_approved_by: str = ""

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["state"] = self.state.value
        d["timeline"] = [t.__dict__ for t in self.timeline]
        return d


class DisclosureError(ValueError):
    pass


def build_disclosure(cand: ResearchCandidate, *, vendor: str, contact: str, actor: str) -> DisclosureRecord:
    """Draft a disclosure only for a reproduced candidate with a complete record."""
    if cand.outcome not in (Outcome.REPRODUCIBLE, Outcome.POTENTIAL_NOVEL, Outcome.CONFIRMED_NOVEL):
        raise DisclosureError("only a reproduced candidate can be drafted for disclosure; current outcome is " + cand.outcome.value)
    if not cand.reproduction.complete():
        raise DisclosureError("reproduction record is incomplete (method, observed result, input hash and performer are required)")
    if cand.novelty == "unassessed":
        raise DisclosureError("check known advisories before drafting a disclosure")
    if cand.report_completeness() < 0.8:
        raise DisclosureError(f"report completeness is {cand.report_completeness():.0%}; fill the missing hypothesis fields first")
    if not vendor or not contact:
        raise DisclosureError("vendor and security contact are required")
    h = cand.hypothesis
    summary = (
        f"{h.title}\n\nComponent: {h.component}\nFile: {h.file}:{h.line} ({h.function})\n"
        f"CWE: {', '.join(h.cwe)}\nTrust boundary: {h.trust_boundary}\n"
        f"Observed: {cand.reproduction.observed}\nMethod: {cand.reproduction.method}\n"
        f"Input SHA-256: {cand.reproduction.input_sha256}\n"
        f"Potential impact: {h.potential_impact}\n"
        f"Remediation: apply context-appropriate validation and add a regression test.\n"
    )
    rec = DisclosureRecord(id="DR-" + __import__("hashlib").sha256(f"{cand.id}|{time.time()}".encode()).hexdigest()[:14].upper(),
                           candidate_id=cand.id, vendor=vendor, contact=contact, summary=summary)
    rec.timeline.append(TimelineEntry(time.time(), actor, "drafted", "Draft created; nothing has been sent."))
    return rec


def transition(rec: DisclosureRecord, new_state: DisclosureState, *, actor: str, note: str = "") -> DisclosureRecord:
    """Move a record along the allowed graph. Consequential steps need a note and actor."""
    if not actor:
        raise DisclosureError("an attributed actor is required for every state change")
    if new_state not in TRANSITIONS[rec.state]:
        raise DisclosureError(f"transition {rec.state.value} -> {new_state.value} is not permitted")
    if new_state in (DisclosureState.APPROVED_TO_CONTACT, DisclosureState.PUBLIC_DISCLOSURE_APPROVED,
                     DisclosureState.PUBLISHED) and not note:
        raise DisclosureError(f"{new_state.value} requires a written approval note")
    if new_state == DisclosureState.APPROVED_TO_CONTACT and not rec.approved_by:
        raise DisclosureError("contact approval must be recorded with approve_contact() first")
    if new_state in (DisclosureState.PUBLIC_DISCLOSURE_APPROVED, DisclosureState.PUBLISHED) and not rec.publication_approved_by:
        raise DisclosureError("public disclosure requires a recorded publication approval")
    rec.state = new_state
    rec.updated_at = time.time()
    rec.timeline.append(TimelineEntry(rec.updated_at, actor, new_state.value, note))
    return rec


def approve_contact(rec: DisclosureRecord, *, approver: str, rationale: str) -> DisclosureRecord:
    if rec.state != DisclosureState.READY_FOR_REVIEW:
        raise DisclosureError("contact approval requires a record in ready_for_review")
    if not approver or not rationale:
        raise DisclosureError("approver and rationale are required")
    rec.approved_by = approver
    rec.timeline.append(TimelineEntry(time.time(), approver, "contact_approved", rationale[:500]))
    rec.updated_at = time.time()
    return rec


def approve_publication(rec: DisclosureRecord, *, approver: str, rationale: str) -> DisclosureRecord:
    if rec.state != DisclosureState.FIX_COORDINATED:
        raise DisclosureError("publication approval requires a coordinated fix or an agreed disclosure date")
    if not approver or not rationale:
        raise DisclosureError("approver and rationale are required")
    rec.publication_approved_by = approver
    rec.timeline.append(TimelineEntry(time.time(), approver, "publication_approved", rationale[:500]))
    rec.updated_at = time.time()
    return rec


def publication_ready(rec: DisclosureRecord) -> bool:
    """A record may be published only with both approvals and the right state."""
    return bool(rec.state == DisclosureState.PUBLIC_DISCLOSURE_APPROVED and rec.publication_approved_by)


class CveState(str, Enum):
    REQUESTED = "requested"
    ASSIGNED = "assigned"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"
    PUBLISHED = "published"


@dataclass
class CveRecord:
    id: str
    candidate_id: str
    state: CveState = CveState.REQUESTED
    cve_id: str | None = None
    cna: str = ""
    requested_at: float = field(default_factory=time.time)
    assigned_at: float | None = None
    notes: str = ""

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["state"] = self.state.value
        return d


def request_cve(cand: ResearchCandidate, *, cna: str, actor: str) -> CveRecord:
    """Record an intent to request a CVE. No identifier exists yet."""
    if cand.outcome not in (Outcome.REPRODUCIBLE, Outcome.POTENTIAL_NOVEL, Outcome.CONFIRMED_NOVEL):
        raise DisclosureError("only a reproduced candidate can be submitted for a CVE")
    if not cand.reproduction.complete():
        raise DisclosureError("a complete reproduction is required before requesting a CVE")
    if not cna or not actor:
        raise DisclosureError("CNA and actor are required")
    return CveRecord(id="CV-" + __import__("hashlib").sha256(f"{cand.id}|{time.time()}".encode()).hexdigest()[:14].upper(),
                     candidate_id=cand.id, cna=cna, notes=f"Request prepared by {actor}; no identifier assigned.")


def assign_cve(rec: CveRecord, cve_id: str, *, assigned_by: str, evidence: str) -> CveRecord:
    """Record an identifier only after an authorized party has assigned it."""
    if rec.state != CveState.REQUESTED:
        raise DisclosureError(f"cannot assign an identifier to a record in state {rec.state.value}")
    if not CVE_RE.match(cve_id or ""):
        raise DisclosureError("identifier must look like CVE-YYYY-NNNN; APEX does not invent identifiers")
    if not assigned_by or not evidence:
        raise DisclosureError("assignment requires the assigning authority and evidence of assignment")
    rec.cve_id = cve_id
    rec.state = CveState.ASSIGNED
    rec.assigned_at = time.time()
    rec.notes = (rec.notes + f" Assigned by {assigned_by}: {evidence[:300]}").strip()
    return rec


def reject_cve(rec: CveRecord, *, reason: str, actor: str) -> CveRecord:
    if rec.state != CveState.REQUESTED:
        raise DisclosureError("only a requested record can be rejected")
    if not reason or not actor:
        raise DisclosureError("reason and actor are required")
    rec.state = CveState.REJECTED
    rec.notes = (rec.notes + f" Rejected by {actor}: {reason[:300]}").strip()
    return rec
