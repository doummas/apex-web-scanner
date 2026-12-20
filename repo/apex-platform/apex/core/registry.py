"""Central, versioned security test registry.

Every test is registered with full metadata. `implemented=False` entries are
catalogue placeholders: they appear in coverage as gaps and never execute.
"""
from __future__ import annotations
import time
from typing import Awaitable, Callable
from pydantic import BaseModel, Field
from .findings import VerificationPolicy
from .scope import Mode

REGISTRY_VERSION = "2026.12.2"


class TestDef(BaseModel):
    __test__ = False
    id: str
    name: str
    domain: str                      # web, api, wordpress, network, cloud, identity, source, container, dns, ...
    category: str
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)
    asset_types: list[str] = Field(default_factory=list)
    preconditions: str = ""
    required_permissions: str = "none"
    mode: Mode = Mode.SAFE_ACTIVE
    detection_method: str = ""
    evidence_requirements: str = ""
    verification_criteria: str = ""
    false_positive_prevention: str = ""
    severity_methodology: str = ""
    confidence_methodology: str = ""
    remediation: str = ""
    limitations: str = ""
    rule_version: str = "1.0"
    last_updated: str = "2026-12-19"
    implemented: bool = True
    has_positive_negative_tests: bool = False   # set by test-suite metadata
    lab_only: bool = False
    manual_review: bool = False
    policy: VerificationPolicy = Field(default_factory=VerificationPolicy)


class Registry:
    def __init__(self) -> None:
        self.tests: dict[str, TestDef] = {}

    def register(self, t: TestDef) -> TestDef:
        if t.id in self.tests:
            raise ValueError(f"duplicate test id {t.id}")
        self.tests[t.id] = t
        return t

    def get(self, tid: str) -> TestDef:
        return self.tests[tid]

    def by_domain(self, domain: str) -> list[TestDef]:
        return [t for t in self.tests.values() if t.domain == domain]

    def domains(self) -> list[str]:
        return sorted({t.domain for t in self.tests.values()})

    def summary(self) -> dict:
        out: dict[str, dict[str, int]] = {}
        for t in self.tests.values():
            d = out.setdefault(t.domain, {"registered": 0, "implemented": 0, "tested": 0, "lab_only": 0, "manual": 0})
            d["registered"] += 1
            d["implemented"] += int(t.implemented)
            d["tested"] += int(t.implemented and t.has_positive_negative_tests)
            d["lab_only"] += int(t.lab_only)
            d["manual"] += int(t.manual_review)
        return out


REGISTRY = Registry()


def T(**kw) -> TestDef:
    """Define + register a test."""
    pol = kw.pop("policy", None)
    t = TestDef(**kw, **({"policy": pol} if pol else {}))
    return REGISTRY.register(t)


class TestStatus(str):
    EXECUTED = "executed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"


class TestRun(BaseModel):
    __test__ = False
    test_id: str
    status: str
    detail: str = ""
    findings: int = 0
    at: float = Field(default_factory=time.time)


def coverage(registry: Registry, runs: list[TestRun]) -> dict:
    """Coverage = executed / (applicable implemented tests). Per domain.
    A domain with zero findings is NOT reported as secure - only as covered/uncovered."""
    latest: dict[str, TestRun] = {}
    for r in runs:
        latest[r.test_id] = r
    domains: dict[str, dict] = {}
    for t in registry.tests.values():
        d = domains.setdefault(t.domain, dict(
            registered=0, implemented=0, executed=0, failed=0, blocked=0, skipped=0,
            not_applicable=0, not_run=0, manual_review=0, lab_only=0, findings=0, gaps=[]))
        d["registered"] += 1
        d["manual_review"] += int(t.manual_review)
        d["lab_only"] += int(t.lab_only)
        if not t.implemented:
            d["gaps"].append({"id": t.id, "name": t.name, "reason": "not implemented"})
            continue
        d["implemented"] += 1
        r = latest.get(t.id)
        if r is None:
            d["not_run"] += 1
            d["gaps"].append({"id": t.id, "name": t.name, "reason": "not run in this scan"})
            continue
        key = {"executed": "executed", "failed": "failed", "blocked": "blocked",
               "skipped": "skipped", "not_applicable": "not_applicable"}[r.status]
        d[key] += 1
        d["findings"] += r.findings
        if r.status in ("failed", "blocked", "skipped"):
            d["gaps"].append({"id": t.id, "name": t.name, "reason": f"{r.status}: {r.detail}"})
    for d in domains.values():
        applicable = d["executed"] + d["failed"] + d["blocked"] + d["skipped"] + d["not_run"]
        d["applicable"] = applicable
        d["coverage_pct"] = round(100 * d["executed"] / applicable, 1) if applicable else 0.0
        d["registered_coverage_pct"] = round(100 * d["executed"] / d["registered"], 1) if d["registered"] else 0.0
    tot = {k: sum(d[k] for d in domains.values()) for k in
           ("registered", "implemented", "executed", "failed", "blocked", "skipped", "not_applicable", "not_run", "findings")}
    return {"registry_version": REGISTRY_VERSION, "totals": tot, "domains": domains,
            "note": "Coverage counts successfully executed tests among applicable implemented tests. "
                    "No findings in a domain does not mean the domain is secure."}
