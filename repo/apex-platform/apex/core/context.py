"""Scan context passed to every module."""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Any
from .client import ScopedClient
from .findings import Finding, FindingStore, VerificationPolicy, verify, VerificationResult
from .graph import AssetGraph
from .registry import REGISTRY, TestRun, TestStatus
from .scope import Scope, Mode
from .budget import ResourceBudget


@dataclass
class ScanContext:
    scan_id: str
    target: str
    scope: Scope
    client: ScopedClient | None
    graph: AssetGraph = field(default_factory=AssetGraph)
    store: FindingStore = field(default_factory=FindingStore)
    shared: dict[str, Any] = field(default_factory=dict)
    runs: list[TestRun] = field(default_factory=list)
    verifications: list[VerificationResult] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    log: logging.Logger = logging.getLogger("apex.scan")
    # Optional database engine, used by native source intelligence to load its
    # previous snapshot and persist lineage.  Not scan state.
    engine: Any = None
    budget: ResourceBudget | None = None

    # ---- test accounting ----
    def mark(self, test_id: str, status: str, detail: str = "", findings: int = 0) -> None:
        self.runs.append(TestRun(test_id=test_id, status=status, detail=detail, findings=findings))

    def test_allowed(self, test_id: str) -> bool:
        t = REGISTRY.get(test_id)
        if not t.implemented:
            self.mark(test_id, TestStatus.SKIPPED, "not implemented")
            return False
        if test_id in set(self.options.get("exclude_tests") or []):
            self.mark(test_id, TestStatus.SKIPPED, "excluded by options.exclude_tests")
            return False
        if not self.scope.allows(t.mode):
            self.mark(test_id, TestStatus.BLOCKED, f"requires mode {t.mode.name}, scope mode is {self.scope.mode.name}")
            return False
        # Inventory-aware dispatch is enabled after crawling has recorded what
        # actually exists.  The planner returns an explicit reason, which is
        # persisted instead of silently executing a test without its context.
        from ..planning import enforcement_decision
        allowed, reason = enforcement_decision(self, test_id)
        if not allowed:
            self.mark(test_id, TestStatus.SKIPPED, f"adaptive plan: {reason}")
            return False
        return True

    def report(self, f: Finding) -> Finding:
        """Register finding: look up rule, apply verification policy, dedupe, link to graph."""
        t = REGISTRY.tests.get(f.rule_id)
        policy = t.policy if t else VerificationPolicy()
        if t:
            f.cwe = f.cwe or t.cwe
            f.remediation = f.remediation or t.remediation
            f.limitations = f.limitations or t.limitations
            f.domain = t.domain
            f.test_conditions = f.test_conditions or t.detection_method
        stored = self.store.add(f)
        res = verify(stored, policy)
        res.finding_id = stored.id
        self.verifications.append(res)
        self.graph.attach_finding(stored.asset, stored.id)
        return stored
