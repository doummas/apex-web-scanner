"""Scan context passed to every module."""
from __future__ import annotations
import asyncio, logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from .client import ScopedClient, TargetThrottled
from .findings import Finding, FindingStore, VerificationPolicy, verify, VerificationResult
from .graph import AssetGraph
from .registry import REGISTRY, TestRun, TestStatus, outcome_for_status
from .scope import Scope, Mode
from .budget import ResourceBudget


def _current_task() -> Any:
    """The running task, or None when called outside an event loop."""
    try:
        return asyncio.current_task()
    except RuntimeError:
        return None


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
    # Optional OAST provider (loopback callback service) configured for this scan.
    oast: Any = None
    # Throttle accounting is per asynchronous task. Checks run sequentially in
    # a module task, so the count since that task's previous mark tells whether
    # this test met a throttling target. Concurrent modules do not taint each
    # other's results.
    throttle_events: int = 0
    _throttle_by_task: dict[Any, int] = field(default_factory=dict)
    _mark_snapshot: dict[Any, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.client is not None:
            self.client.on_throttle = self.note_throttle

    # ---- test accounting ----
    def note_throttle(self, detail: str = "") -> None:
        """Record that the target signalled overload (429/503) in this task."""
        task = _current_task()
        self.throttle_events += 1
        self._throttle_by_task[task] = self._throttle_by_task.get(task, 0) + 1
        self.shared["target_throttled"] = True
        notes = self.shared.setdefault("throttle_notes", [])
        if len(notes) < 50:
            notes.append((detail or "target signalled 429/503")[:300])

    def mark(self, test_id: str, status: str, detail: str = "", findings: int = 0) -> None:
        task = _current_task()
        observed = self._throttle_by_task.get(task, 0)
        previous = self._mark_snapshot.get(task, 0)
        self._mark_snapshot[task] = observed
        # A probe that met an overload signal did not get a complete view of
        # the target. A zero-finding result is therefore inconclusive, never
        # a clean negative. Findings keep their outcome.
        key = (status or "").strip().lower()
        if findings == 0 and key in ("executed", "not_applicable") and observed > previous:
            status = "inconclusive"
            detail = ((detail + "; ") if detail else "") + \
                     "target throttled one or more probes; a zero-finding result is not conclusive"
        outcome = outcome_for_status(status, findings=findings)
        self.runs.append(TestRun(test_id=test_id, status=status, detail=detail, findings=findings,
                                 outcome=outcome))

    async def guarded(self, test_id: str, fn: Callable[..., Awaitable[Any]], *args, **kwargs) -> Any:
        """Run one check so a throttled probe can never end as a clean run.

        Most checks swallow transport errors and mark themselves; their mark is
        converted by the throttle window above. This wrapper covers checks that
        let TargetThrottled propagate, by recording an explicit inconclusive run.
        """
        before = len(self.runs)
        try:
            return await fn(*args, **kwargs)
        except TargetThrottled as e:
            self.note_throttle(str(e))
            if not any(r.test_id == test_id for r in self.runs[before:]):
                self.mark(test_id, "inconclusive",
                          f"target throttled the probe ({e}); absence of a finding is not proof")
            return None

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
