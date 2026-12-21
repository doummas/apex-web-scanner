from apex.core.context import ScanContext
from apex.core.registry import Registry, TestDef, TestRun, TestOutcome as O, coverage, outcome_for_status
from apex.core.scope import Scope, AuthorizationProfile


def test_outcome_for_status_covers_every_outcome():
    assert outcome_for_status("executed", findings=0) == O.NEGATIVE
    assert outcome_for_status("executed", findings=2) == O.POTENTIAL
    assert outcome_for_status("executed", findings=0, inconclusive=True) == O.INCONCLUSIVE
    assert outcome_for_status("inconclusive", findings=0) == O.INCONCLUSIVE
    assert outcome_for_status("inconclusive", findings=1) == O.POTENTIAL
    assert outcome_for_status("failed", findings=0) == O.ERROR
    assert outcome_for_status("blocked", findings=0) == O.BLOCKED
    assert outcome_for_status("skipped", findings=0) == O.NOT_TESTED
    assert outcome_for_status("not_applicable", findings=0) == O.NOT_TESTED
    assert outcome_for_status("PASS", findings=0) == O.NEGATIVE
    assert outcome_for_status("something-unknown", findings=0) == O.INCONCLUSIVE


def test_mark_records_assessment_outcome():
    ctx = ScanContext(scan_id="s1", target="http://127.0.0.1/", scope=Scope(
        allow_cidrs=["127.0.0.0/8"], authorization=AuthorizationProfile(authorized_by="t", confirmed=True)),
        client=None)
    ctx.mark("X-1", "executed", "", 0)
    ctx.mark("X-2", "executed", "", 3)
    ctx.mark("X-3", "blocked", "mode")
    ctx.mark("X-4", "inconclusive", "qps")
    ctx.mark("X-5", "failed", "boom")
    outcomes = {r.test_id: r.outcome for r in ctx.runs}
    assert outcomes == {"X-1": O.NEGATIVE, "X-2": O.POTENTIAL, "X-3": O.BLOCKED,
                        "X-4": O.INCONCLUSIVE, "X-5": O.ERROR}


def test_coverage_separates_inconclusive_from_executed():
    reg = Registry()
    for i in (1, 2, 3):
        reg.register(TestDef(id=f"T-{i}", name=str(i), domain="web", category="x"))
    runs = [TestRun(test_id="T-1", status="executed", findings=0),
            TestRun(test_id="T-2", status="inconclusive", detail="throttled"),
            TestRun(test_id="T-3", status="WEIRD")]
    cov = coverage(reg, runs)
    d = cov["domains"]["web"]
    assert d["executed"] == 1
    assert d["inconclusive"] == 1
    assert d["not_run"] == 1          # uppercase unknown status is not a pass
    assert d["applicable"] == 3
    assert cov["totals"]["inconclusive"] == 1
    reasons = " ".join(g["reason"] for g in d["gaps"])
    assert "inconclusive" in reasons
