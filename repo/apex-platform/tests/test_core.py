import asyncio, httpx, pytest
from apex.core.scope import Scope, Mode, OutOfScope, EmergencyStop, AuthorizationProfile, trigger_emergency_stop
from apex.core.client import ScopedClient
from apex.core.findings import Finding, Evidence, State, Severity, Confidence, VerificationPolicy, verify, FindingStore, redact
from apex.core.registry import REGISTRY, T, coverage, TestRun, outcome_for_status
from apex.core.orchestrator import Orchestrator, Module
from apex.core.graph import AssetGraph
from apex.core.risk import prioritize, RiskContext
from tests.conftest import lab_scope


from types import SimpleNamespace
CTX = SimpleNamespace(scan_id='t1')


def mk_scope(**kw):
    base = dict(allow_domains=["example.com"], authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


# ---------------- scope ----------------
def test_scope_exact_and_exclusions():
    s = mk_scope(exclude_domains=["admin.example.com"])
    s.check_url("https://example.com/")
    with pytest.raises(OutOfScope):
        s.check_url("https://evil.com/")
    with pytest.raises(OutOfScope):
        s.check_url("https://sub.example.com/")          # no inheritance by default
    s2 = mk_scope(include_subdomains=True, exclude_domains=["admin.example.com"])
    s2.check_url("https://sub.example.com/")
    with pytest.raises(OutOfScope):
        s2.check_url("https://admin.example.com/")
    with pytest.raises(OutOfScope):
        s2.check_url("https://x.admin.example.com/")     # exclusions inherit


def test_scope_cidr_ports_scheme():
    s = Scope(allow_cidrs=["10.0.0.0/24"], exclude_cidrs=["10.0.0.5/32"], allow_ports=[80])
    s.check_url("http://10.0.0.7/")
    for u in ("http://10.0.0.5/", "http://10.0.1.1/", "http://10.0.0.7:8080/", "ftp://10.0.0.7/"):
        with pytest.raises(OutOfScope):
            s.check_url(u)


def test_scope_requires_allowlist_and_authorization():
    with pytest.raises(ValueError):
        Scope()
    with pytest.raises(OutOfScope):
        Scope(allow_domains=["a.com"]).require_authorization()
    with pytest.raises(OutOfScope):
        Scope(allow_domains=["a.com"], authorization=AuthorizationProfile(authorized_by="x", confirmed=False)).require_authorization()
    with pytest.raises(ValueError):
        Scope(allow_domains=["a.com"], max_rps=500)


def test_mode_gating():
    assert Scope(allow_domains=["a.com"], mode=Mode.PASSIVE).allows(Mode.PASSIVE)
    assert not Scope(allow_domains=["a.com"], mode=Mode.PASSIVE).allows(Mode.SAFE_ACTIVE)
    assert not Scope(allow_domains=["a.com"], mode=Mode.AUTHENTICATED_AUDIT).allows(Mode.LAB_ONLY)
    assert Scope(allow_domains=["a.com"], mode=Mode.LAB_ONLY).allows(Mode.LAB_ONLY)


# ---------------- client ----------------
def _transport(handler):
    return httpx.MockTransport(handler)


def test_client_refuses_out_of_scope_and_redirect_escape():
    seen = []

    def h(req):
        seen.append(str(req.url))
        if req.url.host == "example.com":
            return httpx.Response(302, headers={"Location": "https://evil.com/x"})
        return httpx.Response(200, text="evil")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=_transport(h))
        with pytest.raises(OutOfScope):
            await c.get("https://other.com/")
        r = await c.request("GET", "https://example.com/", follow=True)
        assert r.status == 302                      # redirect out of scope is returned, never followed
        await c.aclose()
    asyncio.run(go())
    assert seen == ["https://example.com/"]            # the out-of-scope hop was never requested


def test_client_budget_and_emergency_stop():
    def h(req):
        return httpx.Response(200, text="ok")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50, max_requests_per_target=2), transport=_transport(h))
        await c.get("https://example.com/a"); await c.get("https://example.com/b")
        with pytest.raises(OutOfScope):
            await c.get("https://example.com/c")
        c2 = ScopedClient(mk_scope(max_rps=50), transport=_transport(h))
        trigger_emergency_stop()
        with pytest.raises(EmergencyStop):
            await c2.get("https://example.com/")
    asyncio.run(go())


def test_client_rate_limit_enforced():
    import time

    def h(req):
        return httpx.Response(200, text="ok")

    async def go():
        c = ScopedClient(mk_scope(max_rps=10), transport=_transport(h))
        t = time.monotonic()
        for i in range(6):
            await c.get(f"https://example.com/{i}")
        return time.monotonic() - t
    assert asyncio.run(go()) >= 0.45      # 5 gaps at 0.1s


# ---------------- findings ----------------
def _f(**kw):
    base = dict(rule_id="X-1", title="t", asset="a", component="c", category="x", observation="o",
                evidence=[Evidence(kind="http_exchange", summary="s", independent_key="k1")], state=State.CONFIRMED,
                confidence=Confidence.HIGH, severity=Severity.MEDIUM, remediation="fix")
    base.update(kw)
    return Finding(**base)


def test_verify_downgrades_static_and_unsupported():
    f = _f()
    r = verify(f, VerificationPolicy(can_confirm=True, static_only=True))
    assert f.state == State.POTENTIAL and r.to_state == State.POTENTIAL
    f = _f(evidence=[])
    verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
    assert f.state == State.INFORMATIONAL          # confirmed w/o evidence -> potential -> informational
    f = _f()
    verify(f, VerificationPolicy(can_confirm=True, min_independent_evidence=2))
    assert f.state == State.POTENTIAL
    f = _f(evidence=[Evidence(kind="a", summary="1", independent_key="k1"), Evidence(kind="b", summary="2", independent_key="k2")])
    verify(f, VerificationPolicy(can_confirm=True, min_independent_evidence=2))
    assert f.state == State.CONFIRMED


def test_verify_never_upgrades():
    f = _f(state=State.POTENTIAL)
    verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
    assert f.state == State.POTENTIAL


def test_confidence_independent_of_severity():
    f = _f(severity=Severity.CRITICAL, confidence=Confidence.LOW, state=State.POTENTIAL)
    verify(f, VerificationPolicy())
    assert f.severity == Severity.CRITICAL and f.confidence == Confidence.LOW


def test_store_dedupes_and_merges_evidence():
    st = FindingStore()
    a = st.add(_f())
    b = st.add(_f(evidence=[Evidence(kind="http_exchange", summary="other", independent_key="k2")]))
    assert a is b and len(st.all()) == 1 and len(a.evidence) == 2


def test_redaction():
    assert "hunter2hunter2" not in redact("password=hunter2hunter2")
    assert "AKIAIOSFODNN7EXAMPLE" not in redact("k AKIAIOSFODNN7EXAMPLE")
    assert "Authorization" in redact("Authorization: Bearer abcdefghijkl") and "abcdefghijkl" not in redact("Authorization: Bearer abcdefghijkl")


def test_evidence_hash_stable():
    e = Evidence(kind="a", summary="s", detail="d").seal()
    assert len(e.sha256) == 64


# ---------------- registry / coverage ----------------
def test_registry_metadata_complete():
    impl = [t for t in REGISTRY.tests.values() if t.implemented]
    assert len(REGISTRY.tests) >= len(impl) > 40
    for t in impl:
        assert t.detection_method and t.remediation and t.false_positive_prevention and t.verification_criteria, t.id
        assert t.rule_version and t.policy is not None


def test_coverage_excludes_unimplemented_and_na():
    runs = [TestRun(test_id="DNS-001", status="executed"), TestRun(test_id="DNS-002", status="not_applicable"), TestRun(test_id="DNS-003", status="failed", detail="x")]
    c = coverage(REGISTRY, runs)
    d = c["domains"]["dns"]
    assert d["executed"] == 1 and d["not_applicable"] == 1 and d["failed"] == 1
    assert d["coverage_pct"] == 50.0                 # 1 executed of 2 applicable (n/a excluded)
    assert "does not mean" in c["note"]
    assert any(g["reason"].startswith("failed") for g in d["gaps"])
    assert c["totals"]["registered"] >= c["totals"]["implemented"]


def test_coverage_tolerates_uppercase_and_unknown_statuses():
    """coverage() must not crash on statuses modules emit in different case."""
    T(id="Z-COV-001", name="cov1", domain="web", category="x")
    T(id="Z-COV-002", name="cov2", domain="web", category="x")
    T(id="Z-COV-003", name="cov3", domain="web", category="x")
    T(id="Z-COV-004", name="cov4", domain="web", category="x")
    T(id="Z-COV-005", name="cov5", domain="web", category="x")
    runs = [
        TestRun(test_id="Z-COV-001", status="executed"),
        TestRun(test_id="Z-COV-002", status="SKIPPED"),
        TestRun(test_id="Z-COV-003", status="ERROR"),
        TestRun(test_id="Z-COV-004", status="PASS"),
        TestRun(test_id="Z-COV-005", status="made-up-status"),
    ]
    d = coverage(REGISTRY, runs)["domains"]["web"]
    assert d["executed"] == 2          # executed + PASS
    assert d["skipped"] == 1
    # The two problem statuses are gaps; the rest of the domain is unaffected.
    gap_ids = {g["id"] for g in d["gaps"]}
    assert "Z-COV-003" in gap_ids and "Z-COV-005" in gap_ids
    # ERROR and the unknown status are not counted as executed or skipped.
    assert d["executed"] + d["skipped"] + d["not_run"] + d["failed"] + d["blocked"] + d["not_applicable"] == d["applicable"]


def test_outcome_for_status_never_claims_clean_on_unknown():
    assert outcome_for_status("executed", findings=0) == "NEGATIVE"
    assert outcome_for_status("executed", findings=2) == "POTENTIAL"
    assert outcome_for_status("executed", findings=0, inconclusive=True) == "INCONCLUSIVE"
    assert outcome_for_status("failed", findings=0) == "ERROR"
    assert outcome_for_status("ERROR", findings=3) == "ERROR"
    assert outcome_for_status("blocked", findings=0) == "BLOCKED"
    assert outcome_for_status("skipped", findings=0) == "NOT_TESTED"
    assert outcome_for_status("not_applicable", findings=0) == "NOT_TESTED"
    # A status the engine does not know is not evidence of a clean result.
    assert outcome_for_status("made-up-status", findings=0) == "INCONCLUSIVE"
    assert outcome_for_status("made-up-status", findings=4) == "INCONCLUSIVE"


# ---------------- orchestrator ----------------
def test_orchestrator_isolation_and_dependencies():
    order = []

    async def ok(ctx): order.append("ok")
    async def bad(ctx): raise RuntimeError("boom")
    async def dep(ctx): order.append("dep")
    async def indep(ctx): order.append("indep")
    o = Orchestrator([Module("bad", bad), Module("ok", ok), Module("dep", dep, depends_on=["bad"]), Module("indep", indep, optional_deps=["bad"])])
    asyncio.run(o.run(CTX))
    assert "ok" in order and "indep" in order and "dep" not in order
    assert o.status["bad"] == "failed" and o.status["dep"] == "skipped" and "boom" in o.errors["bad"]


def test_orchestrator_cycle_and_unknown_dep():
    async def f(ctx): ...
    with pytest.raises(ValueError):
        Orchestrator([Module("a", f, depends_on=["b"]), Module("b", f, depends_on=["a"])])
    with pytest.raises(ValueError):
        Orchestrator([Module("a", f, depends_on=["zzz"])])


def test_orchestrator_cancel_and_timeout():
    async def slow(ctx): await asyncio.sleep(30)
    async def quick(ctx): ...

    async def go():
        o = Orchestrator([Module("slow", slow), Module("after", quick, depends_on=["slow"])])
        t = asyncio.create_task(o.run(CTX))
        await asyncio.sleep(0.2); o.cancel()
        await asyncio.wait_for(t, 5)
        return o
    o = asyncio.run(go())
    assert o.status["slow"] == "cancelled"
    o2 = Orchestrator([Module("slow", slow, timeout=0.2)])
    asyncio.run(o2.run(CTX))
    assert o2.status["slow"] == "failed" and "timeout" in o2.errors["slow"].lower()


# ---------------- graph / risk ----------------
def test_graph_roundtrip_and_diff():
    g = AssetGraph()
    d = g.upsert("domain", "example.com", source="x")
    g.upsert("ip", "1.2.3.4", source="dns", parent=d.id)
    g.relate(d.id, g.find("ip", "1.2.3.4").id, "resolves_to", "dns")
    g2 = AssetGraph.from_json(g.to_json())
    assert g2.find("ip", "1.2.3.4") and len(g2.relations) == len(g.relations) == 2
    g2.upsert("domain", "new.example.com", source="ct")
    diff = g.diff(g2)
    assert any("new.example.com" in str(x) for x in diff.values()) or diff


def test_risk_unknown_kev_is_not_false():
    p = prioritize(_f(cve=["CVE-2020-1"]), RiskContext(cvss=9.8, kev=None))
    assert any("unknown" in r.lower() for r in p.reasons)
    p2 = prioritize(_f(cve=["CVE-2020-1"]), RiskContext(kev=True))
    assert p2.priority < prioritize(_f(cve=["CVE-2020-1"]), RiskContext(kev=False)).priority   # P1 < P3 lexically


def test_shared_resource_budget_accounts_browser_and_http_traffic():
    from apex.core.budget import ResourceBudget
    events = []
    budget = ResourceBudget(2, audit=lambda ev, d: events.append((ev, d)))
    budget.acquire("https://example.com/browser", "browser")
    budget.acquire("https://example.com/http", "http")
    with pytest.raises(OutOfScope):
        budget.acquire("https://example.com/third", "http")
    snapshot = budget.snapshot()
    assert snapshot["counts_by_host"] == {"example.com": 2}
    assert snapshot["total_acquired"] == 2 and snapshot["blocked"] == 1
    assert [e["source"] for e in snapshot["events"]] == ["browser", "http"]
    assert events and events[0][0] == "resource_budget_exhausted"
    assert "shared" in snapshot["policy"]


def test_http_client_consumes_the_supplied_shared_budget():
    from apex.core.budget import ResourceBudget

    def h(req):
        return httpx.Response(200, text="ok")

    async def go():
        budget = ResourceBudget(2)
        budget.acquire("https://example.com/pre", "browser")
        c = ScopedClient(mk_scope(max_rps=50), transport=_transport(h), budget=budget)
        await c.get("https://example.com/http")
        with pytest.raises(OutOfScope):
            await c.get("https://example.com/blocked")
        await c.aclose()
        return budget.snapshot()
    snap = asyncio.run(go())
    assert snap["counts_by_host"] == {"example.com": 2}
    assert [e["source"] for e in snap["events"]] == ["browser", "http"]


def test_orchestrator_classifies_httpx_timeout():
    import httpx

    async def boom(ctx):
        raise httpx.ReadTimeout("read timed out")

    o = Orchestrator([Module("m", boom)])
    asyncio.run(o.run(CTX))
    assert o.status["m"] == "failed"
    assert "ReadTimeout" in o.errors["m"]
