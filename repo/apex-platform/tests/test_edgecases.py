"""Module 25 edge-case probes, including anomaly versus vulnerability separation."""
import asyncio

import pytest

from apex import catalogue
from apex.core.client import ScopedClient
from apex.core.context import ScanContext
from apex.core.scope import AuthorizationProfile, Mode, Scope
from apex.edgecases import engine
from apex.edgecases.lab import EdgeLabServer
from apex.scanner import run_scan


@pytest.fixture
def edge_lab():
    s = EdgeLabServer("edge-vuln").start()
    yield s
    s.stop()


@pytest.fixture
def edge_clean():
    s = EdgeLabServer("edge-clean").start()
    yield s
    s.stop()


def _scope() -> Scope:
    return Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.LAB_ONLY, max_rps=50, max_concurrency=10,
                 authorization=AuthorizationProfile(authorized_by="pytest", reference="edge-lab", confirmed=True))


def _run(url: str) -> ScanContext:
    catalogue.load()
    async def go():
        client = ScopedClient(_scope())
        ctx = ScanContext(scan_id="edge", target=url, scope=_scope(), client=client)
        await engine.run(ctx)
        await client.aclose()
        return ctx
    return asyncio.run(go())


def test_vulnerable_lab_reports_property_violations_and_anomaly(edge_lab):
    ctx = _run(edge_lab.url)
    by_rule = {f.rule_id: f for f in ctx.store.all()}
    assert {"EDGE-STATE-001", "EDGE-AUTHZ-001", "EDGE-PARSE-001", "EDGE-RACE-001"} <= set(by_rule)
    assert all(by_rule[r].state.value == "CONFIRMED" for r in
               ("EDGE-STATE-001", "EDGE-AUTHZ-001", "EDGE-PARSE-001", "EDGE-RACE-001"))
    anomaly = by_rule["EDGE-CACHE-001"]
    assert anomaly.state.value == "INFORMATIONAL"
    assert "not-a-vulnerability" in anomaly.tags
    assert ctx.shared["edge_research"]["findings"] == 4
    assert ctx.shared["edge_research"]["anomalies"] == 1


def test_clean_lab_has_no_findings(edge_clean):
    ctx = _run(edge_clean.url)
    assert ctx.store.all() == []
    assert ctx.shared["edge_research"]["findings"] == 0


def test_probe_refuses_non_lab_scope(edge_lab):
    catalogue.load()
    scope = Scope(allow_domains=["127.0.0.1"], mode=Mode.SAFE_ACTIVE,
                  authorization=AuthorizationProfile(authorized_by="pytest", confirmed=True))
    async def go():
        client = ScopedClient(scope)
        ctx = ScanContext(scan_id="edge", target=edge_lab.url, scope=scope, client=client)
        await engine.run(ctx)
        await client.aclose()
        return ctx
    ctx = asyncio.run(go())
    assert ctx.store.all() == []
    assert any(r.status == "SKIPPED" for r in ctx.runs)


def test_edge_profile_persists_category_through_scanner(edge_lab, tmp_path):
    from apex.db import make_engine, migrate
    eng = make_engine(f"sqlite:///{tmp_path}/edge.db")
    migrate(eng)
    r = asyncio.run(run_scan(edge_lab.url, _scope(), "edge", {"offline": True}, engine=eng))
    assert r["status"] == "completed", r.get("module_errors")
    cats = {f["category"] for f in r["findings"]}
    assert "EDGE_CASE_RESEARCH" in cats
    assert any(f["state"] == "CONFIRMED" for f in r["findings"])
