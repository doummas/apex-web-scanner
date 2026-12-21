"""Tests for the attack-path composition engine."""
import asyncio

import pytest

from apex import scanner as apscanner
from apex.core.context import ScanContext
from apex.core.findings import Finding, Severity, State, ReviewDisposition
from apex.core.scope import AuthorizationProfile, Mode, Scope
from apex.paths.engine import build, compose


def scope():
    return Scope(allow_domains=["a.test"], mode=Mode.PASSIVE,
                  authorization=AuthorizationProfile(authorized_by="t", confirmed=True))


def mk(rule, asset, state=State.POTENTIAL, severity=Severity.MEDIUM, fid=None, review=None):
    f = Finding(id=fid or rule, rule_id=rule, title=f"{rule} on {asset}", asset=asset,
                 component="", category="test", observation="o", state=state,
                 severity=severity, confidence="low",
                 evidence=[{"kind": "http_exchange", "summary": "s", "source": asset}])
    if review is not None:
        f.review_disposition = review
    return f


def base_ctx():
    return ScanContext(scan_id="t1", target="https://a.test", scope=scope(),
                       client=None, options={})


def test_compose_empty_input_has_no_paths():
    r = compose([])
    assert r["counts"] == {"paths": 0, "confirmed": 0, "potential": 0,
                            "eligible_findings": 0, "templates_declared": 6,
                            "templates_matched": 0}
    assert r["paths"] == []


def test_compose_session_chain_same_host():
    fs = [
        mk("WEB-XSS-001", "https://a.test/x"),
        mk("WEB-CSP-001", "https://a.test/x", state=State.CONFIRMED, severity=Severity.MEDIUM),
        mk("WEB-COOKIE-001", "https://a.test/y"),
    ]
    r = compose(fs)
    assert r["counts"]["paths"] == 1
    p = r["paths"][0]
    assert p["template"] == "session-theft-reflected-xss"
    assert p["verdict"] == "POTENTIAL"          # one link is POTENTIAL
    assert [s["rule_id"] for s in p["steps"]] == ["WEB-XSS-001", "WEB-CSP-001", "WEB-COOKIE-001"]
    assert len(p["edges"]) == 2
    assert all(s["state"] in ("CONFIRMED", "POTENTIAL") for s in p["steps"])


def test_compose_all_confirmed_is_confirmed_but_not_an_exploit():
    fs = [
        mk("WEB-XSS-001", "https://a.test/x", state=State.CONFIRMED, severity=Severity.MEDIUM),
        mk("WEB-CSP-001", "https://a.test/x", state=State.CONFIRMED, severity=Severity.MEDIUM),
        mk("WEB-COOKIE-001", "https://a.test/y", state=State.CONFIRMED, severity=Severity.LOW),
    ]
    r = compose(fs)
    p = r["paths"][0]
    assert p["verdict"] == "CONFIRMED"
    assert "exploitation was not attempted" in p["claim"]


def test_compose_different_hosts_do_not_link():
    fs = [
        mk("WEB-SQLI-001", "https://a.test/q"),
        mk("WEB-EXPOSE-001", "https://other.test/bak"),
    ]
    r = compose(fs)
    assert r["counts"]["paths"] == 0


def test_compose_excludes_informational_research_and_rejected():
    fs = [
        mk("WEB-XSS-001", "https://a.test/x"),
        mk("WEB-CSP-001", "https://a.test/x"),
        mk("WEB-COOKIE-001", "https://a.test/y"),
        mk("WEB-REDIR-001", "https://a.test/z", state=State.INFORMATIONAL, severity=Severity.LOW),
        mk("API-OIDC-001", "https://a.test/w", state=State.RESEARCH_CANDIDATE, severity=Severity.MEDIUM),
        mk("API-BOLA-001", "https://a.test/w", review=ReviewDisposition.REJECTED),
    ]
    r = compose(fs)
    # WEB-REDIR is informational, API-OIDC is a research candidate,
    # API-BOLA is rejected, so only the XSS/CSP/COOKIE chain can exist.
    assert r["counts"]["paths"] == 1
    assert [s["rule_id"] for s in r["paths"][0]["steps"]] == ["WEB-XSS-001", "WEB-CSP-001", "WEB-COOKIE-001"]


def test_compose_is_deterministic():
    fs = [
        mk("WEB-XSS-001", "https://a.test/x"),
        mk("WEB-CSP-001", "https://a.test/x"),
        mk("WEB-COOKIE-001", "https://a.test/y"),
        mk("WEB-REDIR-001", "https://a.test/z"),
        mk("API-OIDC-001", "https://a.test/w"),
    ]
    r1 = compose(fs)
    r2 = compose(list(fs))
    assert r1["paths"] == r2["paths"]
    assert [p["id"] for p in r1["paths"]] == [p["id"] for p in r2["paths"]]


def test_build_composes_from_context_store():
    ctx = base_ctx()
    ctx.store.add(mk("WEB-XSS-001", "https://a.test/x"))
    ctx.store.add(mk("WEB-CSP-001", "https://a.test/x"))
    ctx.store.add(mk("WEB-COOKIE-001", "https://a.test/y"))
    r = build(ctx)
    assert r["counts"]["eligible_findings"] == 3
    assert r["counts"]["paths"] == 1


def test_module_marks_path_chain_test():
    from apex.scanner import m_attack_paths

    ctx = base_ctx()
    for rule in ("WEB-XSS-001", "WEB-CSP-001", "WEB-COOKIE-001"):
        f = mk(rule, "https://a.test/x" if rule != "WEB-COOKIE-001" else "https://a.test/y")
        ctx.store.add(f)
    asyncio.run(m_attack_paths(ctx))
    runs = {r.test_id: r for r in ctx.runs}
    assert "PATH-CHAIN-001" in runs
    assert runs["PATH-CHAIN-001"].status == "executed"
    assert runs["PATH-CHAIN-001"].findings == 1
    assert "attack_paths" in ctx.shared


def test_module_with_no_eligible_findings_marks_not_applicable():
    from apex.scanner import m_attack_paths

    ctx = base_ctx()
    asyncio.run(m_attack_paths(ctx))
    runs = {r.test_id: r for r in ctx.runs}
    assert runs["PATH-CHAIN-001"].status == "not_applicable"
    assert ctx.shared["attack_paths"]["counts"]["paths"] == 0


def test_profiles_include_attack_paths():
    assert "attack_paths" in apscanner.PROFILES["web"]
    assert "attack_paths" in apscanner.PROFILES["full"]
    assert "attack_paths" in apscanner.MODULES


def test_attack_paths_persisted_in_scan_state(tmp_path):
    from apex import store as apex_store
    from apex.db import make_engine, migrate

    eng = make_engine(f"sqlite:///{tmp_path}/ap.db")
    migrate(eng)
    sid = "APX-AT"
    apex_store.create_scan(eng, sid, "https://a.test", "web", "{}",
                           {"options": {}, "profile": "web", "modules": ["attack_paths"]},
                           "test")
    ctx = base_ctx()
    ctx.scan_id = sid
    for rule in ("WEB-XSS-001", "WEB-CSP-001", "WEB-COOKIE-001"):
        ctx.store.add(mk(rule, "https://a.test/x" if rule != "WEB-COOKIE-001" else "https://a.test/y"))
    ctx.shared["attack_paths"] = build(ctx)
    apex_store.checkpoint(eng, ctx)
    loaded = apex_store.load_scan(eng, sid)
    assert "attack_paths" in loaded["state"]
    assert loaded["state"]["attack_paths"]["counts"]["paths"] == 1
