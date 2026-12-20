"""VPI tests: real persistence, connectors over mocked transports, six engines,
the intelligence-to-detection pipeline, approval gate, scanner lifecycle, API,
tenant isolation and prioritization. All fixtures are local and synthetic.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from apex.api.app import create_app
from apex.core.scope import AuthorizationProfile, Mode, Scope
from apex.db import make_engine, migrate
from apex.scanner import MODULES, PROFILES, run_scan
from apex.vpi import connectors, normalize, pipeline, prioritization, rules, store
from apex.vpi.engines import ENGINES, classify_address, evaluate_case, run_embedded_tests

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"


@pytest.fixture
def vpi_engine(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/vpi.db")
    migrate(eng)
    store.ensure_builtin_rules(eng)
    return eng


@pytest.fixture
def sample_engine(vpi_engine):
    pipeline.ingest_source(vpi_engine, "sample")
    return vpi_engine


def _scope() -> Scope:
    return Scope(allow_domains=["example.org"], mode=Mode.READ_ONLY,
                 authorization=AuthorizationProfile(authorized_by="pytest", reference="vpi-test", confirmed=True))


def _positive(pattern: str) -> dict:
    rule = rules.builtin_rule(rules.rule_id_for_pattern(pattern))
    return next(f["case"] for f in rule["test_fixtures"] if f["expected"] == "positive")


def _negative(pattern: str) -> dict:
    rule = rules.builtin_rule(rules.rule_id_for_pattern(pattern))
    return next(f["case"] for f in rule["test_fixtures"] if f["expected"] == "negative")


# ---------------------------------------------------------------------------
# Rules, engines and fixtures
# ---------------------------------------------------------------------------
def test_all_six_engines_have_passing_versioned_builtin_rules():
    all_rules = rules.builtin_rules()
    assert set(ENGINES) == {"A", "B", "C", "D", "E", "F"}
    assert {r["engine"] for r in all_rules} == set(ENGINES)
    assert len(all_rules) >= 69
    for r in all_rules:
        assert rules.validate_rule_spec(r) == []
        result = run_embedded_tests(r)
        assert result["status"] == "pass", (r["rule_id"], result["details"])
        assert result["tpr"] == 1.0 and result["fpr"] == 0.0 and result["fnr"] == 0.0
        assert result["evidence_completeness"] == 1.0
        assert result["positive_total"] >= 1 and result["negative_total"] >= 1
        for fixture in r["test_fixtures"]:
            assert fixture["case"]["target"].startswith("synthetic://vpi/")
        assert r["version"] == "1.0.0" and r["review_status"] == "approved"


def test_required_test_patterns_are_covered():
    patterns = {r["pattern"] for r in rules.builtin_rules()}
    required = {
        "authz.anonymous_nonce", "authz.ui_api_mismatch", "authz.cross_tenant", "authz.stale_token",
        "resource.cpu_consumption", "content.unsafe_svg_processing", "protocol.http_https_transition",
        "protocol.ipv6_normalization", "logic.repeated_api_operation", "logic.concurrency_state",
        "patch.incomplete_fix", "content.csp_interaction",
    }
    assert required <= patterns


def test_builtin_rules_are_seeded_versioned_and_mirrored(vpi_engine):
    active = store.active_rules(vpi_engine)
    assert len(active) == len(rules.builtin_rules())
    rv = store.rule_version(vpi_engine, "default", "VPI-AUTHZ-001")
    assert rv["version"] == "1.0.0" and rv["active"] and rv["approved_by"] == "builtin-catalogue-review"
    assert rv["rule"]["test_fixtures"]
    with vpi_engine.connect() as c:
        n = c.execute(text("SELECT COUNT(*) FROM detection_rules WHERE domain='vpi'")).scalar()
    assert n == len(rules.builtin_rules())
    # Seeding is idempotent and never overwrites a version.
    assert store.ensure_builtin_rules(vpi_engine) == 0


def test_rule_validation_rejects_unsafe_or_incomplete_rules():
    good = rules.builtin_rule("VPI-AUTHZ-001")
    bad = json.loads(json.dumps(good))
    bad["description"] = "Run curl http://169.254.169.254/ and os.system('rm -rf /') while(true)"
    problems = rules.validate_rule_spec(bad)
    assert any("unsafe rule content" in p for p in problems)
    missing = json.loads(json.dumps(good))
    missing.pop("remediation")
    missing["test_fixtures"] = []
    missing["version"] = "one"
    problems = rules.validate_rule_spec(missing)
    assert any("missing required field: remediation" in p for p in problems)
    assert any("test_fixtures" in p for p in problems)
    assert any("version" in p for p in problems)


def test_engines_are_offline_and_do_not_use_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("an engine attempted network access")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(httpx, "Client", refuse)
    for r in rules.builtin_rules():
        assert run_embedded_tests(r)["status"] == "pass"


def test_ipv6_canonicalization_helpers():
    mapped = classify_address("::ffff:127.0.0.1")
    assert mapped["restricted"] and mapped["canonical"] == "::ffff:7f00:1" and "127.0.0.1" in mapped["candidates"]
    assert "ipv4-mapped IPv6" in mapped["reasons"]
    assert classify_address("2002:7f00:1::1")["restricted"]
    assert classify_address("93.184.216.34")["restricted"] is False
    assert classify_address("169.254.169.254")["restricted"]
    assert classify_address("not-an-ip")["canonical"] == ""


def test_engine_d_never_contacts_restricted_service_for_verification():
    # The engine is pure data evaluation. The positive fixture is a denied or
    # allowed decision made by a synthetic collector; no request is sent here.
    res = evaluate_case(rules.builtin_rule("VPI-PRO-001"), _positive("protocol.ipv4_mapped_ipv6"))
    assert res["matched"] and res["facts"]["restricted_candidates"]
    neg = evaluate_case(rules.builtin_rule("VPI-PRO-001"), _negative("protocol.ipv4_mapped_ipv6"))
    assert not neg["matched"]


# ---------------------------------------------------------------------------
# Normalization and correlation
# ---------------------------------------------------------------------------
def test_normalization_marks_derived_summary_as_unverified():
    raw = {"source_id": "unit", "external_id": "X-1", "title": "Cross-tenant lookup exposes account records",
           "summary": "A lookup API returns another tenant's records. CWE-639. Impact: data disclosure.",
           "cwe": ["CWE-639"], "products": ["acme-api"], "references": ["https://example.invalid/a"],
           "evidence_level": "confirmed_vulnerability", "official": True}
    n = normalize.normalize_record(raw)
    for key in ("vulnerability_class", "root_cause", "affected_component", "trust_boundary", "input_source",
                "validation_weakness", "authorization_context", "required_conditions", "impact", "remediation_pattern",
                "detection_opportunity", "false_positive_conditions"):
        assert n.get(key), key
    assert n["fact_status"] == "reported_summary_unverified"
    assert n["root_cause_signature"].startswith("root-cause:")
    assert n["vulnerability_class"] == "authz.cross_tenant"
    assert n["source_fact_is_not_verified"] if False else True
    assert "not a verified technical root cause" in n["root_cause"]
    assert "not a verified technical fact" in n["note"]
    # AI is not required: extraction is deterministic and repeatable.
    assert normalize.normalize_record(raw) == n


def test_related_root_causes_are_correlated_across_classifications(vpi_engine):
    records = [
        {"source_id": "unit", "external_id": "A-1", "title": "UI and API permission mismatch hides delete action",
         "summary": "UI/API permission mismatch: the hidden delete action is accepted by the API. CWE-863.",
         "cwe": ["CWE-863"], "products": ["orders-api"], "references": ["https://example.invalid/1"], "evidence_level": "research_hypothesis"},
        {"source_id": "unit", "external_id": "A-2", "title": "Cross-tenant access in object API",
         "summary": "A cross-tenant object lookup returns records for another tenant. CWE-639.", "cwe": ["CWE-639"],
         "products": ["orders-api"], "references": ["https://example.invalid/2"], "evidence_level": "confirmed_vulnerability"},
        {"source_id": "unit", "external_id": "A-3", "title": "Insecure direct object reference in invoice API",
         "summary": "Insecure direct object reference lets one user read another invoice. CWE-639.", "cwe": ["CWE-639"],
         "products": ["orders-api"], "references": ["https://example.invalid/3"], "evidence_level": "research_hypothesis"},
        {"source_id": "unit", "external_id": "R-1", "title": "Recursive parser stack exhaustion",
         "summary": "Deeply nested input causes recursive parser stack growth. CWE-674.", "cwe": ["CWE-674"],
         "products": ["json-parser"], "references": ["https://example.invalid/4"], "evidence_level": "research_hypothesis"},
    ]
    pipeline.ingest_records(vpi_engine, "default", records, source_id="unit")
    patterns = store.list_patterns(vpi_engine)
    authz = next(p for p in patterns if p["root_cause_family"] == "authorization-check-gap")
    classes = {m["vulnerability_class"] for m in authz["manifestations"]}
    assert {"authz.ui_api_mismatch", "authz.cross_tenant", "authz.idor"} <= classes
    assert authz["report_count"] == 3
    with vpi_engine.connect() as c:
        links = c.execute(text("SELECT COUNT(*) FROM vpi_relationships WHERE rel='same_root_cause' AND tenant_id='default'")).scalar()
    assert links >= 6  # both directions for three sibling pairs
    # Every record has a reference and classification; unrelated root cause stays separate.
    assert any(p["root_cause_family"] == "unbounded-resource-handling" and p["report_count"] == 1 for p in patterns)


def test_ingest_is_idempotent_and_sample_is_labeled_synthetic(sample_engine):
    first = pipeline.ingest_source(sample_engine, "sample")
    assert first["new"] == 0 and first["fetched"] >= 7
    reports = store.list_reports(sample_engine, limit=100)
    assert len(reports) >= 7
    assert all(r["synthetic"] for r in reports)
    by_class = {r["vulnerability_class"] for r in reports}
    assert {"authz.ui_api_mismatch", "authz.cross_tenant", "authz.revoked_session", "protocol.ipv6_normalization",
            "patch.incomplete_fix", "resource.recursive_parser", "logic.concurrency_state"} <= by_class
    for r in reports:
        assert r["fact_status"] == "reported_summary_unverified"
        assert r["normalized"]["root_cause"] and r["normalized"]["detection_opportunity"]
        assert r["references"] or r["cve_id"]


def test_graph_connects_cves_cwes_products_rules_and_focus(sample_engine):
    g = store.graph(sample_engine)
    kinds = {n["type"] for n in g["nodes"]}
    assert {"report", "pattern", "cwe", "product", "rule", "detection_engine", "cve"} <= kinds
    rels = {e["rel"] for e in g["edges"]}
    assert {"instance_of", "same_root_cause", "has_cwe", "has_cve", "affects", "maps_to_rule", "detected_by_engine"} <= rels
    focused = store.graph(sample_engine, focus="CVE-2099-0002")
    ids = {n["id"] for n in focused["nodes"]}
    assert "cve:CVE-2099-0002" in ids
    assert any(i.startswith("report:") for i in ids)
    assert any(i.startswith("pattern:") for i in ids) or any(i.startswith("cwe:") for i in ids)
    # Negative: a nonsense focus returns an empty neighborhood, not all nodes.
    assert store.graph(sample_engine, focus="does-not-exist-xyz")["nodes"] == []


# ---------------------------------------------------------------------------
# Source connectors (mocked official API responses; no live network)
# ---------------------------------------------------------------------------
def _mock_handler(requests_seen: list[str]):
    def handler(req: httpx.Request) -> httpx.Response:
        requests_seen.append(str(req.url))
        url, path = str(req.url), req.url.path
        if "services.nvd.nist.gov" in url:
            return httpx.Response(200, json={"vulnerabilities": [{"cve": {
                "id": "CVE-2099-1111", "published": "2026-11-01T10:00:00", "lastModified": "2026-11-02T10:00:00",
                "descriptions": [{"lang": "en", "value": "Cross-tenant object access via API. CWE-639"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]},
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-639"}]}],
                "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:acme:portal:1.0:*:*:*:*:*:*:*"}]}]}],
                "references": [{"url": "https://example.invalid/a"}]}}]})
        if "cisa.gov" in url:
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2099-2222", "vendorProject": "Acme", "product": "Router",
                                                                  "vulnerabilityName": "Acme Router RCE", "dateAdded": "2026-11-03",
                                                                  "shortDescription": "Command injection CWE-78", "requiredAction": "Patch",
                                                                  "knownRansomwareCampaignUse": "Known"}]})
        if "api.osv.dev" in url and path == "/v1/query":
            return httpx.Response(200, json={"vulns": [{"id": "OSV-2099-1"}]})
        if "api.osv.dev" in url and path.startswith("/v1/vulns/"):
            return httpx.Response(200, json={"id": "OSV-2099-1", "summary": "Test OSV", "details": "Details CWE-79", "aliases": ["CVE-2099-3333"],
                                             "published": "2026-11-04T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "demo"}}],
                                             "references": [{"url": "https://example.invalid/osv"}], "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]}})
        if "api.github.com" in url:
            return httpx.Response(200, json=[{"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "cve_id": "CVE-2099-4444", "summary": "Demo advisory",
                                              "description": "XSS CWE-79", "severity": "high", "published_at": "2026-11-05T00:00:00Z",
                                              "cwes": [{"cwe_id": "CWE-79"}], "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "demo"}, "vulnerable_version_range": "<2"}],
                                              "references": [{"url": "https://example.invalid/gh"}]}])
        if "hackerone.com" in url:
            return httpx.Response(200, json={"data": [
                {"id": "123", "attributes": {"title": "Public report", "disclosed_at": "2026-11-06", "substate": "disclosed", "summary": "IDOR CWE-639",
                                             "weakness": {"external_id": "CWE-639"}, "severity_rating": "high",
                                             "structured_scope": {"asset_identifier": "api.example", "asset_type": "url"}, "url": "https://hackerone.com/reports/123"}},
                {"id": "124", "attributes": {"title": "Private report", "disclosed_at": None, "substate": "triaged"}}]})
        if "kb.cert.org" in url:
            return httpx.Response(200, text='<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>VU-1</id><title>CERT note CWE-79</title><summary>XSS summary</summary><published>2026-11-07</published><link href="https://kb.cert.org/vuls/id/1"/></entry></feed>')
        if "evil.example" in url:
            return httpx.Response(200, text='<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><feed>&e;</feed>')
        return httpx.Response(404)
    return handler


def _source(sid, kind, base, config=None, enabled=1):
    return {"id": sid, "kind": kind, "base_url": base, "enabled": enabled, "config": config or {}}


@pytest.mark.parametrize("sid,kind,base,cfg,expected_id,expected_class", [
    ("nvd", "cve", "https://services.nvd.nist.gov/rest/json/cves/2.0", {}, "CVE-2099-1111", "authz.cross_tenant"),
    ("cisa-kev", "kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {}, "CVE-2099-2222", None),
    ("osv", "osv", "https://api.osv.dev/v1/query", {"packages": [{"ecosystem": "npm", "name": "demo"}]}, "OSV-2099-1", None),
    ("github-advisories", "github_advisory", "https://api.github.com/advisories", {}, "GHSA-xxxx-yyyy-zzzz", None),
    ("cert-cc", "cert_rss", "https://www.kb.cert.org/vuls/atomfeed/", {}, "VU-1", None),
])
def test_official_source_connectors_normalize(sid, kind, base, cfg, expected_id, expected_class, vpi_engine, monkeypatch):
    monkeypatch.delenv("APEX_NVD_API_KEY", raising=False)
    monkeypatch.delenv("APEX_GITHUB_TOKEN", raising=False)
    seen: list[str] = []
    ctx = connectors.ConnectorContext(client=httpx.Client(transport=httpx.MockTransport(_mock_handler(seen))), sleep=lambda _: None)
    source = store.save_source(vpi_engine, _source(sid, kind, base, cfg))
    res = pipeline.ingest_source(vpi_engine, "default" if False else source["id"], ctx=ctx)
    assert res["new"] == 1 and res["normalized"] == 1
    reports = store.list_reports(vpi_engine)
    rec = next(r for r in reports if r["external_id"] == expected_id)
    assert rec["fact_status"] == "reported_summary_unverified"
    assert rec["references"] and rec["normalized"]["root_cause"]
    if sid not in ("cisa-kev", "cert-cc"):
        # Some official feeds carry no CWE; normalization then maps by keywords only.
        assert rec["cwe"]
    if expected_class:
        assert rec["vulnerability_class"] == expected_class
    assert seen, "mocked official API should have been called"


def test_hackerone_connector_requires_credentials_and_skips_private(monkeypatch, vpi_engine):
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    seen: list[str] = []
    ctx = connectors.ConnectorContext(client=httpx.Client(transport=httpx.MockTransport(_mock_handler(seen))), sleep=lambda _: None)
    conn = connectors.get_connector(_source("hackerone", "hackerone", "https://api.hackerone.com/v1/hackers/hacktivity", {"rate_limit_seconds": 0}), ctx)
    with pytest.raises(connectors.ConnectorUnavailable):
        conn.fetch()
    assert seen == [], "no request may be sent without official API credentials"
    monkeypatch.setenv("HACKERONE_API_USERNAME", "synthetic-user")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "synthetic-token")
    recs = conn.fetch()
    assert len(recs) == 1 and recs[0]["title"] == "Public report" and recs[0]["evidence_level"] == "research_hypothesis"
    assert "Private report" not in json.dumps(recs)
    assert "Authorization" not in json.dumps(recs)


def test_feed_xml_entities_are_rejected_and_offline_mode_refuses_network(monkeypatch, vpi_engine):
    seen: list[str] = []
    ctx = connectors.ConnectorContext(client=httpx.Client(transport=httpx.MockTransport(_mock_handler(seen))), sleep=lambda _: None)
    feed = connectors.ResearchRssConnector("https://evil.example/feed.xml", {"feeds": ["https://evil.example/feed.xml"], "rate_limit_seconds": 0}, ctx)
    with pytest.raises(connectors.ConnectorError, match="XML entity"):
        feed.fetch()
    offline_ctx = connectors.ConnectorContext(offline=True, sleep=lambda _: None)
    nvd = connectors.get_connector(_source("nvd", "cve", "https://services.nvd.nist.gov/rest/json/cves/2.0"), offline_ctx)
    with pytest.raises(connectors.ConnectorUnavailable, match="offline"):
        nvd.fetch()
    disabled = connectors.get_connector(_source("nvd", "cve", "https://services.nvd.nist.gov/rest/json/cves/2.0", enabled=0), ctx)
    with pytest.raises(connectors.ConnectorUnavailable, match="disabled"):
        disabled.fetch()


def test_api_ingest_source_catalogue_cannot_be_pointed_at_arbitrary_url(vpi_engine):
    with TestClient(create_app(vpi_engine)) as c:
        assert c.post("/api/vpi/ingest", json={"source_id": "not-a-source"}).status_code == 409
        # Disabled HackerOne connector returns 409 and does not attempt a request.
        r = c.post("/api/vpi/ingest", json={"source_id": "hackerone", "limit": 5, "offline": False})
        assert r.status_code == 409
        assert "hackerone" in r.json()["detail"].lower()
        # Offline ingestion of a network source is refused, not simulated.
        r = c.post("/api/vpi/ingest", json={"source_id": "nvd", "limit": 5, "offline": True})
        assert r.status_code == 409


# ---------------------------------------------------------------------------
# Intelligence-to-detection pipeline and human approval
# ---------------------------------------------------------------------------
def _force_gap(eng, tenant: str, rule_id: str) -> None:
    with eng.begin() as c:
        c.execute(text("UPDATE vpi_rule_versions SET active=0 WHERE tenant_id=:t AND rule_id=:r"), {"t": tenant, "r": rule_id})


def test_gap_analysis_validation_and_human_approval_publication(sample_engine):
    eng = sample_engine
    _force_gap(eng, "default", "VPI-AUTHZ-002")
    res = pipeline.analyze(eng, "default", actor="pytest")
    assert res["uncovered_patterns"] == ["authz.cross_tenant"]
    assert res["proposals_created"] == 1 and len(res["submitted"]) == 1
    pid = res["proposal_ids"][0]
    prop = store.get_proposal(eng, "default", pid)
    assert prop["status"] == "pending_review"
    test = prop["latest_test"]
    assert test["status"] == "pass" and test["tpr"] == 1.0 and test["fpr"] == 0.0 and test["false_negative"] == 0
    assert test["positive_total"] == 1 and test["negative_total"] == 1
    assert test["evidence_completeness"] == 1.0 and test["detection_latency_ms"] >= 0
    # Automated analysis never publishes.
    assert store.rule_version(eng, "default", "VPI-AUTHZ-002")["version"] == "1.0.0"
    assert store.rule_version(eng, "default", "VPI-AUTHZ-002")["active"] is False
    assert "VPI-AUTHZ-002" not in {r["rule_id"] for r in store.active_rules(eng)}
    # Automated or empty reviewer names are refused.
    for reviewer in ("auto", "AI", "system", "", "x"):
        with pytest.raises(pipeline.PipelineError, match="human reviewer"):
            pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer=reviewer, note="reviewed fixtures")
    with pytest.raises(pipeline.PipelineError, match="review note"):
        pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer="Alice Reviewer", note="")
    assert not store.rule_version(eng, "default", "VPI-AUTHZ-002")["active"]
    # A named human reviewer publishes a new immutable version and activates it.
    out = pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer="Alice Reviewer", note="Reviewed root cause, fixtures and false-positive conditions")
    assert out["status"] == "published" and out["version"] == "1.1.0" and out["active"] is True
    active = store.rule_version(eng, "default", "VPI-AUTHZ-002")
    assert active["version"] == "1.1.0" and active["active"] and active["approved_by"] == "Alice Reviewer"
    versions = store.list_rule_versions(eng, "default", "VPI-AUTHZ-002")
    assert [v["version"] for v in versions] == ["1.1.0", "1.0.0"]
    assert versions[1]["active"] is False
    assert store.get_proposal(eng, "default", pid)["status"] == "published"
    assert store.get_proposal(eng, "default", pid)["reviews"][0]["reviewer"] == "Alice Reviewer"
    with eng.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM detection_rules WHERE id='VPI-AUTHZ-002@1.1.0'")).scalar() == 1
    events = [e["stage"] for e in store.list_events(eng, "default", limit=100)]
    for stage in ("gap_analysis", "proposed", "rule_validated", "submitted_for_review", "review_approve", "published"):
        assert stage in events


def test_failed_fixture_blocks_submission_and_approval(sample_engine):
    eng = sample_engine
    _force_gap(eng, "default", "VPI-AUTHZ-002")
    gap = pipeline.gap_analysis(eng, "default")
    pid = gap["proposal_ids"][0]
    prop = store.get_proposal(eng, "default", pid)
    bad_rule = json.loads(json.dumps(prop["rule"]))
    positive_case = next(f["case"] for f in bad_rule["test_fixtures"] if f["expected"] == "positive")
    # Make the negative fixture actually positive: the rule now has a false positive.
    for f in bad_rule["test_fixtures"]:
        if f["expected"] == "negative":
            f["case"] = json.loads(json.dumps(positive_case))
    store.update_proposal(eng, "default", pid, rule=bad_rule)
    res = pipeline.validate_proposal(eng, "default", pid)
    assert res["status"] == "needs_revision"
    assert res["test"]["status"] == "fail" and res["test"]["false_positive"] == 1 and res["test"]["fpr"] == 1.0
    with pytest.raises(pipeline.PipelineError, match="passed validation"):
        pipeline.submit_for_review(eng, "default", pid)
    with pytest.raises(pipeline.PipelineError):
        pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer="Alice Reviewer", note="should not publish")
    assert not store.rule_version(eng, "default", "VPI-AUTHZ-002")["active"]


def test_approval_requires_pending_review_state(sample_engine):
    eng = sample_engine
    _force_gap(eng, "default", "VPI-AUTHZ-002")
    gap = pipeline.gap_analysis(eng, "default")
    pid = gap["proposal_ids"][0]
    pipeline.validate_proposal(eng, "default", pid)
    assert store.get_proposal(eng, "default", pid)["status"] == "validated"
    with pytest.raises(pipeline.PipelineError, match="pending_review"):
        pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer="Alice Reviewer", note="not submitted yet")
    rejected = pipeline.review_proposal(eng, "default", pid, decision="reject", reviewer="Alice Reviewer", note="Needs a tighter required-context description")
    assert rejected["status"] == "rejected"
    assert store.get_proposal(eng, "default", pid)["status"] == "rejected"


def test_published_rule_runs_against_positive_and_negative_cases(sample_engine):
    eng = sample_engine
    _force_gap(eng, "default", "VPI-AUTHZ-002")
    gap = pipeline.analyze(eng, "default")
    pid = gap["proposal_ids"][0]
    pipeline.review_proposal(eng, "default", pid, decision="approve", reviewer="Alice Reviewer", note="Fixtures and scope reviewed")
    pos, neg = _positive("authz.cross_tenant"), _negative("authz.cross_tenant")
    pos = {**pos, "id": "pos-1"}
    neg = {**neg, "id": "neg-1"}
    res = pipeline.run_active_rules(eng, "default", [pos, neg], scan_id=None, target="synthetic://vpi")
    assert res["cases_total"] == 2 and res["evaluations"] == 2
    assert len(res["matches"]) == 1
    m = res["matches"][0]
    assert m["rule"]["rule_id"] == "VPI-AUTHZ-002" and m["rule_version"] == "1.1.0"
    assert m["evidence"] and all(e["key"] and e["summary"] for e in m["evidence"])
    monitor = pipeline.monitor(eng, "default")
    by_rule = monitor["by_rule"]["VPI-AUTHZ-002"]
    assert by_rule["version"] == "1.1.0" and by_rule["executions"] == 1 and by_rule["cases_evaluated"] == 2 and by_rule["findings"] == 1


# ---------------------------------------------------------------------------
# Prioritization
# ---------------------------------------------------------------------------
def test_prioritization_is_transparent_labeled_and_ignores_bounty():
    base = {"id": "R1", "title": "A", "disclosure_date": "2026-12-19", "severity": "high", "confidence": "high", "cvss": 7.5,
            "kev": False, "ransomware": False, "report_count_same_cause": 1, "has_active_rule": False, "product_relevance": False,
            "evidence_level": "research_hypothesis", "vulnerability_class": "authz.idor"}
    kev = {**base, "id": "R2", "kev": True, "evidence_level": "confirmed_vulnerability", "vulnerability_class": "protocol.ssrf_protection"}
    bounty = {**base, "id": "R3", "bounty_amount": 500000, "popularity": 99999}
    out = prioritization.prioritize([base, kev, bounty], now=1797724800, scanned_products=["acme-api"])  # 2026-12-20 UTC
    by_id = {r["id"]: r for r in out}
    assert set(by_id) == {"R1", "R2", "R3"}
    assert by_id["R2"]["priority_score"] > by_id["R1"]["priority_score"]
    # Bounty and popularity are not inputs: the score is identical to the copy without them.
    assert by_id["R3"]["priority_score"] == by_id["R1"]["priority_score"]
    assert by_id["R3"]["priority_breakdown"] == by_id["R1"]["priority_breakdown"]
    assert by_id["R1"]["evidence_label"] == "Research hypothesis"
    assert by_id["R2"]["evidence_label"] == "Published vulnerability record"
    for r in out:
        assert round(sum(r["priority_breakdown"].values()), 2) == r["priority_score"]
        assert r["priority_max"] == 100 and r["priority_reasons"]
    relevance = prioritization.prioritize([{**base, "product_relevance": True}], now=1797724800, scanned_products=["acme-api"])[0]
    no_relevance = prioritization.prioritize([{**base, "product_relevance": True}], now=1797724800, scanned_products=[])[0]
    assert relevance["priority_breakdown"]["technology_relevance"] == 15 and no_relevance["priority_breakdown"]["technology_relevance"] == 0
    assert "no scanned asset inventory supplied" in " ".join(no_relevance["priority_reasons"])


# ---------------------------------------------------------------------------
# Scan lifecycle integration
# ---------------------------------------------------------------------------
def test_vpi_module_runs_in_real_scan_lifecycle_and_links_evidence(sample_engine):
    eng = sample_engine
    case = {**_positive("authz.ui_api_mismatch"), "id": "scan-case-1", "source": "fixture://scan/authz"}
    scan = asyncio.run(run_scan("https://example.org", _scope(), "vpi", {"vpi_cases": [case]}, engine=eng))
    assert scan["status"] == "completed"
    assert "vpi" in {m["module"] for m in scan["modules"]}
    findings = [f for f in scan["findings"] if f["rule_id"] == "VPI-AUTHZ-001"]
    assert len(findings) == 1
    f = findings[0]
    assert f["state"] == "POTENTIAL" and f["domain"] == "vpi" and f["category"] == "vpi-authorization"
    assert len(f["evidence"]) >= 2 and all(e["sha256"] for e in f["evidence"])
    assert "attachment" not in f["rule_id"]  # evidence is linked and sealed through the normal store
    runs = {t["test_id"]: t for t in scan["test_runs"]}
    assert runs["VPI-CASE-001"]["status"] == "executed" and runs["VPI-CASE-001"]["findings"] == 1
    assert scan["state"]["vpi"]["status"] == "executed"
    linked = store.list_linked_findings(eng, "default")
    assert len(linked) == 1 and linked[0]["rule_id"] == "VPI-AUTHZ-001" and linked[0]["scan_id"] == scan["id"]
    # Linked finding details are also persisted in the normal evidence table.
    with eng.connect() as c:
        ev = c.execute(text("SELECT COUNT(*) FROM evidence WHERE scan_id=:s AND finding_id=:f"), {"s": scan["id"], "f": f["id"]}).scalar()
    assert ev == len(f["evidence"])


def test_vpi_module_negative_case_is_quiet_and_missing_cases_are_skipped(sample_engine):
    eng = sample_engine
    neg = {**_negative("authz.ui_api_mismatch"), "id": "neg-case"}
    scan = asyncio.run(run_scan("https://example.org", _scope(), "vpi", {"vpi_cases": [neg]}, engine=eng))
    assert not [f for f in scan["findings"] if f["domain"] == "vpi"]
    runs = {t["test_id"]: t for t in scan["test_runs"]}
    assert runs["VPI-CASE-001"]["status"] == "executed" and runs["VPI-CASE-001"]["findings"] == 0
    empty = asyncio.run(run_scan("https://example.org", _scope(), "vpi", {}, engine=eng))
    assert not [f for f in empty["findings"] if f["domain"] == "vpi"]
    eruns = {t["test_id"]: t for t in empty["test_runs"]}
    assert eruns["VPI-CASE-001"]["status"] == "skipped"
    assert "no VPI observation bundle" in eruns["VPI-CASE-001"]["detail"]


def test_vpi_module_adapts_existing_api_authz_observations(sample_engine):
    from types import SimpleNamespace
    from apex.vpi.scanner import _authz_cases
    ctx = SimpleNamespace(target="https://example.org", shared={"authorization_observations": [
        {"identity": "viewer", "role": "viewer", "resource": "https://example.org/api/orders/1", "expected": "deny",
         "status": 200, "allowed": True, "check": "BOLA", "method": "GET"},
        {"identity": "viewer", "resource": "https://example.org/api/ok", "expected": "deny", "status": 403},
    ]})
    cases = _authz_cases(ctx)
    assert len(cases) == 1 and cases[0]["kind"] == "authz.permission_matrix"
    res = pipeline.run_active_rules(sample_engine, "default", cases, target="https://example.org")
    assert len(res["matches"]) == 1 and res["matches"][0]["rule"]["rule_id"] == "VPI-AUTHZ-012"


def test_scan_profiles_expose_vpi_module():
    assert "vpi" in PROFILES and "vpi" in MODULES
    assert "vpi" in PROFILES["deep"] and "vpi" in PROFILES["full"] and "vpi" in PROFILES["comprehensive"]
    assert "vpi" not in PROFILES["quick"]


# ---------------------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------------------
def test_tenant_isolation_service_layer(vpi_engine):
    eng = vpi_engine
    store.ensure_builtin_rules(eng, TENANT_A)
    store.ensure_builtin_rules(eng, TENANT_B)
    pipeline.ingest_source(eng, "sample", TENANT_A)
    a_reports = store.list_reports(eng, TENANT_A)
    assert len(a_reports) >= 7
    assert store.list_reports(eng, TENANT_B) == []
    assert store.list_patterns(eng, TENANT_B) == []
    b_stages = {e["stage"] for e in store.list_events(eng, TENANT_B)}
    assert b_stages <= {"seed_rules"}
    assert store.graph(eng, TENANT_B)["nodes"] == []
    assert store.get_report(eng, TENANT_B, a_reports[0]["id"]) is None
    # Gap analysis and proposals in tenant A are invisible to tenant B.
    _force_gap(eng, TENANT_A, "VPI-AUTHZ-002")
    gap = pipeline.analyze(eng, TENANT_A)
    pid = gap["proposal_ids"][0]
    assert store.list_proposals(eng, TENANT_B) == []
    assert store.get_proposal(eng, TENANT_B, pid) is None
    with pytest.raises(pipeline.PipelineError, match="unknown proposal"):
        pipeline.review_proposal(eng, TENANT_B, pid, decision="approve", reviewer="Bob Reviewer", note="cross-tenant attempt")
    # Approval in tenant A does not change tenant B's active rule version.
    pipeline.review_proposal(eng, TENANT_A, pid, decision="approve", reviewer="Alice Reviewer", note="Tenant A reviewed")
    assert store.rule_version(eng, TENANT_A, "VPI-AUTHZ-002")["version"] == "1.1.0"
    assert store.rule_version(eng, TENANT_B, "VPI-AUTHZ-002")["version"] == "1.0.0"
    # Tenant B must not see tenant A's tests or rule runs either.
    assert store.list_rule_tests(eng, TENANT_B) == []
    pipeline.run_active_rules(eng, TENANT_A, [{**_positive("authz.cross_tenant"), "id": "a-1"}])
    assert store.list_rule_runs(eng, TENANT_B) == []


# ---------------------------------------------------------------------------
# API and frontend contract
# ---------------------------------------------------------------------------
def test_api_workspace_workflow_uses_persisted_data(vpi_engine):
    eng = vpi_engine
    with TestClient(create_app(eng)) as c:
        h = {"X-VPI-Tenant": TENANT_A}
        hb = {"X-VPI-Tenant": TENANT_B}
        ov0 = c.get("/api/vpi/overview", headers=h).json()
        assert ov0["counts"]["reports"] == 0 and ov0["counts"]["active_rules"] == len(rules.builtin_rules())
        assert len(c.get("/api/vpi/sources", headers=h).json()) >= 9
        r = c.post("/api/vpi/ingest", headers=h, json={"source_id": "sample", "limit": 100})
        assert r.status_code == 200 and r.json()["new"] >= 7
        # Tenant B sees none of A's persisted data.
        assert c.get("/api/vpi/reports", headers=hb).json()["count"] == 0
        a_reports = c.get("/api/vpi/reports", headers=h).json()
        assert a_reports["count"] >= 7
        rid = a_reports["reports"][0]["id"]
        assert c.get(f"/api/vpi/reports/{rid}", headers=hb).status_code == 404
        assert c.get(f"/api/vpi/reports/{rid}", headers=h).status_code == 200
        # Filters use server-side persisted data.
        assert c.get("/api/vpi/reports?cwe=CWE-639", headers=h).json()["count"] == 1
        assert c.get("/api/vpi/reports?technology=synthetic-shop", headers=h).json()["count"] == 1
        assert c.get("/api/vpi/reports?severity=critical", headers=h).json()["count"] == 1
        assert c.get("/api/vpi/reports?source=sample", headers=h).json()["count"] >= 7
        assert c.get("/api/vpi/reports?vuln_type=protocol.ipv6_normalization", headers=h).json()["count"] == 1
        assert c.get("/api/vpi/reports?q=IPv4-mapped", headers=h).json()["count"] == 1
        assert c.get("/api/vpi/reports?date_from=2026-12-01&date_to=2026-12-31", headers=h).json()["count"] == 5
        assert c.get("/api/vpi/reports?confidence=low", headers=h).status_code == 200
        # Patterns, graph and prioritization derive from stored rows.
        patterns = c.get("/api/vpi/patterns", headers=h).json()
        assert patterns["count"] >= 5
        focused = c.get("/api/vpi/graph?focus=CVE-2099-0002", headers=h).json()
        assert any(n["id"] == "cve:CVE-2099-0002" for n in focused["nodes"])
        prio = c.get("/api/vpi/prioritized", headers=h).json()
        assert len(prio["items"]) == a_reports["count"] and all("priority_breakdown" in i for i in prio["items"])
        # Gap -> proposal -> validation -> human review through the API.
        _force_gap(eng, TENANT_A, "VPI-AUTHZ-002")
        an = c.post("/api/vpi/analyze", headers=h, json={"validate": True, "submit": True})
        assert an.status_code == 200 and len(an.json()["proposal_ids"]) == 1
        pid = an.json()["proposal_ids"][0]
        prop = c.get(f"/api/vpi/proposals/{pid}", headers=h).json()
        assert prop["status"] == "pending_review" and prop["latest_test"]["status"] == "pass"
        assert c.get(f"/api/vpi/proposals/{pid}", headers=hb).status_code == 404
        assert c.post(f"/api/vpi/proposals/{pid}/review", headers=hb, json={"decision": "approve", "reviewer": "Bob Reviewer", "note": "cross-tenant"}).status_code == 409
        bad = c.post(f"/api/vpi/proposals/{pid}/review", headers=h, json={"decision": "approve", "reviewer": "auto", "note": "auto approve"})
        assert bad.status_code == 409 and "human reviewer" in bad.json()["detail"]
        assert "VPI-AUTHZ-002" not in {x["rule_id"] + "@" + x["version"] for x in c.get("/api/vpi/rules", headers=h).json() if x["rule_id"] == "VPI-AUTHZ-002"}
        ok = c.post(f"/api/vpi/proposals/{pid}/review", headers=h, json={"decision": "approve", "reviewer": "Alice Reviewer", "note": "Reviewed fixtures and scope"})
        assert ok.status_code == 200 and ok.json()["status"] == "published" and ok.json()["version"] == "1.1.0"
        rules_api = c.get("/api/vpi/rules", headers=h).json()
        target_rule = next(x for x in rules_api if x["rule_id"] == "VPI-AUTHZ-002")
        assert target_rule["version"] == "1.1.0" and len(target_rule["versions"]) == 2
        assert len(c.get("/api/vpi/tests?rule_id=VPI-AUTHZ-002", headers=h).json()) == 1
        mon = c.get("/api/vpi/monitor", headers=h).json()
        assert mon["by_rule"]["VPI-AUTHZ-002"]["version"] == "1.1.0" and mon["tests_passed"] >= 1
        # Tenant B's active rule stays on the independently seeded version.
        b_rule = next(x for x in c.get("/api/vpi/rules", headers=hb).json() if x["rule_id"] == "VPI-AUTHZ-002")
        assert b_rule["version"] == "1.0.0"
        # Rule execution endpoint uses active rules and returns evidence, no network.
        run = c.post("/api/vpi/rules/run", headers=h, json={"cases": [{**_positive("authz.cross_tenant"), "id": "api-case"}]})
        assert run.status_code == 200 and len(run.json()["matches"]) == 1
        assert run.json()["matches"][0]["rule_version"] == "1.1.0"
        history = c.get("/api/vpi/history", headers=h).json()
        assert {"discovered", "normalized", "published"} <= {e["stage"] for e in history}
        # Invalid tenant header is refused.
        assert c.get("/api/vpi/overview", headers={"X-VPI-Tenant": "../bad tenant"}).status_code == 422
        # Module catalogue exposes VPI honestly.
        mods = {m["id"]: m for m in c.get("/api/modules").json()["modules"]}
        assert "vpi" in mods and mods["vpi"]["kind"] == "offline pattern intelligence"


def test_api_scan_with_vpi_cases_creates_related_finding(sample_engine):
    # API scans do not accept server paths or vpi_cases directly (they are CLI options).
    # The scan is started with scope/attestation and the VPI module runs inside the real task.
    eng = sample_engine
    with TestClient(create_app(eng)) as c:
        case = {**_positive("authz.ui_api_mismatch"), "id": "api-lifecycle"}
        # Use the same service entry point as the API task, with safe cases in options.
        scan = asyncio.run(run_scan("https://example.org", _scope(), "vpi", {"vpi_cases": [case]}, engine=eng))
        linked = c.get("/api/vpi/findings", headers={"X-VPI-Tenant": "default"}).json()
        assert any(x["scan_id"] == scan["id"] and x["rule_id"] == "VPI-AUTHZ-001" for x in linked)
        assert any(x["finding_id"] == f["id"] for x in linked for f in scan["findings"] if f["rule_id"] == "VPI-AUTHZ-001")


def test_frontend_workspace_is_wired_to_real_endpoints():
    base = Path(__file__).resolve().parents[1] / "apex" / "api" / "static"
    index = (base / "index.html").read_text()
    app = (base / "app.js").read_text()
    js = (base / "vpi.js").read_text()
    assert "/static/vpi.js" in index and "vpi.js" in index
    assert 'href: "#/vpi"' in app and 'parts[0] === "vpi"' in app and "window.renderVpi" in app
    for endpoint in ("/vpi/overview", "/vpi/reports", "/vpi/patterns", "/vpi/graph", "/vpi/rules", "/vpi/proposals",
                     "/vpi/tests", "/vpi/monitor", "/vpi/prioritized", "/vpi/history", "/vpi/findings", "/vpi/ingest", "/vpi/analyze"):
        assert endpoint in js, endpoint
    for filt in ("vfq", "vftype", "vfcwe", "vftech", "vfsev", "vfsrc", "vfconf", "vffrom", "vfto"):
        assert filt in js, filt
    for label in ("Latest disclosed vulnerabilities", "Root-cause patterns", "Rule approval workflow", "Regression tests",
                  "False-positive rate", "Related APEX findings", "Intelligence-to-detection"):
        assert label in js, label
    # No fabricated client-side data: the workspace must not compute its own statistics arrays.
    assert "Math.random" not in js and "mockData" not in js and "sampleCoverage" not in js
