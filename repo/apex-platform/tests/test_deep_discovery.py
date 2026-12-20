"""Focused tests for deep-discovery helpers and validated scan budgets.

These tests exercise deterministic parsing and configuration behavior.  They do
not claim that browser execution or external crawling was validated.
"""
from __future__ import annotations

import asyncio

import pytest

from apex.core.client import ScopedClient
from apex.core.context import ScanContext
from apex.appmap import _Builder, _assumptions
from apex.planning import enforcement_decision
from apex.scanconfig import PROFILE_CRAWL, crawl_kwargs, resolve_options
from apex.web import browser
from apex.lab.apps import LabServer
from apex.web.crawler import _Page, _sitemap_entries, crawl
from apex.web.urlutil import canonicalize, path_parent
from conftest import lab_scope


def test_canonicalize_preserves_meaningful_parameters_and_drops_tracking():
    url = "HTTPS://Example.COM:443/a//b/index.html?b=2&a=1&utm_source=mail&gclid=x&q=hello#frag"
    assert canonicalize(url) == "https://example.com/a/b?a=1&b=2&q=hello"


def test_canonicalize_keeps_duplicate_meaningful_parameters():
    assert canonicalize("https://example.com/p?b=2&b=1&utm_medium=x") == "https://example.com/p?b=1&b=2"


def test_canonicalize_does_not_resolve_dot_segments():
    # Path resolution can change server-side authorization semantics, so the
    # canonical identity deliberately leaves it to the origin server.
    assert canonicalize("http://example.com/a/./b/../c/") == "http://example.com/a/./b/../c"


def test_path_parent_is_a_url_hint_not_navigation():
    assert path_parent("https://example.com/a/b?x=1") == "https://example.com/a"
    assert path_parent("https://example.com/") is None


def test_page_parser_records_base_pagination_lazy_sources_and_refresh():
    html = """<html><head>
      <base href="/app/"><link rel="next" href="?page=2">
      <meta http-equiv="refresh" content="0; url=start">
      <script src="main.js"></script>
    </head><body>
      <a href="details">D</a>
      <img srcset="small.png 1x, large.png 2x" data-src="lazy.png">
      <form action="submit" method="post" enctype="multipart/form-data">
        <input name="title"><textarea name="body"></textarea>
      </form>
    </body></html>"""
    p = _Page()
    p.feed(html)
    assert p.base == "/app/"
    assert p.pagination["next"] == "?page=2"
    assert p.refresh == "start"
    assert p.forms[0]["enctype"] == "multipart/form-data"
    assert {i["name"] for i in p.forms[0]["inputs"]} == {"title", "body"}
    assert any(r["url"] == "lazy.png" and r.get("lazy") for r in p.resources)
    assert {r["url"] for r in p.resources if r.get("from_attr") == "srcset"} == {"small.png", "large.png"}


def test_sitemap_index_and_urlset_detection():
    idx = "<sitemapindex><sitemap><loc>https://example.com/a.xml</loc></sitemap></sitemapindex>"
    urlset = "<urlset><url><loc>https://example.com/page</loc></url></urlset>"
    assert _sitemap_entries(idx) == (["https://example.com/a.xml"], True)
    assert _sitemap_entries(urlset) == (["https://example.com/page"], False)


def test_scan_profiles_apply_defaults_and_keep_overrides():
    opts = resolve_options("standard", {"max_pages": 25, "crawl_concurrency": 2})
    assert opts["max_pages"] == 25
    assert opts["max_depth"] == PROFILE_CRAWL["standard"]["max_depth"]
    assert opts["crawl_concurrency"] == 2
    assert set(crawl_kwargs(opts)) <= {
        "max_depth", "max_endpoints", "max_forms", "max_scripts", "max_resources",
        "max_requests", "crawl_budget_seconds", "crawl_concurrency", "request_timeout",
        "sitemap_paths", "max_sitemaps"}


@pytest.mark.parametrize("bad", [
    {"max_pages": 0}, {"max_pages": True}, {"crawl_concurrency": 9},
    {"crawl_budget_seconds": 0}, {"request_timeout": "fast"},
    {"sitemap_paths": ["relative.xml"]},
])
def test_scan_budget_validation_rejects_invalid_values(bad):
    with pytest.raises(ValueError):
        resolve_options("quick", bad)


def test_planner_enforces_observed_inventory_but_exempts_discovery_rules():
    ctx = ScanContext("s", "http://example.test/", lab_scope(), None,
                      shared={"plan_enforcement": True, "pages": {"/": {"state": "observed"}}},
                      options={})
    allowed, reason = enforcement_decision(ctx, "WP-REST-001")
    assert allowed and "discovery" not in reason.lower()
    allowed, reason = enforcement_decision(ctx, "NET-UDP-001")
    assert not allowed and "service" in reason


def test_planner_accepts_operator_supplied_segmentation_targets():
    ctx = ScanContext("s", "http://example.test/", lab_scope(), None,
                      shared={"plan_enforcement": True, "pages": {"/": {"state": "observed"}}},
                      options={"expected_blocked": [{"host": "127.0.0.1", "port": 9}]})
    allowed, reason = enforcement_decision(ctx, "NET-SEG-001")
    assert allowed and "expected_blocked" in reason


def test_browser_availability_is_honest_about_unvalidated_engine():
    cap = browser.availability()
    assert cap["engine"] == "playwright"
    if not cap["available"]:
        assert cap["validated"] is False
        assert cap["observation_status"] == "unavailable"
        assert "not installed" in cap["reason"] or "unavailable" in cap["reason"].lower()


@pytest.fixture(scope="module")
def deep_target():
    srv = LabServer("deep").start()
    try:
        yield srv
    finally:
        srv.stop()


def _crawl_deep(server, **kw):
    async def go():
        scope = lab_scope()
        client = ScopedClient(scope, timeout=5)
        ctx = ScanContext("deep", server.url, scope, client)
        try:
            result = await crawl(ctx, server.url, max_pages=kw.pop("max_pages", 300),
                                 max_depth=kw.pop("max_depth", 3), max_requests=kw.pop("max_requests", 600),
                                 crawl_budget_seconds=kw.pop("crawl_budget_seconds", 120),
                                 crawl_concurrency=kw.pop("crawl_concurrency", 4), **kw)
            return ctx, result
        finally:
            await client.aclose()
    return asyncio.run(go())


@pytest.fixture(scope="module")
def deep_result(deep_target):
    return _crawl_deep(deep_target)


def test_deep_lab_recursive_sitemaps_base_href_pagination_and_redirect(deep_target, deep_result):
    ctx, result = deep_result
    pages = ctx.shared["pages"]
    assert result["pages"] >= 260 and result["failed"] == 0
    assert result["limit_reason"] is None
    kinds = [d["kind"] for d in ctx.shared["sitemaps"]]
    assert kinds.count("sitemapindex") == 1
    assert kinds.count("urlset") == 5
    base = pages[deep_target.url + "/base/relative"]
    assert base["discovery_source"] == "link"
    assert base["navigation_parent"] == deep_target.url + "/"
    page2 = pages[deep_target.url + "/list?page=2"]
    page3 = pages[deep_target.url + "/list?page=3"]
    assert page2["discovery_source"] == "link" and page3["discovery_source"] == "link"
    redirect = pages[deep_target.url + "/old"]
    assert redirect["final_url"].endswith("/pages/p-0002") and redirect["redirect_chain"]
    assert ctx.shared["discovered_pages"][deep_target.url + "/private/secret"]["state"] == "blocked_by_robots"
    assert not any("external.invalid" in u for u in pages)


def test_deep_lab_duplicate_identity_and_sitemap_provenance(deep_target, deep_result):
    ctx, _ = deep_result
    a = ctx.shared["pages"][deep_target.url + "/duplicates/a"]
    b = ctx.shared["pages"][deep_target.url + "/duplicates/b"]
    assert a["content_fingerprint"] == b["content_fingerprint"]
    assert b["duplicate_of"] == a["url"]
    orphan = ctx.shared["pages"][deep_target.url + "/orphan-deep"]
    assert orphan["discovery_source"] == "sitemap"
    assert orphan["sitemap_parent"].endswith("/sitemaps/set-0.xml")
    assert all(p.get("observed_at") and p.get("discovery_source") for p in ctx.shared["pages"].values())


def test_deep_crawl_respects_page_budget_and_reports_limit(deep_target):
    ctx, result = _crawl_deep(deep_target, max_pages=8, max_requests=60)
    assert result["pages"] <= 8
    assert result["limit_reason"] in ("max_pages", "max_requests")
    assert result["requests"] <= 60
    assert any(m.get("state") == "not_visited" for m in ctx.shared["discovered_pages"].values())
    assert ctx.shared["crawl"]["observation_note"].startswith("Counts describe requests")


def test_appmap_reports_sitemap_reference_omission_as_assumption():
    ctx = ScanContext("s", "http://example.test/", lab_scope(), None,
                      shared={"crawl": {"sitemap_pages_omitted": 185,
                                        "sitemap_page_reference_cap": 80,
                                        "limit_reached": False}},
                      options={})
    ledger = _assumptions(_Builder(ctx), [], [], [], {"observations": 0}, [])
    row = next(a for a in ledger if "sitemap URL reference" in a["assumption"])
    assert "185" in row["assumption"] and "not requested" in row["impact"]
    assert row["evidence"] and row["evidence"][0]["kind"] == "sitemap_limit"
