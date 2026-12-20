"""Acceptance tests for the integrated 0.8 application inventory.

These tests exercise a real local lab target.  They assert that every displayed
item has a recorded provenance and that hypotheses stay separate from findings.
"""
import asyncio
import json
import tempfile
import xml.etree.ElementTree as ET

import pytest
from fastapi.testclient import TestClient

from apex.api.app import create_app
from apex.db import make_engine, migrate
from apex.reporting import build, to_html, to_markdown
from apex.reporting.pdf import to_pdf
from apex.scanner import run_scan
from tests.conftest import lab_scope


def _scan(servers, kind, **opts):
    eng = make_engine(f"sqlite:///{tempfile.mkdtemp(prefix='apex-appmap-')}/scan.db")
    migrate(eng)
    options = {"offline": True}
    options.update(opts)
    r = asyncio.run(run_scan(servers[kind].url, lab_scope(), "web", options, engine=eng))
    assert r["status"] == "completed", r.get("module_errors")
    app = (r.get("state") or {}).get("application_map")
    assert app, "application inventory was not recorded"
    return eng, r, app


@pytest.fixture(scope="module")
def map_run(servers):
    return _scan(servers, "map")


@pytest.fixture(scope="module")
def clean_run(servers):
    return _scan(servers, "map-clean")


def test_inventory_provenance_states_and_scope(map_run):
    _, r, app = map_run
    pages = {p["path"]: p for p in app["pages"]}
    assert "/orphan-page" in pages and pages["/orphan-page"]["discovery_source"] == "sitemap"
    assert pages["/orphan-page"]["state"] == "observed"
    blocked = pages["/private/note"]
    assert blocked["state"] == "blocked_by_robots"
    assert blocked["status"] is None and blocked["discovered_from"].endswith("/sitemap.xml")
    assert app["summary"]["pages_blocked"] == 1
    assert all(p.get("discovered_from") is not None or p.get("discovery_source") == "target" for p in app["pages"])
    assert all(p.get("observed_at") for p in app["pages"])
    host = r["target"].split("//", 1)[1].rstrip("/")
    assert all(p["url"].split("//", 1)[1].startswith(host) for p in app["pages"])
    assert all(e["url"].split("//", 1)[1].startswith(host) for e in app["endpoints"])


def test_graph_nodes_edges_and_provenance_are_recorded(map_run):
    _, _, app = map_run
    allowed = {"observed", "declared", "documented", "inferred", "unknown"}
    for graph in (app["architecture"], app["rtig"]):
        nodes = graph["nodes"]
        edges = graph["edges"]
        ids = {n["id"] for n in nodes}
        assert len(ids) == len(nodes)
        assert all(n.get("provenance") in allowed for n in nodes)
        assert all(n.get("evidence") for n in nodes)
        assert all(e.get("provenance") in allowed for e in edges)
        assert all(e.get("evidence") for e in edges)
        assert all(e["source"] in ids and e["target"] in ids for e in edges)
    assert app["rtig"]["trust_boundaries"]
    assert all(b.get("provenance") in allowed and b.get("evidence") for b in app["rtig"]["trust_boundaries"])


def test_hypotheses_are_not_findings(map_run):
    _, r, app = map_run
    assert app["hypotheses"]
    assert all(h["not_a_finding"] and h["status"] == "unverified" for h in app["hypotheses"])
    assert all(h["evidence"] for h in app["hypotheses"])
    finding_text = json.dumps(r.get("findings") or [])
    assert "HYP-001" not in finding_text
    assert all(not h["id"].startswith("APX-") for h in app["hypotheses"])
    assert app["authorization_matrix"] == [] and "unassessed" in json.dumps(app["assumption_ledger"])


def test_clean_target_comparison(clean_run):
    _, r, app = clean_run
    assert app["hypotheses"] == []
    csrf = next(c for c in app["controls"] if c["name"] == "CSRF token or equivalent protection")
    assert csrf["result"] == "token_observed"
    assert not any("no security requirement" in h["title"] for h in app["hypotheses"])


def test_unknown_and_unvisited_states_are_explicit(servers):
    _, r, app = _scan(servers, "map", max_pages=2, exclude_tests=["WEB-CORS-001"])
    assert app["summary"]["pages_not_visited"] > 0
    assert any(p["state"] == "not_visited" for p in app["pages"])
    rule = next(x for x in app["plan"]["rules"] if x["id"] == "WEB-CORS-001")
    assert rule["decision"] == "excluded_by_operator" and rule["selected"] is False
    runs = [x for x in r.get("test_runs") or [] if x.get("test_id") == "WEB-CORS-001"]
    assert runs and all(x["status"] == "skipped" for x in runs)
    assert "enforced at test dispatch" in app["plan"]["execution_note"]
    assert app["plan"]["enforcement"]["inventory_aware_dispatch"] is True


def test_report_and_export_integration(map_run):
    eng, r, app = map_run
    data = build(r)
    assert data["application_inventory"]["summary"]["pages_discovered"] == app["summary"]["pages_discovered"]
    md = to_markdown(r)
    html = to_html(r)
    for text in ("Application intelligence", "Website sitemap", "Security assumption ledger", "Authorization matrix"):
        assert text in md and text in html
    assert "Research hypotheses (unverified; not findings)" in md
    assert "Research hypotheses" in html
    assert "not a finding" in html
    assert "No identity-based authorization comparison was recorded" in html
    pdf = to_pdf(r)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1000
    # Existing report structures remain present.
    assert data["summary"]["total"] == len(r.get("findings") or [])
    assert data["quality"]["passed"] is True

    with TestClient(create_app(eng)) as c:
        sid = r["id"]
        got = c.get(f"/api/scans/{sid}/application")
        assert got.status_code == 200 and got.json()["scan_id"] == sid
        exported = c.get(f"/api/scans/{sid}/application/export?fmt=json").json()
        assert exported["summary"] == app["summary"]
        mm = c.get(f"/api/scans/{sid}/application/export?fmt=mermaid&view=architecture")
        assert mm.status_code == 200 and mm.text.startswith("graph LR")
        sv = c.get(f"/api/scans/{sid}/application/export?fmt=svg&view=rtig")
        assert sv.status_code == 200 and sv.headers["content-type"].startswith("image/svg+xml")
        root = ET.fromstring(sv.text)
        assert root.tag.endswith("svg")
        assert c.get(f"/api/scans/{sid}/application/export?fmt=png").status_code == 422
        assert c.get("/api/scans/nope/application").status_code == 404
