"""Native source intelligence integration tests.

These exercise the real Python lab fixtures through the same scanner, store,
reporting and API paths used by other APEX findings.
"""
import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from apex import store
from apex.api.app import create_app
from apex.core.scope import AuthorizationProfile, Mode, Scope
from apex.db import make_engine, migrate
from apex.reporting import render
from apex.scanner import run_scan
from apex.source_intel.engine import analyze_source

ROOT = Path(__file__).resolve().parent.parent
VULN = ROOT / "apex/lab/source/vuln"
CLEAN = ROOT / "apex/lab/source/clean"


def _scope() -> Scope:
    return Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY,
                 authorization=AuthorizationProfile(authorized_by="pytest", reference="source-lab", confirmed=True))


def _scan(path: Path, engine=None):
    return asyncio.run(run_scan("source", _scope(), "source", {"source_paths": [str(path)]}, engine=engine))


def test_vulnerable_source_findings_are_static_and_located():
    r = _scan(VULN)
    assert r["status"] == "completed", r.get("module_errors")
    rules = {f["rule_id"] for f in r["findings"]}
    assert {"SRC-BUG-001", "SRC-BUG-002", "SRC-BUG-003", "SRC-SEC-002", "SRC-SEC-003"} <= rules
    assert all(f["state"] != "CONFIRMED" for f in r["findings"])
    for f in r["findings"]:
        src = f.get("source") or {}
        assert src.get("file") and src.get("line")
        assert src.get("parser") == "python-ast"


def test_clean_source_has_no_defect_findings():
    r = _scan(CLEAN)
    assert not [f for f in r["findings"] if str(f["rule_id"]).startswith("SRC-")]


def test_source_map_contains_inventory_graphs_and_limits():
    p = analyze_source(VULN)
    assert p["summary"]["files"] >= 3
    assert p["summary"]["symbols"] and p["summary"]["calls"]
    assert p["languages"] and p["dependencies"]
    assert any("Python" in x for x in p["limitations"])
    assert p["call_graph"]["nodes"]


def test_incremental_reuses_unchanged_files(tmp_path):
    import shutil
    root = tmp_path / "src"
    shutil.copytree(VULN, root)
    first = _scan(root)
    second = _scan(root)
    assert second["status"] == "completed"
    assert first["findings"] and second["findings"]
    si = second["source_intelligence"]["projects"][0]
    assert si["incremental"]["mode"] == "incremental"
    assert si["incremental"]["reused_files"]


def test_persisted_source_scan_loads_with_report_outputs(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/src.db")
    migrate(eng)
    r = _scan(VULN, eng)
    loaded = store.load_scan(eng, r["id"])
    assert loaded["source_intelligence"]["projects"][0]["summary"]["findings"] >= 5
    md, _ = render(loaded, "markdown", template="source_audit")
    html, _ = render(loaded, "html", template="source_audit")
    sarif, _ = render(loaded, "sarif")
    assert "Source code intelligence" in md
    assert "SOURCE CODE INTELLIGENCE" in html.upper()
    assert "source" in sarif.lower()


def test_source_api_serves_stored_project_and_rejects_escape(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/api.db")
    migrate(eng)
    r = _scan(VULN, eng)
    with TestClient(create_app(eng)) as c:
        projects = c.get("/api/source/projects")
        assert projects.status_code == 200 and projects.json()
        pid = r["source_intelligence"]["projects"][0]["project_key"]
        one = c.get(f"/api/source/projects/{pid}")
        assert one.status_code == 200
        assert "root_path" not in one.text
        latest = c.get(f"/api/source/projects/{pid}/latest")
        assert latest.status_code == 200
        assert c.get(f"/api/source/projects/{pid}/snapshots").status_code == 200
        f = c.get(f"/api/source/projects/{pid}/file", params={"path": "app.py"})
        assert f.status_code == 200 and "def " in f.text
        assert c.get(f"/api/source/projects/{pid}/file", params={"path": "../README.md"}).status_code == 404
