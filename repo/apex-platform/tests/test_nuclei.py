import asyncio, os, shutil, pytest
from pathlib import Path
from apex import scanner, nuclei_adapter as N
from apex.core.client import ScopedClient
from apex.core.context import ScanContext
from apex.db import make_engine
from conftest import lab_scope

LAB = Path(N.__file__).parent / "lab" / "nuclei-templates"
CUSTOM, REJECTED = LAB / "custom", LAB / "rejected"
HAVE_BIN = N.nuclei_bin() is not None
TPL = N.templates_dir({})
needs_bin = pytest.mark.skipif(not HAVE_BIN, reason="nuclei binary not installed (scripts/install_nuclei.sh)")
needs_tpl = pytest.mark.skipif(not (HAVE_BIN and TPL), reason="nuclei binary or default template directory (APEX_NUCLEI_TEMPLATES) missing")


def run(srv, opts, scope=None):
    r = asyncio.run(scanner.run_scan(srv.url, scope or lab_scope(), "nuclei", opts, engine=make_engine("sqlite://")))
    return r, {t["test_id"]: t for t in r["test_runs"]}


def test_linter_accepts_custom_and_rejects_bad():
    for t in CUSTOM.glob("*.yaml"):
        assert N.lint_template(t) == [], t
    probs = {t.name: N.lint_template(t) for t in REJECTED.glob("*.yaml")}
    assert any("code" in p for p in probs["bad-code.yaml"])
    assert any("OAST" in p for p in probs["bad-oast.yaml"])
    assert any("foreign" in p for p in probs["bad-foreign.yaml"])


def test_linter_rejects_bruteforce_and_garbage(tmp_path):
    (tmp_path / "bf.yaml").write_text("id: x\ninfo:\n  name: n\n  tags: tech\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/{{w}}']\n    payloads:\n      w: [a,b]\n    attack: batteringram\n")
    (tmp_path / "junk.yaml").write_text("::: not yaml [")
    (tmp_path / "noid.yaml").write_text("info:\n  name: n\nhttp:\n  - path: ['{{BaseURL}}']\n")
    assert any("payload" in p for p in N.lint_template(tmp_path / "bf.yaml"))
    assert N.lint_template(tmp_path / "junk.yaml")
    assert "missing id" in N.lint_template(tmp_path / "noid.yaml")


def test_missing_binary_blocks_not_executes(servers, monkeypatch):
    monkeypatch.setenv("APEX_NUCLEI_BIN", "/nonexistent/nuclei")
    monkeypatch.setenv("PATH", "/nonexistent")
    r, runs = run(servers["vuln"], {"nuclei_custom_templates": [str(CUSTOM)]})
    assert runs["NUC-DEFAULT-001"]["status"] == "blocked" and "binary" in runs["NUC-DEFAULT-001"]["detail"]
    assert runs["NUC-CUSTOM-001"]["status"] == "blocked"
    assert not [f for f in r["findings"] if f["rule_id"].startswith("NUC")]


def test_out_of_scope_results_are_dropped(servers):
    sc = lab_scope()
    ctx = ScanContext(scan_id="t", target=servers["vuln"].url, scope=sc, client=ScopedClient(sc, "t", 3), options={})
    rows = [{"template-id": "x", "type": "http", "matched-at": "http://203.0.113.9/a", "info": {"name": "n", "severity": "high", "tags": ["exposure"]}}]
    assert asyncio.run(N._to_findings(ctx, "NUC-CUSTOM-001", rows, ctx.target)) == 0


@needs_bin
def test_custom_templates_vuln_vs_clean(servers):
    opts = {"nuclei_custom_templates": [str(CUSTOM), str(REJECTED)], "nuclei_default": False}
    r, runs = run(servers["vuln"], opts)
    comps = {f["component"] for f in r["findings"] if f["rule_id"] == "NUC-CUSTOM-001"}
    assert comps == {"apex-lab-exposed-git-head", "apex-lab-server-banner-apache-2449", "apex-lab-js-sourcemap"}
    assert runs["NUC-CUSTOM-001"]["status"] == "executed" and "3 rejected" in runs["NUC-CUSTOM-001"]["detail"]
    for f in r["findings"]:
        if f["rule_id"] == "NUC-CUSTOM-001":
            assert f["state"] == "CONFIRMED" and len({e["independent_key"] for e in f["evidence"]}) >= 2
    r2, runs2 = run(servers["clean"], opts)
    assert not [f for f in r2["findings"] if f["rule_id"] == "NUC-CUSTOM-001"]
    assert runs2["NUC-CUSTOM-001"]["status"] == "executed"


@needs_bin
def test_only_rejected_templates_is_blocked(servers):
    _, runs = run(servers["vuln"], {"nuclei_custom_templates": [str(REJECTED)], "nuclei_default": False})
    assert runs["NUC-CUSTOM-001"]["status"] == "blocked"


@needs_bin
def test_wp_custom_template(servers):
    r, _ = run(servers["wp-vuln"], {"nuclei_custom_templates": [str(CUSTOM / "apex-wp-readme.yaml")], "nuclei_default": False})
    assert [f["component"] for f in r["findings"] if f["rule_id"] == "NUC-CUSTOM-001"] == ["apex-lab-wp-readme"]
    r, _ = run(servers["wp-clean"], {"nuclei_custom_templates": [str(CUSTOM / "apex-wp-readme.yaml")], "nuclei_default": False})
    assert not [f for f in r["findings"] if f["rule_id"].startswith("NUC")]


@needs_tpl
def test_default_templates_subset(servers):
    opts = {"nuclei_subdirs": ["http/technologies/apache/apache-detect.yaml", "http/misconfiguration/http-missing-security-headers.yaml"]}
    r, runs = run(servers["vuln"], opts)
    assert runs["NUC-DEFAULT-001"]["status"] == "executed"
    comps = {f["component"] for f in r["findings"] if f["rule_id"] == "NUC-DEFAULT-001"}
    assert "apache-detect" in comps
    r2, _ = run(servers["clean"], opts)
    assert "apache-detect" not in {f["component"] for f in r2["findings"]}


@needs_bin
def test_template_dir_missing_is_blocked(servers, monkeypatch, tmp_path):
    monkeypatch.delenv("APEX_NUCLEI_TEMPLATES", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    _, runs = run(servers["vuln"], {})
    assert runs["NUC-DEFAULT-001"]["status"] == "blocked"
