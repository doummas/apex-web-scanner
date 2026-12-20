"""Tests for the vulnerability research engine: semantics, gates, fuzzing safety."""
from __future__ import annotations
import json
import os

import pytest

from apex.core.findings import Confidence, Evidence, Finding, State, VerificationPolicy, verify
from apex.research.disclosure import (CveState, DisclosureError, DisclosureState, approve_contact,
                                      approve_publication, assign_cve, build_disclosure, request_cve, transition)
from apex.research.fuzzing.base import FuzzRunConfig, FuzzSafetyError, FuzzTarget, run_isolated
from apex.research.fuzzing.crash import dedupe, minimize_bytes, regression_test, triage
from apex.research.fuzzing.orchestrator import run_fuzz
from apex.research.hypotheses import build_hypothesis
from apex.research.models import (Novelty, Outcome, Reproduction, classify, confirm_novelty,
                                  mark_reproduced)
from apex.research.property import PropertySpec, run_property
from apex.research.runner import run_research
from apex.research.semantic.engine import analyze_unit
from apex.research.semantic.ir import AnalysisUnit
from apex.research.semantic.php_adapter import SANITIZERS, analyze_file
from apex.research.semantic.py_adapter import analyze_tree


PY_SRC = '''
from flask import Flask, request
app = Flask(__name__)

def helper(q):
    import sqlite3
    return sqlite3.connect(":memory:").execute("SELECT * FROM t WHERE id=" + q)

@app.route("/view")
def view():
    ident = request.args.get("id")
    return str(helper(ident))

def safe():
    ident = request.args.get("id")
    return str(int(ident))
'''


def _py_unit(tmp_path, src=PY_SRC):
    p = tmp_path / "app.py"
    p.write_text(src)
    return analyze_tree(p)


def test_interprocedural_flow_found(tmp_path):
    flows = analyze_unit(_py_unit(tmp_path))
    sql = [f for f in flows if f.context == "sql"]
    assert sql, "expected an interprocedural SQL flow"
    assert sql[0].reachable
    assert any(p.kind == "call" for p in sql[0].path)
    assert any(p.function == "helper" for p in sql[0].path)


def test_sanitizer_suppresses_flow(tmp_path):
    flows = analyze_unit(_py_unit(tmp_path))
    # int(ident) is never passed to a sink, and the SQL flow must not come from safe()
    assert not any(f.function == "safe" and f.context == "sql" for f in flows)


def test_php_prepare_is_not_a_sink():
    src = '''<?php
add_action('wp_ajax_nopriv_x', 'handler');
function handler() {
    global $wpdb;
    $id = $_GET['id'];
    $wpdb->query("DELETE FROM t WHERE id=" . $id);
    $wpdb->query($wpdb->prepare("DELETE FROM t WHERE id=%d", $id));
    echo "hi " . $id;
}
'''
    unit = AnalysisUnit(language="php", sanitizers=dict(SANITIZERS))
    unit.functions.extend(analyze_file("a.php", src))
    flows = analyze_unit(unit)
    sql = [f for f in flows if f.context == "sql"]
    assert len(sql) == 1, "only the unprepared query should be a SQL flow"
    assert sql[0].reachable
    html = [f for f in flows if f.context == "html"]
    assert html


def test_research_candidates_are_not_confirmed(tmp_path):
    run = run_research([str(tmp_path)])
    p = tmp_path / "v.py"
    p.write_text("import os\ndef h():\n    cmd = input()\n    os.system(cmd)\n")
    run = run_research([str(tmp_path)])
    assert run.findings
    for f in run.findings:
        assert f.state == State.RESEARCH_CANDIDATE
        res = verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
        assert f.state == State.RESEARCH_CANDIDATE
        assert res.to_state != State.CONFIRMED


def test_research_validation_requires_explicit_review():
    f = Finding(rule_id="RES-SEM-001", title="t", asset="a", category="novel-research", observation="o",
                state=State.RESEARCH_VALIDATED,
                evidence=[Evidence(kind="note", summary="s", source="s1")])
    verify(f, VerificationPolicy(can_confirm=True, static_only=True, allows_research_validation=True))
    assert f.state == State.RESEARCH_CANDIDATE
    g = Finding(rule_id="RES-SEM-001", title="t", asset="a", category="novel-research", observation="o",
                state=State.RESEARCH_VALIDATED,
                evidence=[Evidence(kind="note", summary="s", source="s1")])
    verify(g, VerificationPolicy(can_confirm=True, allows_research_validation=True))
    assert g.state == State.RESEARCH_VALIDATED


def test_classification_never_claims_novelty_automatically(tmp_path):
    run = run_research([str(tmp_path)])
    cand = next(c for c in run.candidates if c.hypothesis.context == "exec") if run.candidates else None
    if cand is None:
        pytest.skip("no exec candidate in fixture")
    assert cand.outcome == Outcome.POTENTIAL_WEAKNESS
    assert cand.novelty in (Novelty.UNASSESSED, Novelty.NO_MATCH_FOUND)
    with pytest.raises(ValueError):
        confirm_novelty(cand, "", "")


def test_advisory_match_marks_known_and_keeps_cve():
    run = run_research([str(__file__)])
    if not run.candidates:
        pytest.skip("no candidates")
    h = run.candidates[0].hypothesis
    adv = [{"id": "ADV-1", "component": h.component, "cwe": h.cwe, "cves": ["CVE-2020-0001"], "ranges": []}]
    c = classify(h, adv, None)
    assert c.outcome == Outcome.KNOWN
    assert c.cve_matches == ["CVE-2020-0001"]


def _repro(cand):
    return mark_reproduced(cand, Reproduction(method="pytest", commands=["pytest -q"], input_sha256="a" * 64,
                                              observed="payload executed in local build", performed_by="analyst",
                                              independent=True))


def test_disclosure_gates(tmp_path):
    p = tmp_path / "x.py"
    p.write_text("import os\ndef h():\n    x = input()\n    os.system(x)\n")
    run = run_research([str(tmp_path)], advisories=[])
    cand = run.candidates[0]
    with pytest.raises(DisclosureError):
        build_disclosure(cand, vendor="v", contact="s@e", actor="me")
    _repro(cand)
    rec = build_disclosure(cand, vendor="v", contact="s@e", actor="me")
    assert rec.state == DisclosureState.DRAFT
    with pytest.raises(DisclosureError):
        transition(rec, DisclosureState.PUBLISHED, actor="me", note="x")
    transition(rec, DisclosureState.READY_FOR_REVIEW, actor="me")
    with pytest.raises(DisclosureError):
        transition(rec, DisclosureState.APPROVED_TO_CONTACT, actor="me", note="ok")
    approve_contact(rec, approver="lead", rationale="verified in lab")
    transition(rec, DisclosureState.APPROVED_TO_CONTACT, actor="me", note="approved")
    assert rec.approved_by == "lead"


def test_cve_identifier_is_never_generated(tmp_path):
    p = tmp_path / "x.py"
    p.write_text("import os\ndef h():\n    x = input()\n    os.system(x)\n")
    cand = run_research([str(tmp_path)], advisories=[]).candidates[0]
    _repro(cand)
    rec = request_cve(cand, cna="Example CNA", actor="analyst")
    assert rec.cve_id is None and rec.state == CveState.REQUESTED
    with pytest.raises(DisclosureError):
        assign_cve(rec, "CVE-2024-1234", assigned_by="", evidence="")
    with pytest.raises(DisclosureError):
        assign_cve(rec, "not-a-cve", assigned_by="CNA", evidence="mail")
    assign_cve(rec, "CVE-2024-12345", assigned_by="Example CNA", evidence="assignment email 2024-01-01")
    assert rec.state == CveState.ASSIGNED


def test_fuzz_refuses_remote_targets():
    t = FuzzTarget(path="https://example.com/harness")
    with pytest.raises(FuzzSafetyError):
        FuzzRunConfig(target=t, max_seconds=5).validate()
    with pytest.raises(FuzzSafetyError):
        FuzzRunConfig(target=FuzzTarget(path=__file__), max_seconds=10_000).validate()


def test_fuzz_reports_unavailable_adapter(tmp_path):
    harness = tmp_path / "fuzz_x.py"
    harness.write_text("import atheris\natheris.Setup([], lambda d: None)\natheris.Fuzz()\n")
    t = FuzzTarget(path=str(harness), adapter="Atheris")
    r = run_fuzz(FuzzRunConfig(target=t, max_seconds=2, workdir=str(tmp_path / "work")))
    if r.available:
        pytest.skip("Atheris is installed; unavailable path cannot be exercised")
    assert not r.available and "not installed" in r.error
    assert r.crashes == []


def test_crash_triage_dedupe_and_minimize():
    stack = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n #0 0x1 in parse_input /a.c:4\n #1 0x2 in main /a.c:9"
    t = triage(stack)
    assert t.bucket == "likely_memory_safety" and t.security_relevant == "candidate"
    a = {"sha256": "a" * 64, "stack": stack, "size": 10}
    b = {"sha256": "b" * 64, "stack": stack, "size": 4}
    out = dedupe([a, b])
    assert len(out) == 1 and out[0]["size"] == 4
    data = b"AAAAbbbbCCCC"
    calls = {"n": 0}

    def still(d):
        calls["n"] += 1
        return b"bbbb" in d
    small, rounds = minimize_bytes(data, still, max_rounds=50)
    assert small == b"bbbb" and rounds > 0


def test_regression_test_is_real_pytest():
    body = regression_test(name="crash one", target="/tmp/harness", input_path="/tmp/crash-1", adapter="libFuzzer")
    assert "def test_crash_one_does_not_crash" in body
    assert "subprocess.run" in body and "returncode" in body


def test_isolated_run_enforces_timeout(tmp_path):
    r = run_isolated(["python3", "-c", "import time; time.sleep(30)"], cwd=str(tmp_path), timeout=1,
                     cpu_seconds=5, memory_mb=128)
    assert r.timed_out


def test_property_passes_and_falsifies(tmp_path):
    target = tmp_path / "m.py"
    target.write_text("def f(x):\n    return len(str(x))\n")
    prop = tmp_path / "p.py"
    prop.write_text("def ok(x, result):\n    return result >= 0\n")
    spec = PropertySpec(name="len_nonneg", target=str(target), function="f", kind="invariant",
                        property_file=str(prop), property_function="ok", seed=1, cases=6)
    res = run_property(spec, str(tmp_path / "w"))
    assert res.status == "passed" and res.runs == 6

    bad = tmp_path / "bad.py"
    bad.write_text("def never(x, result):\n    return False\n")
    spec2 = PropertySpec(name="always_bad", target=str(target), function="f", kind="invariant",
                         property_file=str(bad), property_function="never", seed=1, cases=3)
    res2 = run_property(spec2, str(tmp_path / "w2"))
    assert res2.status == "falsified" and res2.has_failing_input


def test_persistence_and_metrics(engine, tmp_path):
    from apex.research.persistence import load_candidates, research_metrics, save_candidates
    (tmp_path / "z.py").write_text("import os\ndef h():\n    x = input()\n    os.system(x)\n")
    run = run_research([str(tmp_path)])
    assert run.candidates
    save_candidates(engine, None, [c.to_dict() for c in run.candidates])
    rows = load_candidates(engine)
    assert rows and rows[0]["rule_id"].startswith("RES-")
    m = research_metrics(engine)
    assert m["candidates_total"] == len(run.candidates)
    assert "confirmed_novel_vulnerability" not in m["candidates_by_outcome"]


def test_api_research_endpoints(engine):
    from fastapi.testclient import TestClient
    from apex.api.app import create_app
    c = TestClient(create_app(engine))
    m = c.get("/api/research/metrics")
    assert m.status_code == 200 and "candidates_total" in m.json()
    assert c.get("/api/research/candidates").status_code == 200
    assert c.get("/api/research/adapters").status_code == 200
    assert c.get("/api/research/fuzz-runs").status_code == 200
    assert c.get("/api/research/disclosures").status_code == 200
    assert c.get("/api/research/cve-records").status_code == 200
