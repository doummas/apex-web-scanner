"""Intelligence-to-detection pipeline for VPI.

Lifecycle: discover -> normalize -> extract root cause -> group -> gap analysis ->
propose rule -> generate safe regression fixtures -> validate -> submit ->
human review -> publish -> monitor.

No function in this module publishes a rule automatically. Validation can only
move a proposal to ``pending_review`` or ``needs_revision``. Publishing requires
``review_proposal`` with an explicit human reviewer name.
"""
from __future__ import annotations

import time
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

from . import store
from .catalog import PATTERNS
from .connectors import ConnectorContext, ConnectorError, ConnectorUnavailable, get_connector
from .engines import evaluate_case, run_embedded_tests
from .prioritization import prioritize
from .rules import RuleValidationError, make_builtin_rule, next_version, validate_rule_spec


class PipelineError(ValueError):
    pass


AUTOMATED_REVIEWERS = {"", "system", "auto", "automation", "apex", "ai", "model", "bot"}


# ---------------------------------------------------------------------------
# 1-4: discover, normalize, extract, group
# ---------------------------------------------------------------------------
def ingest_source(engine: Engine, source_id: str, tenant: str = store.DEFAULT_TENANT, *, limit: int = 100,
                  since: str | None = None, ctx: ConnectorContext | None = None, actor: str = "operator") -> dict:
    store.seed_sources(engine, tenant)
    source = store.get_source(engine, source_id, tenant)
    if not source:
        raise PipelineError(f"unknown VPI source: {source_id}")
    connector = get_connector(source, ctx)
    try:
        records = connector.fetch(limit=limit, since=since)
    except ConnectorUnavailable as exc:
        store.event_standalone(engine, tenant, "ingest_unavailable", "source", source["id"], {"error": str(exc)}, actor)
        raise
    except ConnectorError as exc:
        store.event_standalone(engine, tenant, "ingest_error", "source", source["id"], {"error": str(exc)}, actor)
        raise
    fetched = len(records)
    new = 0
    for raw in records:
        raw = dict(raw)
        raw.setdefault("source_id", source["id"])
        raw["source_id"] = source["id"]
        raw.setdefault("attribution", source.get("attribution", ""))
        _, inserted = store.insert_discovered(engine, tenant, raw)
        new += int(inserted)
    with engine.begin() as c:
        c.execute(text("UPDATE vpi_sources SET last_ingested_at=:n,updated_at=:n WHERE tenant_id=:t AND id=:i"),
                  {"n": time.time(), "t": tenant, "i": source["id"]})
        store.event(c, tenant, "ingested", "source", source["id"], {"fetched": fetched, "new": new, "limit": limit, "since": since}, actor)
    normalized = normalize_pending(engine, tenant, actor=actor)
    return {"source_id": source["id"], "fetched": fetched, "new": new, "normalized": normalized, "tenant_id": tenant}


def normalize_pending(engine: Engine, tenant: str = store.DEFAULT_TENANT, *, actor: str = "system") -> int:
    rows = store.pending_normalization(engine, tenant)
    n = 0
    for row in rows:
        store.persist_normalized(engine, tenant, row)
        n += 1
    return n


def ingest_records(engine: Engine, tenant: str, records: list[dict], *, source_id: str = "operator-import", actor: str = "operator") -> dict:
    """Import already-fetched public records. Each record must carry source attribution."""
    if not isinstance(records, list):
        raise PipelineError("records must be a list")
    if len(records) > 1000:
        raise PipelineError("a single import is limited to 1000 records")
    new = 0
    for raw in records:
        if not isinstance(raw, dict):
            continue
        raw = dict(raw)
        raw.setdefault("source_id", source_id)
        _, inserted = store.insert_discovered(engine, tenant, raw)
        new += int(inserted)
    normalized = normalize_pending(engine, tenant, actor=actor)
    return {"fetched": len(records), "new": new, "normalized": normalized, "tenant_id": tenant}


# ---------------------------------------------------------------------------
# 5-7: gap analysis, proposals, regression fixtures
# ---------------------------------------------------------------------------
def _active_rule_ids(engine: Engine, tenant: str) -> set[str]:
    return {r["rule_id"] for r in store.active_rules(engine, tenant)}


def _open_proposals_for_rule(engine: Engine, tenant: str, rule_id: str) -> list[dict]:
    return [p for p in store.list_proposals(engine, tenant) if p["rule_id"] == rule_id and p["status"] in ("proposed", "validated", "pending_review")]


def gap_analysis(engine: Engine, tenant: str = store.DEFAULT_TENANT, *, actor: str = "operator") -> dict:
    """Find normalized patterns without active coverage and propose deterministic rules.

    No AI model is needed. An optional AI analysis can supply text later, but the
    executable rule and fixtures here come from reviewed templates.
    """
    store.ensure_builtin_rules(engine, tenant)
    active = _active_rule_ids(engine, tenant)
    with engine.connect() as c:
        rows = [_report_row(r, full=True) for r in c.execute(text("SELECT * FROM vpi_reports WHERE tenant_id=:t AND processing_status IN ('normalized','grouped') ORDER BY ingested_at"), {"t": tenant}).mappings()]
    uncovered: dict[str, list[dict]] = {}
    for r in rows:
        norm = r.get("normalized") or {}
        pattern = norm.get("detection_pattern")
        rule_id = norm.get("suggested_rule_id")
        if pattern in PATTERNS and rule_id and rule_id not in active:
            uncovered.setdefault(pattern, []).append(r)
    proposals: list[dict] = []
    skipped = 0
    for pattern, reports in uncovered.items():
        rule_id = PATTERNS[pattern]["rule_id"]
        if _open_proposals_for_rule(engine, tenant, rule_id):
            skipped += 1
            continue
        refs: list[str] = []
        for r in reports:
            refs.append(f"{r['source_id']}:{r['external_id']}" + (f" ({r['cve_id']})" if r.get("cve_id") else ""))
            refs.extend((r.get("normalized") or {}).get("references") or [])
        refs = list(dict.fromkeys(refs))[:20]
        rule = make_builtin_rule(pattern, version="0.1.0", review_status="draft", author="VPI deterministic proposal generator (unreviewed)",
                                 source_refs=refs or [f"APEX VPI pattern catalogue: {pattern}"])
        rule["generated_from_patterns"] = pattern
        rule["evidence_level"] = "potential_pattern"
        rationale = (f"Gap: {len(reports)} normalized record(s) map to {pattern} ({PATTERNS[pattern]['name']}), and no active APEX rule covers it. "
                     f"Root-cause family: {PATTERNS[pattern]['family']}. The proposal is generated deterministically and is not approved or executable "
                     "until it passes embedded positive/negative fixtures and an explicit human review.")
        proposal = store.create_proposal(engine, tenant, rule, (reports[0].get("normalized") or {}).get("pattern_id"), rationale, refs, "deterministic-template")
        with engine.begin() as c:
            pid = (reports[0].get("normalized") or {}).get("pattern_id")
            if pid:
                store._rel(c, tenant, "pattern", pid, "proposed_rule", "proposal", proposal["id"], "coverage gap analysis")
        proposals.append(proposal)
    store.event_standalone(engine, tenant, "gap_analysis", "tenant", tenant,
                           {"uncovered_patterns": sorted(uncovered), "proposals_created": len(proposals), "skipped_existing": skipped}, actor)
    return {"tenant_id": tenant, "uncovered_patterns": sorted(uncovered), "proposals_created": len(proposals),
            "skipped_existing": skipped, "proposal_ids": [p["id"] for p in proposals],
            "active_rule_count": len(active), "catalog_rule_count": len(PATTERNS)}


def validate_proposal(engine: Engine, tenant: str, proposal_id: str, *, actor: str = "operator") -> dict:
    """Generate/check embedded regression fixtures, measure FP behaviour, and record results."""
    proposal = store.get_proposal(engine, tenant, proposal_id)
    if not proposal:
        raise PipelineError("unknown proposal")
    if proposal["status"] in ("published", "rejected"):
        raise PipelineError(f"proposal is {proposal['status']} and cannot be re-validated")
    rule = proposal["rule"]
    rule["review_status"] = "validated"
    problems = validate_rule_spec(rule)
    if problems:
        rule["review_status"] = "needs_revision"
        store.update_proposal(engine, tenant, proposal_id, status="needs_revision", rule=rule, rationale=proposal["rationale"] + " Validation problems: " + "; ".join(problems))
        raise RuleValidationError(problems)
    result = run_embedded_tests(rule)
    test = store.save_rule_test(engine, tenant, rule["rule_id"], result, proposal_id=proposal_id, rule_version=rule["version"], suite="embedded-fixtures")
    status = "validated" if result["status"] == "pass" else "needs_revision"
    if status == "needs_revision":
        rule["review_status"] = "needs_revision"
    store.update_proposal(engine, tenant, proposal_id, status=status, rule=rule)
    with engine.begin() as c:
        store._rel(c, tenant, "pattern", proposal.get("pattern_id") or "", "has_regression_test", "rule_test", test["id"], f"{rule['rule_id']} {result['status']}")
        store._rel(c, tenant, "rule", rule["rule_id"], "has_regression_test", "rule_test", test["id"], f"TPR={result['tpr']} FPR={result['fpr']}")
        store._rel(c, tenant, "rule", rule["rule_id"], "proposed_by", "proposal", proposal_id, "validated proposal")
    store.event_standalone(engine, tenant, "validation_complete", "proposal", proposal_id,
                           {"status": status, "test_id": test["id"], "tpr": result["tpr"], "fpr": result["fpr"], "fnr": result["fnr"]}, actor)
    return {"proposal_id": proposal_id, "status": status, "test": test, "rule_id": rule["rule_id"], "rule_version": rule["version"]}


def submit_for_review(engine: Engine, tenant: str, proposal_id: str, *, actor: str = "operator") -> dict:
    proposal = store.get_proposal(engine, tenant, proposal_id)
    if not proposal:
        raise PipelineError("unknown proposal")
    if proposal["status"] != "validated":
        raise PipelineError("only a proposal that passed validation can be submitted for review")
    tests = store.list_rule_tests(engine, tenant, proposal_id=proposal_id, limit=1)
    if not tests or tests[0]["status"] != "pass":
        raise PipelineError("no passing regression test is recorded for this proposal")
    store.update_proposal(engine, tenant, proposal_id, status="pending_review")
    store.event_standalone(engine, tenant, "submitted_for_review", "proposal", proposal_id, {"rule_id": proposal["rule_id"]}, actor)
    return {"proposal_id": proposal_id, "status": "pending_review"}


def analyze(engine: Engine, tenant: str = store.DEFAULT_TENANT, *, actor: str = "operator", validate: bool = True, submit: bool = True) -> dict:
    """Run gap analysis and, optionally, validation and submission. Never publishes."""
    gap = gap_analysis(engine, tenant, actor=actor)
    validated, submitted, failed = [], [], []
    for pid in gap["proposal_ids"]:
        if not validate:
            continue
        try:
            res = validate_proposal(engine, tenant, pid, actor=actor)
            validated.append({"proposal_id": pid, "status": res["status"], "tpr": res["test"]["tpr"], "fpr": res["test"]["fpr"]})
            if submit and res["status"] == "validated":
                submit_for_review(engine, tenant, pid, actor=actor)
                submitted.append(pid)
        except PipelineError as exc:
            failed.append({"proposal_id": pid, "error": str(exc)})
    return {**gap, "validated": validated, "submitted": submitted, "failed": failed,
            "note": "Automated analysis stops at pending_review. Publishing requires review_proposal with a human reviewer."}


# ---------------------------------------------------------------------------
# 10-11: human approval and publication
# ---------------------------------------------------------------------------
def review_proposal(engine: Engine, tenant: str, proposal_id: str, *, decision: str, reviewer: str, note: str) -> dict:
    """Human approval gate. No AI or automated actor can publish a rule."""
    decision = str(decision or "").lower()
    reviewer = str(reviewer or "").strip()
    note = str(note or "").strip()
    if decision not in ("approve", "reject", "request_changes"):
        raise PipelineError("decision must be approve, reject or request_changes")
    if reviewer.lower() in AUTOMATED_REVIEWERS or len(reviewer) < 2:
        raise PipelineError("an explicit human reviewer name is required; automated approval is refused")
    if len(note) < 3:
        raise PipelineError("a review note is required")
    proposal = store.get_proposal(engine, tenant, proposal_id)
    if not proposal:
        raise PipelineError("unknown proposal")
    if proposal["status"] not in ("pending_review", "validated", "needs_revision"):
        raise PipelineError(f"proposal is {proposal['status']} and cannot be reviewed")
    rule = proposal["rule"]
    if decision == "approve":
        if proposal["status"] != "pending_review":
            raise PipelineError("only a proposal in pending_review can be approved")
        tests = store.list_rule_tests(engine, tenant, proposal_id=proposal_id, limit=1)
        if not tests or tests[0]["status"] != "pass" or tests[0]["false_positive"] != 0 or tests[0]["false_negative"] != 0:
            raise PipelineError("approval refused: no passing positive/negative validation with zero false positives and zero false negatives")
        existing = store.rule_version(engine, tenant, rule["rule_id"])
        if existing and existing.get("version") == rule.get("version"):
            rule["version"] = next_version(existing["version"])
        elif existing:
            rule["version"] = next_version(max(existing["version"], rule.get("version") or "0.0.0"))
        else:
            rule["version"] = "1.0.0"
        rule["review_status"] = "approved"
        rule["approved_by"] = reviewer
        rule["approved_at"] = time.time()
        rule["source_refs"] = list(dict.fromkeys((rule.get("source_refs") or []) + proposal.get("source_refs", [])))
        problems = validate_rule_spec(rule)
        if problems:
            raise RuleValidationError(problems)
        # Re-run fixtures against the final versioned rule before publication.
        final = run_embedded_tests(rule)
        if final["status"] != "pass":
            raise PipelineError("final validation failed after review edits; publication refused")
        store.add_review(engine, tenant, proposal_id, rule["rule_id"], "approve", reviewer, note)
        version = store.publish_version(engine, tenant, rule, proposal_id, reviewer, note)
        store.update_proposal(engine, tenant, proposal_id, status="published", rule=rule)
        with engine.begin() as c:
            if proposal.get("pattern_id"):
                store._rel(c, tenant, "pattern", proposal["pattern_id"], "published_rule", "rule", rule["rule_id"], f"version {rule['version']} approved by {reviewer}")
                store._rel(c, tenant, "rule", rule["rule_id"], "has_rule_version", "rule_version", f"{rule['rule_id']}@{rule['version']}", "published version")
            for test in store.list_rule_tests(engine, tenant, proposal_id=proposal_id, limit=1):
                store._rel(c, tenant, "rule", rule["rule_id"], "has_regression_test", "rule_test", test["id"], "approved regression test")
        return {"proposal_id": proposal_id, "status": "published", "rule_id": rule["rule_id"], "version": rule["version"],
                "active": version.get("active"), "approved_by": reviewer}
    store.add_review(engine, tenant, proposal_id, rule["rule_id"], decision, reviewer, note)
    new_status = "rejected" if decision == "reject" else "needs_revision"
    store.update_proposal(engine, tenant, proposal_id, status=new_status)
    return {"proposal_id": proposal_id, "status": new_status, "rule_id": rule["rule_id"]}


# ---------------------------------------------------------------------------
# 12: execution and monitoring
# ---------------------------------------------------------------------------
def run_active_rules(engine: Engine, tenant: str, cases: list[dict], *, scan_id: str | None = None, target: str = "",
                     max_cases: int = 500, max_seconds: float = 5.0) -> dict:
    """Evaluate active rules against safe observation bundles. No network I/O."""
    if not isinstance(cases, list):
        raise PipelineError("cases must be a list")
    started = time.perf_counter()
    cases = cases[:max_cases]
    rules = store.active_rules(engine, tenant)
    by_pattern: dict[str, list[dict]] = {}
    for r in rules:
        by_pattern.setdefault(r["rule"].get("pattern") or "", []).append(r)
    matches: list[dict] = []
    evaluated = 0
    case_errors: list[str] = []
    for case in cases:
        if time.perf_counter() - started > max_seconds:
            case_errors.append(f"rule execution budget of {max_seconds}s reached; remaining cases were not evaluated")
            break
        if not isinstance(case, dict):
            case_errors.append("case must be an object")
            continue
        kind = str(case.get("kind") or (case.get("data") or {}).get("kind") or "")
        data = case.get("data") or {}
        # A case may declare its observation kind; pattern comes from case['kind']
        # or from a 'pattern' field inside data.
        pattern = kind if kind in PATTERNS else str(data.get("pattern") or "")
        for rv in by_pattern.get(pattern, []):
            rule = rv["rule"]
            t0 = time.perf_counter()
            res = evaluate_case(rule, case)
            evaluated += 1
            if res.get("matched"):
                matches.append({"rule": rule, "rule_version": rv["version"], "pattern_id": data.get("pattern_id") or store.pattern_for_pattern(pattern),
                                "case_id": str(case.get("id") or case.get("case_id") or f"case-{evaluated}"),
                                "target": str(case.get("target") or target), "source": str(case.get("source") or data.get("source") or ""),
                                "reason": res.get("reason", ""), "evidence": res.get("evidence") or [], "facts": res.get("facts") or {},
                                "duration_ms": round((time.perf_counter() - t0) * 1000, 3)})
    for rv in rules:
        pattern = rv["rule"].get("pattern")
        relevant = sum(1 for c in cases if isinstance(c, dict) and ((c.get("kind") in (pattern,)) or ((c.get("data") or {}).get("pattern") == pattern)))
        if relevant:
            found = sum(1 for m in matches if m["rule"]["rule_id"] == rv["rule_id"])
            store.record_rule_run(engine, tenant, rv["rule_id"], rv["version"], scan_id, target, found, relevant, round((time.perf_counter() - started) * 1000, 3))
    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    if scan_id:
        store.event_standalone(engine, tenant, "rules_executed", "scan", scan_id, {"cases": len(cases), "evaluated": evaluated, "matches": len(matches), "duration_ms": duration_ms})
    return {"tenant_id": tenant, "cases_total": len(cases), "evaluations": evaluated, "matches": matches, "duration_ms": duration_ms,
            "errors": case_errors, "rules_active": len(rules)}


def monitor(engine: Engine, tenant: str = store.DEFAULT_TENANT) -> dict:
    """Effectiveness view derived only from recorded rule tests and runs."""
    with engine.connect() as c:
        tests = [dict(r) for r in c.execute(text("SELECT * FROM vpi_rule_tests WHERE tenant_id=:t ORDER BY created_at DESC"), {"t": tenant}).mappings()]
        runs = [dict(r) for r in c.execute(text("SELECT * FROM vpi_rule_runs WHERE tenant_id=:t ORDER BY created_at DESC"), {"t": tenant}).mappings()]
        active = [dict(r) for r in c.execute(text("SELECT rule_id,version,approved_by,approved_at FROM vpi_rule_versions WHERE tenant_id=:t AND active=1"), {"t": tenant}).mappings()]
    latest_test: dict[str, dict] = {}
    for t in tests:
        latest_test.setdefault(t["rule_id"], t)
    by_rule: dict[str, dict] = {}
    for r in active:
        rid = r["rule_id"]
        t = latest_test.get(rid)
        rr = [x for x in runs if x["rule_id"] == rid]
        by_rule[rid] = {"version": r["version"], "approved_by": r["approved_by"], "approved_at": r["approved_at"],
                        "latest_test": {k: t.get(k) for k in ("id", "status", "tpr", "fpr", "fnr", "detection_latency_ms", "evidence_completeness", "execution_cost_ms", "created_at")} if t else None,
                        "executions": len(rr), "cases_evaluated": sum(x["cases_total"] or 0 for x in rr), "findings": sum(x["findings"] or 0 for x in rr),
                        "last_executed_at": rr[0]["created_at"] if rr else None}
    return {"tenant_id": tenant, "active_rules": len(active), "tests_total": len(tests), "tests_passed": sum(1 for t in tests if t["status"] == "pass"),
            "rule_runs_total": len(runs), "findings_linked_total": sum(x["findings"] or 0 for x in runs), "by_rule": by_rule,
            "note": "Effectiveness is measured on safe embedded fixtures and recorded rule runs. No claim is made about real-world detection beyond those observations."}


def prioritized(engine: Engine, tenant: str = store.DEFAULT_TENANT, *, scanned_products: list[str] | None = None) -> list[dict]:
    return prioritize(store.priority_rows(engine, tenant, scanned_products), scanned_products=scanned_products)


# Internal imports kept at the bottom to avoid a circular import at module load.
def _report_row(row: Any, full: bool = True) -> dict:
    return store._report_row(row, full=full)
