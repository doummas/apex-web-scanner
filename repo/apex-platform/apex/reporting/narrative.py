"""Evidence-linked assessment narrative built only from persisted scan facts.

This is deliberately deterministic.  It is not a generative model and cannot
create a technical observation, vulnerability, CVE, or verification result.
Each statement records the stored record it came from.  Statements that go
beyond a direct count are labelled as inferences and require human review.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from . import model


def _item(text: str, basis: str, *, kind: str = "observation",
          human_review_required: bool = False, refs: list[str] | None = None) -> dict:
    return {
        "statement": text,
        "evidence_basis": basis,
        "classification": kind,
        "human_review_required": human_review_required,
        "source_refs": refs or [],
    }


def build_narrative(scan: dict, findings: list[dict], comparison: dict | None = None) -> dict:
    """Create a factual narrative from records already present in the scan."""
    fs = list(findings)
    all_findings = scan.get("findings") or []
    modules = scan.get("modules") or []
    runs = scan.get("test_runs") or []
    items: list[dict] = []

    status = str(scan.get("status") or "Not recorded")
    target = str(scan.get("target") or "Not recorded")
    profile = str(scan.get("profile") or "Not recorded")
    items.append(_item(
        f"APEX recorded an assessment of {target} using the {profile} profile with final status {status}.",
        "scan.target, scan.profile, scan.status", refs=["scan"]))

    mod_counts = Counter(str(m.get("status") or "unknown") for m in modules)
    if modules:
        detail = ", ".join(f"{k} {v}" for k, v in sorted(mod_counts.items()))
        items.append(_item(f"Module execution outcomes were: {detail}.", "scan.modules",
                           refs=[f"module:{m.get('module')}" for m in modules]))
    else:
        items.append(_item("No module execution records were stored for this scan.", "scan.modules",
                           kind="limitation", refs=["scan.modules"]))

    run_counts = Counter(str(r.get("status") or "unknown") for r in runs)
    if runs:
        detail = ", ".join(f"{k} {v}" for k, v in sorted(run_counts.items()))
        items.append(_item(f"Recorded test outcomes were: {detail}. A test outcome is a scanner execution result, not a vulnerability conclusion.",
                           "scan.test_runs", refs=[f"test:{r.get('test_id')}" for r in runs]))
    else:
        items.append(_item("No individual test execution records were stored; execution coverage cannot be reconstructed from this record.",
                           "scan.test_runs", kind="limitation", refs=["scan.test_runs"]))

    if fs:
        by_state = Counter(str(f.get("state") or "unknown") for f in fs)
        by_sev = Counter(str(f.get("severity") or "unknown") for f in fs)
        items.append(_item(
            "The report selection contains "
            + ", ".join(f"{v} {k}" for k, v in sorted(by_state.items()))
            + " findings; severity totals are "
            + ", ".join(f"{v} {k}" for k, v in sorted(by_sev.items())) + ".",
            "selected report findings", refs=[str(f.get("id")) for f in fs]))
        confirmed = [f for f in fs if f.get("state") == "CONFIRMED"]
        if confirmed:
            items.append(_item(
                f"{len(confirmed)} finding(s) satisfy their recorded confirmation policy. Confirmation remains bounded by the rule's documented evidence requirements.",
                "finding.state and finding.report.verification", kind="inference",
                human_review_required=True, refs=[str(f.get("id")) for f in confirmed]))
        potential = [f for f in fs if f.get("state") == "POTENTIAL"]
        if potential:
            items.append(_item(
                f"{len(potential)} potential finding(s) require manual review; they are not presented as confirmed vulnerabilities.",
                "finding.state", refs=[str(f.get("id")) for f in potential]))
        research = [f for f in fs if str(f.get("state") or "").startswith("RESEARCH_")]
        if research:
            items.append(_item(
                f"{len(research)} research record(s) remain hypotheses or research candidates and are excluded from confirmed vulnerability counts.",
                "finding.state", refs=[str(f.get("id")) for f in research]))
        priorities = [f for f in fs if f.get("severity") in ("critical", "high")
                      and str(f.get("state") or "") in ("CONFIRMED", "POTENTIAL")]
        if priorities:
            items.append(_item(
                "Highest-priority remediation candidates, based on recorded severity and state, are: "
                + "; ".join(f"{f.get('id')} {f.get('title')}" for f in priorities[:5]) + ".",
                "finding.severity and finding.state", kind="inference",
                human_review_required=True, refs=[str(f.get("id")) for f in priorities[:5]]))
        no_evidence = [f for f in fs if f.get("state") == "CONFIRMED" and not f.get("evidence")]
        if no_evidence:
            items.append(_item(
                f"{len(no_evidence)} confirmed finding(s) have no evidence item recorded; this is a report-quality defect, not a security conclusion.",
                "finding.evidence", kind="limitation", refs=[str(f.get("id")) for f in no_evidence]))
    else:
        items.append(_item(
            "No findings were produced by the executed tests. This is not evidence of absence; coverage and limitations must be reviewed.",
            "scan.findings", kind="limitation", refs=["scan.findings"]))

    cov = scan.get("coverage") or {}
    domains = cov.get("domains") or {}
    gaps = []
    for name, d in sorted(domains.items()):
        if not isinstance(d, dict):
            continue
        if d.get("not_run") or d.get("not_applicable"):
            gaps.append(f"{name}: {d.get('not_run', 0)} not run, {d.get('not_applicable', 0)} not applicable")
    if gaps:
        items.append(_item("Coverage gaps recorded by domain: " + "; ".join(gaps[:8]) + ".",
                           "scan.coverage.domains", kind="limitation", refs=["scan.coverage"]))
    totals = cov.get("totals") or {}
    if totals:
        items.append(_item(
            f"Coverage records {totals.get('executed', 'Not recorded')} executed tests of "
            f"{totals.get('implemented', 'Not recorded')} implemented tests, with "
            f"{totals.get('not_run', 'Not recorded')} recorded as not run.",
            "scan.coverage.totals", refs=["scan.coverage"]))

    incomplete = sum(1 for f in fs if not (f.get("report") or {}).get("discovery_complete"))
    if incomplete:
        items.append(_item(
            f"{incomplete} finding dossier(s) have incomplete discovery provenance. Missing provenance is reported rather than reconstructed.",
            "finding.report.discovery", kind="limitation", refs=["finding.report.discovery"]))

    if comparison:
        counts = (comparison.get("findings") or {}).get("counts") or {}
        items.append(_item(
            "Compared with the baseline scan, the current scan recorded "
            f"{counts.get('new', 0)} new, {counts.get('changed', 0)} changed, "
            f"{counts.get('unchanged', 0)} unchanged and {counts.get('not_observed', 0)} not-observed findings. "
            "Not-observed findings are not treated as resolved without positive remediation verification.",
            "comparison.findings.counts", refs=["comparison.findings"]))
    elif all_findings and not fs:
        items.append(_item(
            "Findings exist in the stored scan but are excluded by the selected template or report filters. Exclusion is presentational and does not delete scan data.",
            "report.selection", kind="limitation", refs=["report.selection"]))

    return {
        "mode": "deterministic-evidence-summary",
        "generated_from": "persisted scan records only",
        "human_review_required": any(i["human_review_required"] for i in items),
        "limitations": [
            "The narrative is deterministic and evidence-linked; it is not an AI-authored vulnerability assessment.",
            "Inferences are labelled and do not upgrade finding state or verification status.",
        ],
        "items": items,
    }
