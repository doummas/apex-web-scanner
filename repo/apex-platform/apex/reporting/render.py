"""Report generation from a scan result dict (as returned by run_scan / load_scan).

Formats: json, md, html, sarif (2.1.0), pdf.  The JSON/Markdown/HTML formats
consume the same enriched model, which is assembled only from persisted scan
records.  SARIF output retains its established structure.

Rules enforced here:
- states are never promoted; CONFIRMED/POTENTIAL/INFORMATIONAL/research shown separately
- severity and confidence are separate fields
- a domain without findings is reported as 'no findings from executed tests', never 'secure'
- evidence strings are HTML-escaped in HTML output
- missing values are shown as 'Not recorded' or 'Not verified'
"""
from __future__ import annotations

import csv
import html
import io
import json
import time
from collections import Counter
from typing import Any

from . import model
from .compare import compare_scans
from .. import __version__, appmap_export
from .narrative import build_narrative
from .quality import validate_report

FORMATS = ("json", "md", "html", "sarif", "pdf", "csv", "docx")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
STATE_ORDER = ["CONFIRMED", "POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE", "RESEARCH_VALIDATED"]
NOTICE = ("This report lists observations from the tests that were actually executed (see coverage). "
          "Absence of findings does not mean the target is secure. POTENTIAL findings require manual review.")


def _sorted(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (STATE_ORDER.index(f["state"]) if f.get("state") in STATE_ORDER else 9,
                                           SEV_ORDER.index(f["severity"]) if f.get("severity") in SEV_ORDER else 9,
                                           str(f.get("rule_id", "")), str(f.get("title", ""))))


def summary(scan: dict) -> dict:
    fs = scan.get("findings", []) or []
    return {"total": len(fs), "by_state": dict(Counter(f.get("state", "") for f in fs)),
            "by_severity": dict(Counter(f.get("severity", "") for f in fs)),
            "by_domain": dict(Counter(f.get("domain", "") for f in fs))}


def _sections_for(template: str, requested: list[str] | None) -> list[str]:
    if requested is None:
        return list(model.TEMPLATE_DEFAULT_SECTIONS[template])
    unknown = [x for x in requested if x not in model.SECTION_LABELS]
    if unknown:
        raise ValueError(f"unknown report section(s): {', '.join(sorted(unknown))}")
    return [x for x in model.SECTION_ORDER if x in set(requested)]


def _available_sections(scan: dict, comparison: dict | None, findings: list[dict]) -> set[str]:
    app = (scan.get("state") or {}).get("application_map")
    out = {"summary", "narrative", "scope", "methodology", "findings", "coverage", "limitations", "quality"}
    if findings:
        out.update({"dossiers", "evidence", "verification", "root_cause", "remediation"})
    if (scan.get("state") or {}).get("tech"):
        out.add("technologies")
    if (scan.get("graph") or {}).get("nodes"):
        out.add("assets")
    if app:
        out.add("application")
    if scan.get("wordpress"):
        out.add("wordpress")
    if scan.get("source_intelligence"):
        out.add("source")
    if model.build_timeline(scan):
        out.add("timeline")
    if comparison:
        out.add("comparison")
    return out


def build(scan: dict, template: str = "technical", finding_id: str | None = None,
          comparison: dict | None = None, filters: dict | None = None,
          include_evidence: bool = True, sections: list[str] | None = None,
          branding: dict | None = None) -> dict:
    """Build the structured report. Missing data is never invented."""
    if template not in model.TEMPLATES:
        raise ValueError(f"unknown template {template!r}; choose from {sorted(model.TEMPLATES)}")
    if template == "finding" and not finding_id:
        raise ValueError("the individual-finding template requires finding_id")
    all_findings = scan.get("findings", []) or []
    if finding_id and not any(str(f.get("id")) == str(finding_id) for f in all_findings):
        raise ValueError(f"unknown finding {finding_id!r}")
    selected = [f for f in all_findings if model._finding_selected(scan, f, template, finding_id)]
    selected = model.apply_filters(selected, filters)
    enriched = [model.enrich_finding(scan, f) for f in _sorted(selected)]
    cov = scan.get("coverage", {}) or {}
    mods = scan.get("modules", []) or []
    runs = scan.get("test_runs", []) or []
    selected_sections = _sections_for(template, sections)
    available = _available_sections(scan, comparison, enriched)
    domains = model.TEMPLATE_DOMAINS.get(template) or []
    domain_counts = Counter(str(f.get("domain") or "") for f in all_findings)
    domain_total = sum(domain_counts.get(d, 0) for d in domains) if domains else len(all_findings)
    if domains and not domain_total:
        domain_statement = (
            "No findings for the " + ", ".join(domains) + " domain were recorded in this scan. "
            "This template does not create an assessment where the scanner recorded no such test result.")
    elif domains:
        domain_statement = (
            "This template presents findings recorded in the " + ", ".join(domains)
            + " domain. Template selection changes presentation only and does not alter finding state or evidence.")
    else:
        domain_statement = "This template does not restrict findings to a technical domain."
    brand = branding or {}
    clean_brand = {k: str(brand.get(k) or "")[:300] for k in
                   ("organization", "project", "classification", "footer", "primary_color")
                   if brand.get(k)}
    base = {
        "schema": "apex-report/1",
        "report_version": "3.0",
        "app_version": __version__,
        "template": template,
        "template_name": model.TEMPLATES[template],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool_version": scan.get("tool_version"),
        "branding": clean_brand,
        "domain_scope": {"domains": list(domains), "recorded_findings": domain_total,
                         "statement": domain_statement},
        "notice": NOTICE,
        "scan": {k: scan.get(k) for k in ("id", "target", "profile", "status", "started_at", "finished_at", "error")},
        "scope": scan.get("scope"),
        "configuration": scan.get("config"),
        "summary": summary(scan),
        "selection": model.selection_counts(scan, enriched, template, filters),
        "findings": enriched,
        "technologies": (scan.get("state") or {}).get("tech", []),
        "wordpress": scan.get("wordpress", []),
        "assets": (scan.get("graph") or {}).get("nodes", []),
        "coverage": cov,
        "test_runs": runs,
        "modules": mods,
        "module_errors": scan.get("module_errors", {}),
        "verifications": scan.get("verifications", []),
        "timeline": model.build_timeline(scan, all_findings),
        "methodology_summary": model.methodology_summary(enriched),
        "provenance_summary": model.provenance_summary(enriched),
        "redaction": model.redaction_status(enriched),
        "evidence_visibility": {"included": bool(include_evidence),
                                "note": "Reports display sealed, redacted evidence only; raw sensitive evidence is never exposed."},
        "limitations": _limitations(scan),
        "application_inventory": (scan.get("state") or {}).get("application_map"),
        "source_intelligence": scan.get("source_intelligence"),
        "sections": [{"id": sid, "title": model.SECTION_LABELS[sid],
                      "included": sid in selected_sections,
                      "available": sid in available} for sid in model.SECTION_ORDER],
        "narrative": build_narrative(scan, enriched, comparison),
    }
    if comparison:
        base["comparison"] = comparison
    base["quality"] = validate_report(base)
    return base


def _limitations(scan: dict) -> list[str]:
    out = ["Static or version-based findings are never promoted to exploit-confirmed.",
           "Coverage counts only implemented tests; catalogue-only (planned) tests are listed as gaps.",
           "A finding not observed in a later scan is not automatically resolved; positive remediation verification is required."]
    for m in scan.get("modules", []) or []:
        if m.get("status") not in ("done",):
            out.append(f"Module '{m.get('module')}' ended with status {m.get('status')}: {m.get('detail')}")
    for t in scan.get("test_runs", []) or []:
        if t.get("status") in ("blocked", "failed", "skipped"):
            out.append(f"Test {t['test_id']} {t['status']}: {t.get('detail')}")
    app = (scan.get("state") or {}).get("application_map") or {}
    for x in app.get("limitations") or []:
        if x not in out:
            out.append(x)
    for x in (scan.get("source_intelligence") or {}).get("limitations") or []:
        if x not in out:
            out.append(x)
    for w in scan.get("wordpress", []) or []:
        out.extend(w.get("notes", []))
        st = w.get("intel_status") or {}
        for comp, prov in st.items():
            for p, s in (prov.items() if isinstance(prov, dict) else []):
                if s not in ("ok", "ok_no_match"):
                    out.append(f"Vulnerability intelligence for {comp}: provider {p} status {s}; absence of matches is not evidence of safety.")
    return out


def _md_scope(r: dict) -> list[str]:
    sc = r.get("scope") or {}
    return ["## Scope and authorization", "", f"- Allowed domains: {sc.get('allow_domains')}",
            f"- Allowed CIDRs: {sc.get('allow_cidrs')}",
            f"- Exclusions: {sc.get('exclude_domains')} {sc.get('exclude_cidrs')}",
            f"- Mode: {sc.get('mode')}", f"- Max RPS: {sc.get('max_rps')}, concurrency: {sc.get('max_concurrency')}",
            f"- Authorized by: {(sc.get('authorization') or {}).get('authorized_by')}", ""]


def _md_summary(r: dict) -> list[str]:
    sm = r["summary"]
    lines = ["## Summary", "", f"Total findings: {sm['total']}", "", "| State | Count |", "|---|---|"]
    lines += [f"| {k} | {sm.get('by_state', {}).get(k, 0)} |" for k in STATE_ORDER]
    lines += ["", "| Severity | Count |", "|---|---|"] + [f"| {k} | {sm.get('by_severity', {}).get(k, 0)} |" for k in SEV_ORDER]
    lines += ["", f"Included in this template: {r['selection']['included_findings']} of {r['selection']['total_scan_findings']} findings.", ""]
    return lines



def _md_narrative(r: dict) -> list[str]:
    n = r.get("narrative") or {}
    L = ["## Evidence-based assessment narrative", "",
         "This narrative is deterministic and derived from persisted scan records. "
         "Statements labelled inference require human review and do not change finding state.", ""]
    for item in n.get("items") or []:
        tag = "Inference" if item.get("classification") == "inference" else (
            "Limitation" if item.get("classification") == "limitation" else "Observation")
        review = " Human review required." if item.get("human_review_required") else ""
        L.append(f"- **{tag}:** {item.get('statement')} (basis: {item.get('evidence_basis')}).{review}")
    if not n.get("items"):
        L.append("- No narrative statements could be derived from the stored scan records.")
    L.append("")
    return L


def _md_section_in(r: dict, sid: str) -> bool:
    for sec in r.get("sections") or []:
        if sec.get("id") == sid:
            return bool(sec.get("included"))
    return False

def _md_finding(f: dict, full: bool = True) -> list[str]:
    d = f.get("report") or {}
    ident = d.get("identification") or {}
    aff = d.get("affected_component") or {}
    det = d.get("detection") or {}
    ver = d.get("verification") or {}
    risk = d.get("impact") or {}
    rep = d.get("reproduction") or {}
    rem = d.get("remediation") or {}
    rc = d.get("root_cause") or {}
    L = [f"### [{f.get('state')}] {f.get('title')}", "",
         f"- Rule: {f.get('rule_id')}  Severity: {f.get('severity')}  Confidence: {f.get('confidence')}",
         f"- Asset: `{f.get('asset')}`  Component: `{f.get('component')}`",
         f"- CWE: {', '.join(f.get('cwe', [])) or '-'}  CVE: {', '.join(f.get('cve', [])) or '-'}",
         f"- First seen: {ident.get('first_seen')}  Last observed: {ident.get('last_observed')}",
         f"- Observation: {f.get('observation')}", f"- Verification: {f.get('verification_method')}",
         f"- Explanation: {f.get('explanation', '')}", f"- Remediation: {f.get('remediation') or model.NOT_RECORDED}",
         f"- Limitations: {f.get('limitations') or '-'}", ""]
    for e in f.get("evidence", []):
        L.append(f"  - Evidence ({e.get('kind')}): {e.get('summary')} [{e.get('source')}] sha256={str(e.get('sha256'))[:12]}")
    L.append("")
    if not full:
        return L
    L += ["#### Affected component", "",
          f"- Target domain: {aff.get('target_domain')}", f"- IP address: {aff.get('ip_address')}",
          f"- Application: {aff.get('application_name')}", f"- URL: {aff.get('url')}",
          f"- Endpoint: {aff.get('endpoint')}", f"- HTTP method: {aff.get('http_method')}",
          f"- Parameter: {aff.get('parameter')}", f"- File: {aff.get('file')}", f"- Line: {aff.get('line')}",
          f"- Function or method: {aff.get('function_name')}", f"- Plugin: {aff.get('plugin_name')}",
          f"- Theme: {aff.get('theme_name')}", f"- Component version: {aff.get('component_version')}",
          f"- Affected software version: {aff.get('affected_software_version')}", ""]
    src = f.get("source") if isinstance(f.get("source"), dict) else {}
    if src:
        L += ["#### Source-code context", "",
              f"- File: {src.get('file') or model.NOT_RECORDED}  Line: {src.get('line') or model.NOT_RECORDED}  Column: {src.get('column') or model.NOT_RECORDED}",
              f"- Function: {src.get('qualified_function') or src.get('function') or model.NOT_RECORDED}",
              f"- Category: {src.get('category') or model.NOT_RECORDED}  Rule: {src.get('rule') or f.get('rule_id')}",
              f"- Parser or analysis method: {src.get('parser') or model.NOT_RECORDED}  Provenance: {src.get('provenance') or model.NOT_RECORDED}"]
        for step in src.get("call_chain") or []:
            L.append(f"  - Call chain: {step.get('caller') or '?'} -> {step.get('callee') or '?'}" + (f" ({step.get('file')}:{step.get('line')})" if step.get("file") else ""))
        for flow in src.get("data_flow") or []:
            L.append(f"  - Data flow: {flow.get('source') or '?'} -> {flow.get('sink') or '?'} at {flow.get('file') or '?'}:{flow.get('line') or '?'}")
        if src.get("reachable") is not None:
            L.append(f"  - Reachability recorded: {'yes' if src.get('reachable') else 'no'}")
        L += [""]
    L += ["#### Detection", "", f"- Module: {det.get('module')}", f"- Detection method: {det.get('detection_method')}",
          f"- Assessment mode: {det.get('assessment_mode')}", f"- Rule version: {det.get('rule_version')}",
          f"- Detection timestamp: {det.get('detected_at')}",
          f"- Execution status: {det.get('execution_status')} at {det.get('executed_at')}",
          f"- Evidence source: {det.get('evidence_source')}",
          f"- Detection rationale: {det.get('detection_rationale')}",
          f"- Test conditions: {det.get('test_conditions')}", ""]
    L += ["#### Verification", "", f"- Status: {ver.get('status')}", f"- Reproduction: {ver.get('reproduction_status')}",
          f"- Independent evidence items: {ver.get('independent_evidence')}",
          f"- Independent corroboration: {ver.get('independent_corroboration')}",
          f"- Verification attempts recorded: {ver.get('attempts_recorded')}",
          f"- Confidence: {ver.get('confidence')} — {ver.get('confidence_explanation')}",
          f"- False-positive considerations: {ver.get('false_positive_considerations')}",
          f"- Known limitations: {ver.get('known_limitations')}",
          f"- Exploitation established: {'yes' if ver.get('exploitation_established') else 'no'}", ""]
    for a in ver.get("attempts") or []:
        L.append(f"  - {a.get('at')}: {a.get('from_state')} -> {a.get('to_state')}: {a.get('reason')}")
    rep = d.get("reproduction") or {}
    L += ["", "#### Reproduction and validation", "",
          f"- Test environment: {rep.get('test_environment')}", f"- Target component: {rep.get('target_component')}",
          f"- Preconditions: {rep.get('preconditions')}", f"- Required authorization: {rep.get('required_authorization')}",
          f"- Endpoint or source location: {rep.get('endpoint_or_location')}", f"- HTTP method: {rep.get('http_method')}",
          f"- Parameter: {rep.get('parameter')}", f"- Safe reproduction procedure: {rep.get('safe_reproduction_procedure')}",
          f"- Expected secure behavior: {rep.get('expected_secure_behavior')}",
          f"- Actual observed behavior: {rep.get('actual_observed_behavior')}",
          f"- Verification outcome: {rep.get('outcome')}",
          f"- Reproducibility limitations: {rep.get('reproducibility_limitations')}",
          f"- Additional evidence required: {rep.get('additional_evidence_required')}", ""]
    L += ["", "#### Root-cause assessment", "", f"- Status: {rc.get('status')}",
          f"- Assessment: {rc.get('assessment')}", f"- Note: {rc.get('note')}", ""]
    L += ["#### Impact and risk", "", f"- Severity: {risk.get('severity')}",
          f"- Severity rationale: {risk.get('severity_rationale')}", f"- Confidence: {risk.get('confidence')}",
          f"- Exploitation status: {risk.get('exploitation_status')}", f"- Exploitation probability: {risk.get('exploitation_probability')}",
          f"- Business risk: {risk.get('business_risk')}",
          f"- Attack prerequisites: {risk.get('attack_prerequisites')}",
          f"- Authentication requirements: {risk.get('authentication_requirements')}",
          f"- User interaction requirements: {risk.get('user_interaction_requirements')}",
          f"- Scope considerations: {risk.get('scope_considerations')}",
          f"- Affected asset importance: {risk.get('affected_asset_importance')}",
          f"- CVSS: {risk.get('cvss')} (version {risk.get('cvss_version')})",
          f"- CVSS vector: {risk.get('cvss_vector')}", f"- CVSS note: {risk.get('cvss_note')}",
          f"- EPSS: {risk.get('epss')}", f"- CISA KEV: {risk.get('cisa_kev')}",
          f"- Risk calculation: {risk.get('risk_calculation_explanation')}", ""]
    L += ["#### Remediation", "", f"- Immediate mitigation: {rem.get('immediate_mitigation')}",
          f"- Permanent fix: {rem.get('permanent_fix')}", f"- Secure example: {rem.get('secure_example')}",
          f"- Patch: {rem.get('patch')}", f"- Fixed version: {rem.get('fixed_version')}",
          f"- Vendor advisory: {rem.get('vendor_advisory')}",
          f"- Verification after remediation: {rem.get('verification')}",
          f"- Regression prevention: {rem.get('regression_prevention')}", ""]
    intel = d.get("intelligence") or {}
    L += ["#### CVE and intelligence", "", f"- CVE: {', '.join(intel.get('cve') or []) or 'None recorded'}",
          f"- Note: {intel.get('cve_note')}", ""]
    for ref in intel.get("references") or []:
        L.append(f"- Reference: {ref}")
    L += ["", "#### Evidence", ""]
    for e in d.get("evidence") or []:
        L += [f"- `{e.get('id')}` {e.get('kind')}: {e.get('summary')}", f"  Source: `{e.get('source')}`  Collected: {e.get('collected_at')}  SHA-256: `{e.get('sha256')}`"]
        if e.get("detail") and e["detail"] != model.NOT_RECORDED:
            L.append(f"  Detail (sealed/redacted): {e['detail']}")
    L += ["", "#### Discovery methodology", ""]
    for s in d.get("discovery") or []:
        L.append(f"1. **{s.get('step')}** ({s.get('provenance')}, {s.get('timestamp')}): {s.get('detail')}")
    L += ["", f"Discovery provenance complete: {'yes' if d.get('discovery_complete') else 'no'}", ""]
    L += ["#### Provenance labels", ""]
    for k, v in (d.get("provenance") or {}).items():
        L.append(f"- {k}: {v}")
    L.append("")
    return L


def _md_comparison(c: dict) -> list[str]:
    fs = c["findings"]
    L = ["## Historical comparison", "",
         f"Baseline `{c['baseline'].get('id')}` -> current `{c['current'].get('id')}`.", "",
         f"- New: {fs['counts']['new']}", f"- Changed: {fs['counts']['changed']}",
         f"- Unchanged: {fs['counts']['unchanged']}", f"- Not observed: {fs['counts']['not_observed']}",
         f"- Resolved: 0", "", f"{fs['resolution_policy']}", ""]
    for group in ("new", "changed", "not_observed"):
        if fs[group]:
            L += [f"### {group.replace('_', ' ').title()}", ""]
            for x in fs[group]:
                extra = ""
                if x.get("changes"):
                    extra = " Changes: " + "; ".join(f"{k} {v['baseline']} -> {v['current']}" for k, v in x["changes"].items())
                if x.get("lifecycle_note"):
                    extra += " " + x["lifecycle_note"]
                L.append(f"- [{x.get('state')}] {x.get('id')} {x.get('title')} ({x.get('rule_id')}){extra}")
            L.append("")
    return L


def _md_application(r: dict) -> list[str]:
    app = r.get("application_inventory")
    if not app:
        return ["## Application intelligence", "", "Not recorded for this scan. This is not evidence that the application has no pages or endpoints.", ""]
    sm = app.get("summary") or {}
    L = ["## Application intelligence", "",
         "Generated from recorded page, resource, form, endpoint, technology, control and test observations. Hyphens do not imply a vulnerability.",
         "", "### Inventory summary", "", "| Item | Count |", "|---|---|"]
    for k in ("pages_discovered", "pages_observed", "pages_not_visited", "pages_blocked", "pages_failed", "resources", "third_party_resources",
              "forms", "post_forms", "endpoints", "observed_endpoints", "documented_endpoints", "inferred_endpoints",
              "technologies", "api_documents", "controls", "hypotheses", "authorization_observations", "assumptions"):
        L.append(f"| {k.replace('_', ' ')} | {sm.get(k, 0)} |")
    L += ["", "### Website sitemap", ""]
    for p in sorted(app.get("pages") or [], key=lambda x: (x.get("path") or "", x.get("url") or "")):
        title = f" — {p.get('title')}" if p.get("title") else ""
        at = p.get("observed_at")
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) if at else "Not recorded"
        L.append(f"- `{p.get('path') or '/'}` [{p.get('state')}] — {title.strip()} (source: {p.get('discovery_source') or 'unknown'}, observed: {when})")
    L += ["", "### Endpoint inventory", "", "| Method | URL | Provenance | Sources | Parameters |", "|---|---|---|---|---|"]
    for e in app.get("endpoints") or []:
        L.append(f"| {e.get('method')} | `{e.get('url')}` | {e.get('provenance')} | {', '.join(e.get('sources') or [])} | {', '.join(e.get('params') or []) or '-'} |")
    L += ["", "### Application architecture graph", "",
          f"{len((app.get('architecture') or {}).get('nodes') or [])} node(s), {len((app.get('architecture') or {}).get('edges') or [])} edge(s). "
          "Edges labelled inferred were derived from references and were not executed.", "",
          "```mermaid", appmap_export.mermaid(app, "architecture").rstrip(), "```", ""]
    L += ["### Red Team Intelligence Graph", ""]
    rp = (app.get("rtig") or {}).get("paths") or []
    L += ["| Path | Start | Status | Hypotheses |", "|---|---|---|---|"]
    for p in rp:
        L.append(f"| {p.get('id')} | `{p.get('start')}` | {p.get('status')} | {', '.join(p.get('hypotheses') or []) or '-'} |")
    L += ["", "Trust boundaries:", ""]
    for b in (app.get("rtig") or {}).get("trust_boundaries") or []:
        L.append(f"- {b.get('label')} ({b.get('provenance')}): " + "; ".join(x.get("summary", "") for x in b.get("evidence") or []))
    L += ["", "### Security-control coverage", "", "| Control | Result | Inspected | Tested | Notes |", "|---|---|---|---|---|"]
    for c in app.get("controls") or []:
        L.append(f"| {c.get('name')} | {c.get('result')} | {'yes' if c.get('inspected') else 'no'} | {'yes' if c.get('tested') else 'no'} | {c.get('notes') or '-'} |")
    L += ["", "### Research hypotheses (unverified; not findings)", ""]
    if not app.get("hypotheses"):
        L.append("No research hypotheses were generated from the recorded observations. This does not mean the corresponding controls are effective.")
    for h in app.get("hypotheses") or []:
        L += [f"- **{h.get('id')} — {h.get('title')}**", f"  - Status: {h.get('status')}; confidence: {h.get('confidence')}; CWE: {', '.join(h.get('cwe') or []) or '-'}; asset: `{h.get('asset')}`",
              f"  - Observed: {h.get('observed')}", f"  - Expected control: {h.get('expected_control')}",
              f"  - Unknown: {h.get('unknown')}", f"  - Verification: {h.get('verification')}"]
    L += ["", "### Authorization matrix", ""]
    am = app.get("authorization_matrix") or []
    if not am:
        L += ["No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.", ""]
    else:
        L += ["| Identity | Role | Resource | Expected | Status | Allowed | Conclusion |", "|---|---|---|---|---|---|---|"]
        for x in am:
            L.append(f"| {x.get('identity')} | {x.get('role')} | `{x.get('resource')}` | {x.get('expected')} | {x.get('observed_status')} | {x.get('allowed')} | {x.get('conclusion')} |")
        L.append("")
    L += ["### Security assumption ledger", "", "| ID | Assumption | Basis | Impact | Status |", "|---|---|---|---|---|"]
    for a in app.get("assumption_ledger") or []:
        L.append(f"| {a.get('id')} | {a.get('assumption')} | {a.get('basis')} | {a.get('impact')} | {a.get('status')} |")
    plan = app.get("plan") or {}
    if plan:
        L += ["", "### Scan plan rationale", "",
              f"Registered: {plan.get('summary', {}).get('registered')}; selected: {plan.get('summary', {}).get('selected')}; decisions: {plan.get('summary', {}).get('decisions')}.", "",
              str(plan.get("execution_note") or ""), "", str(plan.get("safety_note") or ""), ""]
    L.append("")
    return L


def _md_coverage(r: dict) -> list[str]:
    c = r.get("coverage") or {}
    L = ["## Coverage", "", c.get("note", ""), "", "| Domain | Registered | Implemented | Executed | N/A | Not run | Coverage of applicable |", "|---|---|---|---|---|---|---|"]
    for dname, d in sorted((c.get("domains") or {}).items()):
        L.append(f"| {dname} | {d.get('registered')} | {d.get('implemented')} | {d.get('executed')} | {d.get('not_applicable')} | {d.get('not_run')} | {d.get('coverage_pct')}% |")
    L.append("")
    return L


def _md_source(si: dict | None, detail: bool = True) -> list[str]:
    L = ["## Source code intelligence", ""]
    if not si:
        return L + ["Not recorded for this scan. This is not evidence that the target has no source code or that its code is secure.", ""]
    sm = si.get("summary") or {}
    L += [f"- Projects: {sm.get('projects', 0)}  Files: {sm.get('files', 0)}  Lines: {sm.get('lines', 0)}  Languages: {sm.get('languages', 0)}  Frameworks: {sm.get('frameworks', 0)}",
          f"- Symbols: {sm.get('symbols', 0)}  Calls: {sm.get('calls', 0)}  Data-flow paths: {sm.get('flows', 0)}  Defects: {sm.get('defects', 0)}  Source findings: {sm.get('findings', 0)}",
          "", str(si.get("note") or ""), ""]
    for p in si.get("projects") or []:
        ps = p.get("summary") or {}
        inc = p.get("incremental") or {}
        L += [f"### Project: {p.get('root_label') or p.get('project_key')}", "",
              f"- Schema: {p.get('schema')}  Complete: {'yes' if p.get('complete') else 'no'}  Snapshot analysis: {inc.get('mode') or 'not recorded'}",
              f"- Inventory: {ps.get('files', 0)} files, {ps.get('lines', 0)} lines, {ps.get('languages', 0)} languages, {ps.get('frameworks', 0)} frameworks, {ps.get('dependencies', 0)} dependencies",
              f"- Defects: {ps.get('defects', 0)}  Security observations: {ps.get('security_observations', 0)}  Source findings: {ps.get('findings', 0)}  Parse errors: {ps.get('parse_errors', 0)}",
              f"- Incremental note: {inc.get('note') or 'Not recorded'}", ""]
        langs = p.get("languages") or []
        if langs:
            L += ["#### Language and framework inventory", "", "| Language | Files | Lines | Parsed | Reused | Deep analysis |", "|---|---|---|---|---|---|"]
            for x in langs:
                L.append(f"| {x.get('language')} | {x.get('files')} | {x.get('lines')} | {x.get('files_parsed')} | {x.get('files_reused')} | {x.get('deep_analysis')} |")
            L.append("")
        if p.get("frameworks"):
            L += ["#### Framework evidence", "", "| Framework | Evidence |", "|---|---|"]
            for x in p.get("frameworks") or []:
                L.append(f"| {x.get('name')} | {', '.join(x.get('evidence') or []) or x.get('provenance') or 'recorded'} |")
            L.append("")
        if detail and p.get("files"):
            L += ["#### Analyzed files", "", "| File | Language | Lines | Parse status | SHA-256 |", "|---|---|---|---|---|"]
            for f in p.get("files") or []:
                L.append(f"| `{f.get('path')}` | {f.get('language')} | {f.get('lines')} | {f.get('parse_status')} | `{str(f.get('sha256') or '')[:16]}` |")
            L.append("")
        if detail and p.get("dependencies"):
            L += ["#### Dependency inventory", "", "| Ecosystem | Name | Version | Source |", "|---|---|---|---|"]
            for d in p.get("dependencies") or []:
                L.append(f"| {d.get('ecosystem') or '-'} | {d.get('name') or '-'} | {d.get('version') or '-'} | {d.get('file') or d.get('source') or '-'} |")
            L += ["", "Dependency entries are inventory only. No vulnerability is asserted unless the existing SCA/OSV path recorded an advisory match.", ""]
        if p.get("defects"):
            L += ["#### Programming and security observations", "", "| Rule | Category | File | Line | Function | Severity | Title |", "|---|---|---|---|---|---|---|"]
            for d in p.get("defects") or []:
                L.append(f"| {d.get('rule_id')} | {d.get('category')} | `{d.get('file')}` | {d.get('line')} | {d.get('qualified_function') or d.get('function') or '-'} | {d.get('severity')} | {d.get('title')} |")
            L.append("")
        if p.get("findings"):
            L += ["#### Source findings", "", "| Finding | State | Rule | File | Line | Function | Root-cause key |", "|---|---|---|---|---|---|---|"]
            for f in p.get("findings") or []:
                L.append(f"| {f.get('id')} | {f.get('state')} | {f.get('rule_id')} | `{f.get('file')}` | {f.get('line')} | {f.get('function') or '-'} | {f.get('root_cause_key') or '-'} |")
            L.append("")
        else:
            L += ["No source findings were recorded. This does not mean the analyzed code is secure.", ""]
        if p.get("genealogy"):
            L += ["#### Bug genealogy", ""]
            for g in p.get("genealogy") or []:
                locs = ", ".join(f"{x.get('file')}:{x.get('line')}" for x in g.get("locations") or [])
                L += [f"- Root-cause key `{g.get('root_cause_key')}`: {g.get('summary')} Locations: {locs}. {g.get('caveat')}"]
            L.append("")
        if detail:
            cg = p.get("call_graph") or {}
            L += ["#### Call graph", "", f"- Nodes: {len(cg.get('nodes') or [])}  Edges: {len(cg.get('edges') or [])}  Unresolved or external edges: {sum(1 for e in (cg.get('edges') or []) if not e.get('resolved'))}", ""]
            for e in (cg.get("edges") or [])[:300]:
                L.append(f"- `{e.get('caller')}` -> `{e.get('target')}` resolved={e.get('resolved')} ({e.get('file')}:{e.get('line')})")
            if len(cg.get("edges") or []) > 300:
                L.append(f"- {len(cg.get('edges')) - 300} further edges omitted from this table; the stored source intelligence record retains them.")
            df = p.get("data_flow") or {}
            L += ["", "#### Data-flow graph", "", f"- Recorded paths: {len(df.get('flows') or [])}", ""]
            for f in (df.get("flows") or [])[:300]:
                L.append(f"- `{f.get('source')}` -> `{f.get('sink')}` at {f.get('file')}:{f.get('line')} (provenance: {f.get('provenance') or f.get('status') or 'recorded'})")
            L.append("")
            L += ["#### Fix verification", "", "Each source finding retains its ordinary APEX verification state. Static analysis does not establish that a fix is present or effective. A later absence of a finding is not recorded as resolution without positive verification.", ""]
            for f in p.get("findings") or []:
                L.append(f"- {f.get('id')} ({f.get('rule_id')}): state {f.get('state')}, confidence {f.get('confidence')}; fix verification not independently recorded.")
            L.append("")
        L += ["#### Source-analysis limitations", ""] + [f"- {x}" for x in p.get("limitations") or []] + [""]
    return L


def to_json(scan: dict, template: str = "technical", finding_id: str | None = None,
            comparison: dict | None = None, filters: dict | None = None, include_evidence: bool = True,
            sections: list[str] | None = None, branding: dict | None = None) -> str:
    return json.dumps(build(scan, template, finding_id, comparison, filters, include_evidence,
                            sections, branding), indent=2, default=str)


def to_markdown(scan: dict, template: str = "technical", finding_id: str | None = None,
                comparison: dict | None = None, filters: dict | None = None, include_evidence: bool = True,
                sections: list[str] | None = None, branding: dict | None = None) -> str:
    r = build(scan, template, finding_id, comparison, filters, include_evidence, sections, branding)
    s = r["scan"]
    brand = r.get("branding") or {}
    title = f"# APEX {r['template_name']} Report"
    L = [title, ""]
    if brand.get("organization"):
        L += [f"**Organization:** {brand['organization']}", ""]
    if brand.get("project"):
        L += [f"**Project:** {brand['project']}", ""]
    if brand.get("classification"):
        L += [f"**Classification:** {brand['classification']}", ""]
    L += [f"- Target: `{s['target']}`", f"- Profile: {s['profile']}", f"- Status: {s['status']}",
          f"- Scan ID: {s['id']}", f"- Scan tool version: {r['tool_version']}",
          f"- Generated: {r['generated_at']}", f"- Template: {r['template_name']}", ""]
    L += [f"> {NOTICE}", ""]
    if r.get("domain_scope", {}).get("domains"):
        L += [f"> {r['domain_scope']['statement']}", ""]
    if _md_section_in(r, "scope"):
        L += _md_scope(r)
    if _md_section_in(r, "summary"):
        L += _md_summary(r)
    if _md_section_in(r, "narrative"):
        L += _md_narrative(r)
    if template == "executive" and _md_section_in(r, "findings"):
        L += ["## Priority findings", ""]
        for f in r["findings"][:10]:
            L.append(f"- [{f.get('state')}] {f.get('title')} ({f.get('severity')}, {f.get('rule_id')}) on `{f.get('asset')}`")
        if not r["findings"]:
            L.append("No findings were produced by the executed tests. This is not a statement that the target is secure.")
        L.append("")
    elif _md_section_in(r, "findings"):
        L += ["## Findings", ""]
        if not r["findings"]:
            L += ["No findings were produced by the executed tests. This is not a statement that the target is secure.", ""]
        for f in r["findings"]:
            L += _md_finding(f, full=_md_section_in(r, "dossiers"))
    if _md_section_in(r, "technologies") and r["technologies"]:
        L += ["## Technologies", "", "| Product | Version | Status | Confidence |", "|---|---|---|---|"]
        L += [f"| {t.get('product')} | {t.get('version') or '-'} | {t.get('version_status')} | {t.get('confidence')} |" for t in r["technologies"]]
        L.append("")
    if template == "wordpress" and _md_section_in(r, "wordpress"):
        L += ["## WordPress assessment", ""]
        for w in r["wordpress"]:
            L += [f"- Site: {w.get('site')}", f"- Core: {(w.get('core') or {}).get('version')} ({(w.get('core') or {}).get('status')})"]
            for p in w.get("plugins", []):
                L.append(f"- Plugin `{p.get('slug')}` version {p.get('version')} ({p.get('version_status')}), installation: {p.get('installed')}, confidence {p.get('confidence')}")
        L.append("")
    if _md_section_in(r, "application") and template not in ("executive", "finding"):
        L += _md_application(r)
    if _md_section_in(r, "source") and template not in ("executive", "finding", "coverage"):
        L += _md_source(r, detail=template not in ("executive",))
    if _md_section_in(r, "coverage"):
        L += _md_coverage(r)
    if r.get("comparison") and _md_section_in(r, "comparison"):
        L += _md_comparison(r["comparison"])
    if _md_section_in(r, "quality"):
        L += ["## Report quality", "", f"- Passed: {r['quality']['passed']}", f"- Errors: {r['quality']['errors']}", f"- Warnings: {r['quality']['warnings']}", ""]
        for i in r["quality"]["issues"][:20]:
            L.append(f"- {i['severity'].upper()} {i['code']}: {i['message']}")
        L.append("")
    if _md_section_in(r, "limitations"):
        L += ["## Limitations", ""] + [f"- {x}" for x in r["limitations"]] + [""]
    if brand.get("footer"):
        L += ["---", "", brand["footer"], ""]
    return "\n".join(L)


def _cls(value: Any, allowed: set[str], fallback: str = "other") -> str:
    v = str(value or "").lower()
    return v if v in allowed else fallback


def _badge(label: Any, kind: str = "") -> str:
    return f"<span class='badge {html.escape(kind)}'>{html.escape(str(label))}</span>"


def _html_finding(f: dict, include_evidence: bool = True) -> str:
    e = html.escape
    d = f.get("report") or {}
    aff, det, ver, risk, rem, rc = (d.get(k) or {} for k in
                                    ("affected_component", "detection", "verification", "impact", "remediation", "root_cause"))
    rep = d.get("reproduction") or {}
    intel = d.get("intelligence") or {}
    state_cls = _cls(f.get("state"), {"confirmed", "potential", "informational", "research_candidate", "research_validated"})
    sev_cls = _cls(f.get("severity"), {"critical", "high", "medium", "low", "info"})
    ev_rows = []
    for x in d.get("evidence") or []:
        detail = "" if not x.get("detail") or x.get("detail") == model.NOT_RECORDED else f"<p class='detail'>{e(str(x.get('detail')))}</p>"
        ev_rows.append(f"<li><b>{e(str(x.get('kind')))}</b> {e(str(x.get('summary')))}<br><code>{e(str(x.get('source')))}</code>"
                       f"<br><span class='muted'>Collected {e(str(x.get('collected_at')))} · SHA-256 {e(str(x.get('sha256')))}</span>{detail}</li>")
    steps = "".join(f"<li><b>{e(str(s.get('step')))}</b> {_badge(s.get('provenance'), 'prov')}<br>{e(str(s.get('detail')))} <span class='muted'>{e(str(s.get('timestamp')))}</span></li>"
                    for s in d.get("discovery") or [])
    prov = " ".join(f"{e(str(k))}: {_badge(v, 'prov')}" for k, v in (d.get("provenance") or {}).items())
    refs = "".join(f"<li><code>{e(str(x))}</code></li>" for x in intel.get("references") or []) or "<li>None recorded</li>"
    attempts = "".join(f"<li>{e(str(a.get('at')))}: {e(str(a.get('from_state')))} → {e(str(a.get('to_state')))} — {e(str(a.get('reason')))}</li>"
                       for a in ver.get("attempts") or []) or "<li>No verification attempt record</li>"
    search = " ".join(str(f.get(k, "")) for k in ("id", "rule_id", "title", "asset", "component", "cve", "cwe"))
    return f"""
<article class="finding {state_cls}" data-state="{e(str(f.get('state')))}" data-severity="{e(str(f.get('severity')))}" data-search="{e(search.lower())}">
  <header><div>{_badge(f.get('state'), 'state')} {_badge(f.get('severity'), 'sev ' + sev_cls)} {_badge('confidence ' + str(f.get('confidence')), 'conf')}</div>
  <h3>{e(str(f.get('title')))}</h3><p class="meta"><code>{e(str(f.get('id')))}</code> · rule <code>{e(str(f.get('rule_id')))}</code> · <code>{e(str(f.get('asset')))}</code>{(' · ' + e(str(f.get('component')))) if f.get('component') else ''}</p></header>
  <p class="observation">{e(str(f.get('observation')))}</p>
  <div class="grid">
    <section><h4>Affected component</h4><dl>
      <dt>Target domain</dt><dd>{e(str(aff.get('target_domain')))}</dd><dt>IP address</dt><dd>{e(str(aff.get('ip_address')))}</dd>
      <dt>Application</dt><dd>{e(str(aff.get('application_name')))}</dd>
      <dt>URL</dt><dd>{e(str(aff.get('url')))}</dd><dt>Endpoint</dt><dd>{e(str(aff.get('endpoint')))}</dd>
      <dt>HTTP method</dt><dd>{e(str(aff.get('http_method')))}</dd><dt>Parameter</dt><dd>{e(str(aff.get('parameter')))}</dd>
      <dt>File</dt><dd>{e(str(aff.get('file')))}</dd><dt>Line</dt><dd>{e(str(aff.get('line')))}</dd>
      <dt>Function or method</dt><dd>{e(str(aff.get('function_name')))}</dd>
      <dt>Plugin</dt><dd>{e(str(aff.get('plugin_name')))}</dd><dt>Theme</dt><dd>{e(str(aff.get('theme_name')))}</dd>
      <dt>Component version</dt><dd>{e(str(aff.get('component_version')))}</dd>
      <dt>Affected software version</dt><dd>{e(str(aff.get('affected_software_version')))}</dd></dl></section>
    <section><h4>Source-code context</h4><dl>
      <dt>File</dt><dd>{e(str((f.get('source') or {}).get('file') or model.NOT_RECORDED))}</dd><dt>Line</dt><dd>{e(str((f.get('source') or {}).get('line') or model.NOT_RECORDED))}</dd>
      <dt>Column</dt><dd>{e(str((f.get('source') or {}).get('column') or model.NOT_RECORDED))}</dd>
      <dt>Function</dt><dd>{e(str((f.get('source') or {}).get('qualified_function') or (f.get('source') or {}).get('function') or model.NOT_RECORDED))}</dd>
      <dt>Category</dt><dd>{e(str((f.get('source') or {}).get('category') or model.NOT_RECORDED))}</dd>
      <dt>Parser or analysis method</dt><dd>{e(str((f.get('source') or {}).get('parser') or model.NOT_RECORDED))}</dd>
      <dt>Provenance</dt><dd>{e(str((f.get('source') or {}).get('provenance') or model.NOT_RECORDED))}</dd>
      <dt>Call chain</dt><dd>{e('; '.join((str(c.get('caller') or '?') + ' -> ' + str(c.get('callee') or '?')) for c in ((f.get('source') or {}).get('call_chain') or [])) or 'Not recorded')}</dd>
      <dt>Data flow</dt><dd>{e('; '.join((str(x.get('source') or '?') + ' -> ' + str(x.get('sink') or '?')) for x in ((f.get('source') or {}).get('data_flow') or [])) or 'Not recorded')}</dd></dl></section>
    <section><h4>Detection</h4><dl>
      <dt>Module</dt><dd>{e(str(det.get('module')))}</dd><dt>Method</dt><dd>{e(str(det.get('detection_method')))}</dd>
      <dt>Mode</dt><dd>{e(str(det.get('assessment_mode')))}</dd><dt>Rule version</dt><dd>{e(str(det.get('rule_version')))}</dd>
      <dt>Detection timestamp</dt><dd>{e(str(det.get('detected_at')))}</dd>
      <dt>Execution</dt><dd>{e(str(det.get('execution_status')))} · {e(str(det.get('executed_at')))}</dd>
      <dt>Evidence source</dt><dd>{e(str(det.get('evidence_source')))}</dd>
      <dt>Rationale</dt><dd>{e(str(det.get('detection_rationale')))}</dd>
      <dt>Conditions</dt><dd>{e(str(det.get('test_conditions')))}</dd></dl></section>
  </div>
  <details open><summary>Verification and reproduction</summary><dl>
      <dt>Status</dt><dd>{e(str(ver.get('status')))}</dd><dt>Reproduction</dt><dd>{e(str(ver.get('reproduction_status')))}</dd>
      <dt>Independent evidence</dt><dd>{e(str(ver.get('independent_evidence')))}</dd>
      <dt>Independent corroboration</dt><dd>{e(str(ver.get('independent_corroboration')))}</dd>
      <dt>Confidence</dt><dd>{e(str(ver.get('confidence')))} — {e(str(ver.get('confidence_explanation')))}</dd>
      <dt>False-positive considerations</dt><dd>{e(str(ver.get('false_positive_considerations')))}</dd>
      <dt>Known limitations</dt><dd>{e(str(ver.get('known_limitations')))}</dd>
      <dt>Exploitation established</dt><dd>{'yes' if ver.get('exploitation_established') else 'no'}</dd>
      <dt>Method</dt><dd>{e(str(f.get('verification_method') or model.NOT_VERIFIED))}</dd></dl>
      <ul>{attempts}</ul><p class="muted">{e(str(f.get('explanation') or ''))}</p></details>
  <details><summary>Reproduction and validation</summary><dl>
      <dt>Test environment</dt><dd>{e(str(rep.get('test_environment')))}</dd><dt>Target component</dt><dd>{e(str(rep.get('target_component')))}</dd>
      <dt>Preconditions</dt><dd>{e(str(rep.get('preconditions')))}</dd><dt>Required authorization</dt><dd>{e(str(rep.get('required_authorization')))}</dd>
      <dt>Endpoint or source location</dt><dd>{e(str(rep.get('endpoint_or_location')))}</dd><dt>HTTP method</dt><dd>{e(str(rep.get('http_method')))}</dd>
      <dt>Parameter</dt><dd>{e(str(rep.get('parameter')))}</dd><dt>Safe procedure</dt><dd>{e(str(rep.get('safe_reproduction_procedure')))}</dd>
      <dt>Expected secure behavior</dt><dd>{e(str(rep.get('expected_secure_behavior')))}</dd>
      <dt>Actual observed behavior</dt><dd>{e(str(rep.get('actual_observed_behavior')))}</dd>
      <dt>Outcome</dt><dd>{e(str(rep.get('outcome')))}</dd>
      <dt>Reproducibility limitations</dt><dd>{e(str(rep.get('reproducibility_limitations')))}</dd>
      <dt>Additional evidence required</dt><dd>{e(str(rep.get('additional_evidence_required')))}</dd></dl></details>
  <details><summary>Root cause, impact and risk</summary>
      <p><b>Root cause ({e(str(rc.get('status')))}):</b> {e(str(rc.get('assessment')))}<br><span class="muted">{e(str(rc.get('note')))}</span></p>
      <dl><dt>Severity</dt><dd>{e(str(risk.get('severity')))}</dd><dt>Rationale</dt><dd>{e(str(risk.get('severity_rationale')))}</dd>
      <dt>Confidence</dt><dd>{e(str(risk.get('confidence')))}</dd><dt>Exploitation</dt><dd>{e(str(risk.get('exploitation_status')))}</dd>
      <dt>Exploitation probability</dt><dd>{e(str(risk.get('exploitation_probability')))}</dd><dt>Business risk</dt><dd>{e(str(risk.get('business_risk')))}</dd>
      <dt>Attack prerequisites</dt><dd>{e(str(risk.get('attack_prerequisites')))}</dd>
      <dt>Authentication requirements</dt><dd>{e(str(risk.get('authentication_requirements')))}</dd>
      <dt>User interaction</dt><dd>{e(str(risk.get('user_interaction_requirements')))}</dd>
      <dt>Scope considerations</dt><dd>{e(str(risk.get('scope_considerations')))}</dd>
      <dt>Affected asset importance</dt><dd>{e(str(risk.get('affected_asset_importance')))}</dd>
      <dt>CVSS</dt><dd>{e(str(risk.get('cvss')))} (version {e(str(risk.get('cvss_version')))})</dd><dt>CVSS vector</dt><dd>{e(str(risk.get('cvss_vector')))}</dd>
      <dt>CVSS note</dt><dd>{e(str(risk.get('cvss_note')))}</dd>
      <dt>EPSS</dt><dd>{e(str(risk.get('epss')))}</dd><dt>CISA KEV</dt><dd>{e(str(risk.get('cisa_kev')))}</dd>
      <dt>Risk calculation</dt><dd>{e(str(risk.get('risk_calculation_explanation')))}</dd></dl></details>
  <details><summary>Remediation</summary><dl>
      <dt>Immediate mitigation</dt><dd>{e(str(rem.get('immediate_mitigation')))}</dd><dt>Permanent fix</dt><dd>{e(str(rem.get('permanent_fix')))}</dd>
      <dt>Secure example</dt><dd>{e(str(rem.get('secure_example')))}</dd><dt>Patch</dt><dd>{e(str(rem.get('patch')))}</dd>
      <dt>Fixed version</dt><dd>{e(str(rem.get('fixed_version')))}</dd><dt>Vendor advisory</dt><dd>{e(str(rem.get('vendor_advisory')))}</dd>
      <dt>Verification</dt><dd>{e(str(rem.get('verification')))}</dd><dt>Regression prevention</dt><dd>{e(str(rem.get('regression_prevention')))}</dd></dl></details>
  <details><summary>CVE and references</summary><p>{e(', '.join(intel.get('cve') or []) or 'No CVE associated')}</p><p class="muted">{e(str(intel.get('cve_note')))}</p><ul>{refs}</ul></details>
  {('<details><summary>Evidence (' + str(len(ev_rows)) + ')</summary><p class="muted">Sealed and redacted evidence only. Original sensitive evidence is not exposed by this report.</p><ul class="evidence">' + (''.join(ev_rows) or '<li>No evidence recorded</li>') + '</ul></details>') if include_evidence else '<details><summary>Evidence</summary><p class="muted">Evidence display is disabled for this report view. Sealed evidence remains available to authorized reviewers through the evidence API.</p></details>'}
  <details><summary>Discovery methodology</summary><ol>{steps}</ol><p><b>Provenance complete:</b> {'yes' if d.get('discovery_complete') else 'no'}</p><p>{prov}</p></details>
  {('<p class="limitations"><b>Limitations:</b> ' + e(str(f.get('limitations'))) + '</p>') if f.get('limitations') else ''}
</article>"""


def _ts(v: Any) -> str:
    if isinstance(v, (int, float)):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v))
    return str(v) if v else "Not recorded"


def _html_application(app: dict | None) -> str:
    if not app:
        return ("<section id='application'><h2>Application intelligence</h2><p class='empty'>Not recorded for this scan. "
                "This is not evidence that the application has no pages or endpoints.</p></section>")
    e = html.escape
    sm = app.get("summary") or {}
    cards = "".join(f"<div class='card'><span>{e(k.replace('_', ' ').title())}</span><strong>{sm.get(k, 0)}</strong></div>"
                    for k in ("pages_discovered", "pages_observed", "endpoints", "controls", "hypotheses", "assumptions"))
    page_rows = []
    for x in sorted(app.get("pages") or [], key=lambda y: (y.get("path") or "", y.get("url") or "")):
        page_rows.append(f"<tr><td><code>{e(str(x.get('path') or '/'))}</code></td><td>{e(str(x.get('title') or '-'))}</td>"
                         f"<td>{e(str(x.get('state')))}</td><td>{e(str(x.get('discovery_source') or 'unknown'))}</td>"
                         f"<td>{e(_ts(x.get('observed_at')))}</td></tr>")
    endpoint_rows = "".join(f"<tr><td>{e(str(x.get('method')))}</td><td><code>{e(str(x.get('url')))}</code></td>"
                            f"<td>{e(str(x.get('provenance')))}</td><td>{e(', '.join(x.get('sources') or []))}</td>"
                            f"<td>{e(', '.join(x.get('params') or []) or '-')}</td></tr>" for x in app.get("endpoints") or [])
    control_rows = "".join(f"<tr><td>{e(str(c.get('name')))}</td><td>{e(str(c.get('result')))}</td>"
                           f"<td>{'yes' if c.get('inspected') else 'no'}</td><td>{'yes' if c.get('tested') else 'no'}</td>"
                           f"<td>{e(str(c.get('notes') or '-'))}</td></tr>" for c in app.get("controls") or [])
    hyp = []
    for h in app.get("hypotheses") or []:
        hyp.append(f"<article class='finding research_candidate'><h3>{e(str(h.get('id')))} — {e(str(h.get('title')))}</h3>"
                   f"<p><span class='badge prov'>research hypothesis · not a finding</span> "
                   f"<span class='badge'>{e(str(h.get('status')))}</span> <span class='badge'>{e(str(h.get('confidence')))} confidence</span> "
                   f"<span class='badge'>{e(', '.join(h.get('cwe') or []))}</span></p>"
                   f"<dl><dt>Asset</dt><dd><code>{e(str(h.get('asset')))}</code></dd><dt>Observed</dt><dd>{e(str(h.get('observed')))}</dd>"
                   f"<dt>Expected control</dt><dd>{e(str(h.get('expected_control')))}</dd><dt>Unknown</dt><dd>{e(str(h.get('unknown')))}</dd>"
                   f"<dt>Verification</dt><dd>{e(str(h.get('verification')))}</dd></dl></article>")
    auth = []
    if app.get("authorization_matrix"):
        rows = "".join(f"<tr><td>{e(str(x.get('identity')))}</td><td>{e(str(x.get('role')))}</td><td><code>{e(str(x.get('resource')))}</code></td>"
                       f"<td>{e(str(x.get('expected')))}</td><td>{e(str(x.get('observed_status')))}</td><td>{e(str(x.get('allowed')))}</td>"
                       f"<td>{e(str(x.get('conclusion')))}</td></tr>" for x in app["authorization_matrix"])
        auth.append("<table><tr><th>Identity</th><th>Role</th><th>Resource</th><th>Expected</th><th>Status</th><th>Allowed</th><th>Conclusion</th></tr>" + rows + "</table>")
    else:
        auth.append("<p class='empty'>No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.</p>")
    ledger = "".join(f"<tr><td>{e(str(a.get('id')))}</td><td>{e(str(a.get('assumption')))}</td><td>{e(str(a.get('basis')))}</td>"
                     f"<td>{e(str(a.get('impact')))}</td><td>{e(str(a.get('status')))}</td></tr>" for a in app.get("assumption_ledger") or [])
    paths = "".join(f"<tr><td>{e(str(x.get('id')))}</td><td><code>{e(str(x.get('start')))}</code></td><td>{e(str(x.get('status')))}</td>"
                    f"<td>{e(', '.join(x.get('hypotheses') or []) or '-')}</td></tr>" for x in (app.get("rtig") or {}).get("paths") or [])
    boundaries = "".join(f"<tr><td>{e(str(b.get('label')))}</td><td>{e(str(b.get('provenance')))}</td><td>"
                         f"{e('; '.join(x.get('summary', '') for x in b.get('evidence') or []))}</td></tr>" for b in (app.get("rtig") or {}).get("trust_boundaries") or [])
    plan = app.get("plan") or {}
    plan_html = ""
    if plan:
        ps = plan.get("summary") or {}
        plan_html = (f"<details><summary>Scan plan rationale</summary><p>Registered {ps.get('registered')} · selected {ps.get('selected')} · decisions {ps.get('decisions')}.</p>"
                     f"<p>{e(str(plan.get('execution_note') or ''))}</p><p class='muted'>{e(str(plan.get('safety_note') or ''))}</p></details>")
    svg_arch = appmap_export.svg(app, "architecture")
    svg_rtig = appmap_export.svg(app, "rtig")
    svg_sitemap = appmap_export.svg(app, "sitemap")
    return f"""<section id="application"><h2>Application intelligence</h2>
<p class="muted">Generated from recorded page, resource, form, endpoint, technology, control and test observations. Research hypotheses are not vulnerability findings.</p>
<div class="cards">{cards}</div>
<h3>Website sitemap</h3><div class="scrollbox"><table><tr><th>Path</th><th>Title</th><th>State</th><th>Discovery source</th><th>Observed at</th></tr>{''.join(page_rows) or '<tr><td colspan="5">No pages recorded.</td></tr>'}</table></div>
<details><summary>Rendered sitemap diagram</summary><div class="mapwrap">{svg_sitemap}</div></details>
<h3>Endpoint inventory</h3><table><tr><th>Method</th><th>URL</th><th>Provenance</th><th>Sources</th><th>Parameters</th></tr>{endpoint_rows or '<tr><td colspan="5">No endpoints recorded.</td></tr>'}</table>
<details open><summary>Application architecture graph</summary><p class="muted">Rendered from {len((app.get('architecture') or {}).get('nodes') or [])} recorded nodes and {len((app.get('architecture') or {}).get('edges') or [])} edges. Inferred edges were not executed.</p><div class="mapwrap">{svg_arch}</div></details>
<details><summary>Red Team Intelligence Graph</summary><div class="mapwrap">{svg_rtig}</div></details>
<h3>Red Team paths</h3><table><tr><th>Path</th><th>Start</th><th>Status</th><th>Hypotheses</th></tr>{paths or '<tr><td colspan="4">No paths recorded.</td></tr>'}</table>
<h3>Trust boundaries</h3><table><tr><th>Boundary</th><th>Provenance</th><th>Evidence</th></tr>{boundaries or '<tr><td colspan="3">No trust boundaries recorded.</td></tr>'}</table>
<h3>Security-control coverage</h3><table><tr><th>Control</th><th>Result</th><th>Inspected</th><th>Tested</th><th>Notes</th></tr>{control_rows or '<tr><td colspan="5">No controls recorded.</td></tr>'}</table>
<h3>Research hypotheses</h3>{''.join(hyp) or '<p class="empty">No research hypotheses were generated. This does not mean the corresponding controls are effective.</p>'}
<h3>Authorization matrix</h3>{''.join(auth)}
<h3>Security assumption ledger</h3><table><tr><th>ID</th><th>Assumption</th><th>Basis</th><th>Impact</th><th>Status</th></tr>{ledger or '<tr><td colspan="5">No assumptions recorded.</td></tr>'}</table>
{plan_html}</section>"""


def _html_source(si: dict | None, detail: bool = True) -> str:
    e = html.escape
    if not si:
        return ("<section id='source'><h2>Source code intelligence</h2><p class='empty'>Not recorded for this scan. "
                "This is not evidence that the target has no source code or that its code is secure.</p></section>")
    sm = si.get("summary") or {}
    cards = "".join(f"<div class='card'><span>{e(k.replace('_', ' ').title())}</span><strong>{sm.get(k, 0)}</strong></div>"
                    for k in ("projects", "files", "lines", "languages", "frameworks", "defects", "findings", "flows"))
    body = []
    for p in si.get("projects") or []:
        ps = p.get("summary") or {}
        inc = p.get("incremental") or {}
        lr = "".join(f"<tr><td>{e(str(x.get('language')))}</td><td>{x.get('files')}</td><td>{x.get('lines')}</td><td>{x.get('files_parsed')}</td><td>{x.get('files_reused')}</td><td>{e(str(x.get('deep_analysis')))}</td></tr>" for x in p.get("languages") or [])
        fr = "".join(f"<tr><td>{e(str(x.get('name')))}</td><td>{e(', '.join(x.get('evidence') or []) or str(x.get('provenance') or 'recorded'))}</td></tr>" for x in p.get("frameworks") or [])
        dr = "".join(f"<tr><td><code>{e(str(d.get('rule_id')))}</code></td><td>{e(str(d.get('category')))}</td><td><code>{e(str(d.get('file')))}</code></td><td>{d.get('line')}</td><td>{e(str(d.get('qualified_function') or d.get('function') or '-'))}</td><td>{e(str(d.get('severity')))}</td><td>{e(str(d.get('title')))}</td></tr>" for d in p.get("defects") or [])
        frows = "".join(f"<tr><td><code>{e(str(x.get('id')))}</code></td><td>{e(str(x.get('state')))}</td><td>{e(str(x.get('rule_id')))}</td><td><code>{e(str(x.get('file')))}:{x.get('line')}</code></td><td>{e(str(x.get('function') or '-'))}</td><td>{e(str(x.get('root_cause_key') or '-'))}</td></tr>" for x in p.get("findings") or [])
        gr = "".join(f"<details><summary>{e(str(g.get('root_cause_key')))}</summary><p>{e(str(g.get('summary')))}</p><p>{e(str(g.get('caveat')))}</p><ul>{''.join('<li><code>'+e(str(x.get('file')))+':'+str(x.get('line'))+'</code></li>' for x in g.get('locations') or [])}</ul></details>" for g in p.get("genealogy") or [])
        cg = p.get("call_graph") or {}
        df = p.get("data_flow") or {}
        file_rows = ""
        dep_rows = ""
        graphs = ""
        verification = ""
        if detail:
            file_rows = "<h4>Analyzed files</h4><div class='scrollbox'><table><tr><th>File</th><th>Language</th><th>Lines</th><th>Parse status</th></tr>" + "".join(f"<tr><td><code>{e(str(f.get('path')))}</code></td><td>{e(str(f.get('language')))}</td><td>{f.get('lines')}</td><td>{e(str(f.get('parse_status')))}</td></tr>" for f in p.get("files") or []) + "</table></div>"
            dep_rows = "<h4>Dependency inventory</h4><table><tr><th>Ecosystem</th><th>Name</th><th>Version</th><th>Source</th></tr>" + ("".join(f"<tr><td>{e(str(d.get('ecosystem') or '-'))}</td><td>{e(str(d.get('name') or '-'))}</td><td>{e(str(d.get('version') or '-'))}</td><td>{e(str(d.get('file') or d.get('source') or '-'))}</td></tr>" for d in p.get("dependencies") or []) or "<tr><td colspan='4'>No dependencies recorded.</td></tr>") + "</table><p class='muted'>Dependency entries are inventory only. No vulnerability is asserted without an existing SCA/OSV advisory match.</p>"
            edges = "".join(f"<tr><td><code>{e(str(x.get('caller')))}</code></td><td><code>{e(str(x.get('target')))}</code></td><td>{'yes' if x.get('resolved') else 'no'}</td><td><code>{e(str(x.get('file')))}:{x.get('line')}</code></td></tr>" for x in (cg.get("edges") or [])[:300])
            flows = "".join(f"<tr><td><code>{e(str(x.get('source')))}</code></td><td><code>{e(str(x.get('sink')))}</code></td><td><code>{e(str(x.get('file')))}:{x.get('line')}</code></td><td>{e(str(x.get('provenance') or x.get('status') or 'recorded'))}</td></tr>" for x in (df.get("flows") or [])[:300])
            graphs = (f"<h4>Call graph</h4><p>{len(cg.get('nodes') or [])} nodes, {len(cg.get('edges') or [])} edges; unresolved or external edges are retained as unresolved.</p>"
                      f"<div class='scrollbox'><table><tr><th>Caller</th><th>Target</th><th>Resolved</th><th>Location</th></tr>{edges or '<tr><td colspan="4">No call edges recorded.</td></tr>'}</table></div>"
                      f"<h4>Data-flow graph</h4><div class='scrollbox'><table><tr><th>Source</th><th>Sink</th><th>Location</th><th>Provenance</th></tr>{flows or '<tr><td colspan="4">No data-flow paths recorded.</td></tr>'}</table></div>")
            verification = "<h4>Fix verification</h4><p class='muted'>Each finding retains its ordinary APEX verification state. Static analysis does not establish that a fix is present or effective; absence in a later snapshot is not resolution.</p><table><tr><th>Finding</th><th>Rule</th><th>State</th><th>Confidence</th><th>Fix verification</th></tr>" + "".join(f"<tr><td>{e(str(x.get('id')))}</td><td>{e(str(x.get('rule_id')))}</td><td>{e(str(x.get('state')))}</td><td>{e(str(x.get('confidence')))}</td><td>Not independently recorded</td></tr>" for x in p.get("findings") or []) + "</table>"
        body.append(f"<details open><summary><b>Project: {e(str(p.get('root_label') or p.get('project_key')))}</b></summary>"
                    f"<p>Schema {e(str(p.get('schema')))} · complete {'yes' if p.get('complete') else 'no'} · snapshot {e(str(inc.get('mode') or 'not recorded'))}. "
                    f"{ps.get('files', 0)} files, {ps.get('lines', 0)} lines, {ps.get('defects', 0)} observations, {ps.get('findings', 0)} source findings.</p>"
                    f"<p class='muted'>{e(str(inc.get('note') or 'Not recorded'))}</p>"
                    f"<h4>Language and framework inventory</h4><table><tr><th>Language</th><th>Files</th><th>Lines</th><th>Parsed</th><th>Reused</th><th>Deep analysis</th></tr>{lr or '<tr><td colspan="6">No language inventory recorded.</td></tr>'}</table>"
                    f"<table><tr><th>Framework</th><th>Evidence</th></tr>{fr or '<tr><td colspan="2">No framework evidence recorded.</td></tr>'}</table>"
                    f"{file_rows}<h4>Programming and security observations</h4><div class='scrollbox'><table><tr><th>Rule</th><th>Category</th><th>File</th><th>Line</th><th>Function</th><th>Severity</th><th>Title</th></tr>{dr or '<tr><td colspan="7">No observations recorded.</td></tr>'}</table></div>"
                    f"<h4>Source findings</h4><div class='scrollbox'><table><tr><th>Finding</th><th>State</th><th>Rule</th><th>Location</th><th>Function</th><th>Root-cause key</th></tr>{frows or '<tr><td colspan="6">No source findings recorded. This does not mean the code is secure.</td></tr>'}</table></div>"
                    f"<h4>Bug genealogy</h4>{gr or '<p class="empty">No multi-location root-cause groups recorded.</p>'}{dep_rows}{graphs}{verification}"
                    f"<h4>Source-analysis limitations</h4><ul>{''.join('<li>'+e(str(x))+'</li>' for x in p.get('limitations') or [])}</ul></details>")
    return f"<section id='source'><h2>Source code intelligence</h2><p class='muted'>{e(str(si.get('note') or ''))}</p><div class='cards'>{cards}</div>{''.join(body)}</section>"


def to_html(scan: dict, template: str = "technical", finding_id: str | None = None,
            comparison: dict | None = None, filters: dict | None = None, include_evidence: bool = True,
            sections: list[str] | None = None, branding: dict | None = None) -> str:
    r = build(scan, template, finding_id, comparison, filters, include_evidence, sections, branding)
    e = html.escape
    s = r["scan"]
    sm = r["summary"]
    cards = "".join(f"<div class='card'><span>{e(k.title())}</span><strong>{sm.get('by_state', {}).get(k, 0)}</strong></div>" for k in STATE_ORDER)
    sev = "".join(f"<div class='card sev-{e(k)}'><span>{e(k.title())}</span><strong>{sm.get('by_severity', {}).get(k, 0)}</strong></div>" for k in SEV_ORDER)
    findings_html = "".join(_html_finding(f, include_evidence) for f in r["findings"]) or "<p class='empty'>No findings from executed tests. This is not a statement that the target is secure.</p>"
    cov_rows = "".join(f"<tr><td>{e(str(k))}</td><td>{d.get('registered')}</td><td>{d.get('implemented')}</td><td>{d.get('executed')}</td><td>{d.get('not_applicable')}</td><td>{d.get('not_run')}</td><td>{d.get('coverage_pct')}%</td></tr>"
                       for k, d in sorted((r["coverage"].get("domains") or {}).items()))
    lim = "".join(f"<li>{e(str(x))}</li>" for x in r["limitations"])
    app_html = _html_application(r.get("application_inventory"))
    source_html = _html_source(r.get("source_intelligence"), detail=template not in ("executive", "finding", "coverage"))
    timeline = "".join(f"<tr><td>{e(str(x.get('timestamp')))}</td><td>{e(str(x.get('module')))}</td><td>{e(str(x.get('operation')))}</td><td><code>{e(str(x.get('asset')))}</code></td><td>{e(str(x.get('result')))}</td><td>{e(str(x.get('finding_id') or ''))}</td></tr>"
                       for x in r["timeline"])
    issues = "".join(f"<tr><td>{e(str(i.get('severity')))}</td><td>{e(str(i.get('code')))}</td><td>{e(str(i.get('message')))}</td><td>{e(str(i.get('finding_id') or ''))}</td></tr>"
                     for i in r["quality"].get("issues") or []) or "<tr><td colspan='4'>No report quality issues.</td></tr>"
    tech = "".join(f"<tr><td>{e(str(t.get('product')))}</td><td>{e(str(t.get('version') or '-'))}</td><td>{e(str(t.get('version_status')))}</td><td>{e(str(t.get('confidence')))}</td></tr>" for t in r["technologies"] or [])
    wp = []
    for w in r["wordpress"] or []:
        wp.append(f"<h3>{e(str(w.get('site')))}</h3><p>Core {e(str((w.get('core') or {}).get('version')))} ({e(str((w.get('core') or {}).get('status')))})</p><ul>")
        for p in w.get("plugins", []) or []:
            wp.append(f"<li>Plugin <code>{e(str(p.get('slug')))}</code> version {e(str(p.get('version')))} ({e(str(p.get('version_status')))})</li>")
        wp.append("</ul>")
    comp_html = ""
    if r.get("comparison"):
        c = r["comparison"]
        comp_html = f"<section id='comparison'><h2>Historical comparison</h2><p>Baseline <code>{e(str(c['baseline'].get('id')))}</code> → current <code>{e(str(c['current'].get('id')))}</code></p><div class='cards'><div class='card'><span>New</span><strong>{c['findings']['counts']['new']}</strong></div><div class='card'><span>Changed</span><strong>{c['findings']['counts']['changed']}</strong></div><div class='card'><span>Not observed</span><strong>{c['findings']['counts']['not_observed']}</strong></div><div class='card'><span>Resolved</span><strong>0</strong></div></div><p>{e(c['findings']['resolution_policy'])}</p></section>"
    def on(sid: str) -> bool:
        return _md_section_in(r, sid)
    brand = r.get("branding") or {}
    brand_html = ""
    if brand.get("organization") or brand.get("project") or brand.get("classification"):
        parts = []
        if brand.get("organization"): parts.append(f"<p><b>{e(brand['organization'])}</b></p>")
        if brand.get("project"): parts.append(f"<p>Project {e(brand['project'])}</p>")
        if brand.get("classification"): parts.append(f"<p>Classification: {e(brand['classification'])}</p>")
        brand_html = "".join(parts)
    domain_html = (f"<section class='notice'><p>{e(r['domain_scope']['statement'])}</p></section>"
                   if r.get("domain_scope", {}).get("domains") else "")
    summary_html = (f"<section id='summary'><h2>Assessment summary</h2><div class='cards'>{cards}</div><div class='cards'>{sev}</div>"
                    f"<p>Included in this template: <b>{r['selection']['included_findings']}</b> of {r['selection']['total_scan_findings']} findings. "
                    f"Report quality: <b>{'passed' if r['quality']['passed'] else 'needs attention'}</b> ({r['quality']['errors']} errors, {r['quality']['warnings']} warnings).</p>"
                    f"<p class='muted'>Methodology: {e(str((r.get('methodology_summary') or {}).get('note')))} Complete provenance: {e(str((r.get('methodology_summary') or {}).get('complete_provenance')))}; incomplete: {e(str((r.get('methodology_summary') or {}).get('incomplete_provenance')))}.</p></section>") if on("summary") else ""
    narrative_items = "".join(
        f"<li><span class='badge prov'>{e('Inference' if x.get('classification')=='inference' else ('Limitation' if x.get('classification')=='limitation' else 'Observation'))}</span> "
        f"{e(str(x.get('statement')))} <span class='muted'>(basis: {e(str(x.get('evidence_basis')))}"
        f"{'; human review required' if x.get('human_review_required') else ''})</span></li>"
        for x in (r.get("narrative") or {}).get("items") or [])
    narrative_html = (f"<section id='narrative'><h2>Evidence-based assessment narrative</h2><p class='muted'>Deterministic and derived from persisted scan records. "
                      "Inferences require human review and do not change finding state.</p><ul>{narrative_items or '<li>No narrative statements recorded.</li>'}</ul></section>") if on("narrative") else ""
    scope_html = (f"<section id=\"scope\"><h2>Scope and authorization</h2><dl>"
                  f"<dt>Allowed domains</dt><dd>{e(str((r.get('scope') or {}).get('allow_domains')))}</dd><dt>Allowed CIDRs</dt><dd>{e(str((r.get('scope') or {}).get('allow_cidrs')))}</dd>"
                  f"<dt>Mode</dt><dd>{e(str((r.get('scope') or {}).get('mode')))}</dd><dt>Authorized by</dt><dd>{e(str(((r.get('scope') or {}).get('authorization') or {}).get('authorized_by')))}</dd>"
                  f"<dt>Reference</dt><dd>{e(str(((r.get('scope') or {}).get('authorization') or {}).get('reference')))}</dd></dl></section>") if on("scope") else ""
    findings_section = (f"<section id=\"findings\"><h2>Findings</h2><div class=\"toolbar\"><input id=\"search\" type=\"search\" placeholder=\"Search findings, rules, assets, CVE…\" aria-label=\"Search findings\">"
                        f"<select id=\"state-filter\" aria-label=\"Filter by state\"><option value=\"\">All states</option>{''.join(f'<option>{e(x)}</option>' for x in STATE_ORDER)}</select>"
                        f"<select id=\"severity-filter\" aria-label=\"Filter by severity\"><option value=\"\">All severities</option>{''.join(f'<option>{e(x)}</option>' for x in SEV_ORDER)}</select></div>"
                        f"<div id=\"finding-list\">{findings_html}</div><p id=\"no-match\" class=\"empty\" hidden>No findings match the current filters.</p></section>") if on("findings") else ""
    technologies_html = (f"<section id=\"technologies\"><h2>Technologies</h2><table><tr><th>Product</th><th>Version</th><th>Status</th><th>Confidence</th></tr>{tech or '<tr><td colspan=\"4\">No technology fingerprints recorded.</td></tr>'}</table></section>") if on("technologies") else ""
    wordpress_html = (f"<section id=\"wordpress\"><h2>WordPress assessment</h2>{''.join(wp) or '<p>No WordPress data recorded.</p>'}</section>") if on("wordpress") else ""
    app_section = app_html if on("application") else ""
    source_section = source_html if on("source") else ""
    coverage_html = (f"<section id=\"coverage\"><h2>Coverage</h2><p>{e(str(r['coverage'].get('note', '')))}</p><table><tr><th>Domain</th><th>Registered</th><th>Implemented</th><th>Executed</th><th>N/A</th><th>Not run</th><th>Coverage of applicable</th></tr>{cov_rows}</table></section>") if on("coverage") else ""
    timeline_html = (f"<section id=\"timeline\"><h2>Scan timeline</h2><p class=\"muted\">Derived from persisted module, test, evidence, finding and verification records. All timestamps are UTC.</p>"
                     f"<div style=\"max-height:520px;overflow:auto\"><table><tr><th>Timestamp</th><th>Module</th><th>Operation</th><th>Asset</th><th>Result</th><th>Finding</th></tr>{timeline}</table></div></section>") if on("timeline") else ""
    quality_html = (f"<section id=\"quality\"><h2>Report quality</h2><p>Passed: <b>{r['quality']['passed']}</b> · errors {r['quality']['errors']} · warnings {r['quality']['warnings']}</p>"
                    f"<table><tr><th>Severity</th><th>Code</th><th>Message</th><th>Finding</th></tr>{issues}</table></section>") if on("quality") else ""
    limitations_html = (f"<section id=\"limitations\"><h2>Limitations</h2><ul>{lim}</ul></section>") if on("limitations") else ""
    comp_html = comp_html if on("comparison") else ""
    footer_html = f"<footer class='muted'><p>{e(brand['footer'])}</p></footer>" if brand.get("footer") else ""
    accent = str(brand.get("primary_color") or "")
    accent_css = f":root{{--accent:{e(accent)}}}" if accent.startswith("#") and len(accent) in (4, 7) else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>APEX {e(r['template_name'])} report {e(str(s['id']))}</title>
<style>
:root{{--bg:#f5f7fa;--card:#fff;--ink:#17202a;--muted:#5c6b7a;--line:#dbe2ea;--accent:#174ea6;--crit:#b3261e;--high:#c2410c;--med:#a16207;--low:#2563eb;--info:#4b5563}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}code{{background:#edf2f7;padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}}a{{color:var(--accent)}}
.cover{{background:linear-gradient(135deg,#0b1f3a,#174ea6);color:#fff;padding:48px 6vw 36px}}.cover h1{{margin:0 0 8px;font-size:34px}}.cover p{{margin:5px 0;color:#dbe7ff}}.cover code{{background:#ffffff22;color:#fff}}
.wrap{{max-width:1280px;margin:0 auto;padding:24px 4vw 60px}}section{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin:18px 0;box-shadow:0 1px 2px #00000008}}h2{{margin:0 0 14px;font-size:23px}}h3{{margin:6px 0}}h4{{margin:0 0 8px;color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.04em}}
.notice{{border-left:5px solid var(--accent)}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}}.card{{border:1px solid var(--line);border-radius:9px;padding:10px 12px;background:#fbfcfe}}.card span{{display:block;color:var(--muted);font-size:12px}}.card strong{{font-size:25px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}}th{{background:#f0f4f9;position:sticky;top:0}}
.finding{{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--info);border-radius:10px;padding:16px 18px;margin:14px 0}}.finding.confirmed{{border-left-color:var(--crit)}}.finding.potential{{border-left-color:#c77700}}.finding.informational{{border-left-color:#4a6fa5}}.finding.research_candidate,.finding.research_validated{{border-left-color:#6d28d9}}
.badge{{display:inline-block;background:#e8eef6;color:#1f2937;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;margin:1px}}.badge.critical{{background:#fde2df;color:#8a1c14}}.badge.high{{background:#ffedd5;color:#9a3412}}.badge.medium{{background:#fef3c7;color:#854d0e}}.badge.low{{background:#dbeafe;color:#1e40af}}.badge.info{{background:#e5e7eb;color:#374151}}.badge.prov{{background:#f3e8ff;color:#5b21b6}}
.meta,.muted{{color:var(--muted);font-size:12.5px}}.observation{{font-size:16px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}}dl{{display:grid;grid-template-columns:150px 1fr;gap:3px 10px;margin:6px 0}}dt{{color:var(--muted)}}dd{{margin:0;overflow-wrap:anywhere}}details{{border-top:1px solid var(--line);padding:9px 0}}summary{{cursor:pointer;font-weight:650;color:var(--accent)}}ul,ol{{padding-left:22px}}.evidence li{{margin:8px 0}}.detail{{background:#f8fafc;border:1px solid var(--line);padding:8px;border-radius:6px;white-space:pre-wrap}}
.toolbar{{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 12px}}input,select{{font:inherit;padding:8px 10px;border:1px solid #b9c5d2;border-radius:7px;background:#fff}}input{{flex:1;min-width:220px}}
.empty{{padding:16px;background:#fff8e6;border:1px solid #e8c46a;border-radius:8px}}.mapwrap{{overflow:auto;border:1px solid var(--line);border-radius:8px;padding:8px;background:#fff}}.scrollbox{{max-height:420px;overflow:auto}}.mapwrap svg{{max-width:none;width:auto;height:auto}}.limitations{{background:#fff8e6;padding:8px 10px;border-radius:6px}}
@media print{{.mapwrap{{overflow:visible}}.mapwrap svg{{max-width:100%;width:100%}}.scrollbox{{max-height:none;overflow:visible}}body{{background:#fff}}.cover{{background:#fff;color:#000;border-bottom:2px solid #000}}.cover p{{color:#333}}section,.finding{{box-shadow:none;break-inside:avoid}}.toolbar{{display:none}}details>summary{{list-style:none}}details{{display:block}}}}
{accent_css}
</style></head><body>
<header class="cover"><h1>APEX {e(r['template_name'])} Report</h1>
<p>Target <code>{e(str(s['target']))}</code> · profile {e(str(s['profile']))} · status {e(str(s['status']))}</p>
<p>Scan <code>{e(str(s['id']))}</code> · scan tool {e(str(r['tool_version']))} · generated {e(str(r['generated_at']))}</p>{brand_html}</header>
<main class="wrap">
<section class="notice"><p><b>{e(NOTICE)}</b></p></section>
{domain_html}
{summary_html}
{narrative_html}
{scope_html}
{comp_html}
{findings_section}
{technologies_html}
{wordpress_html}
{app_section}{source_section}
{coverage_html}
{timeline_html}
{quality_html}
{limitations_html}
</main>
{footer_html}
<script>
(function(){{var q=document.getElementById('search'),st=document.getElementById('state-filter'),sv=document.getElementById('severity-filter'),items=[].slice.call(document.querySelectorAll('.finding')),none=document.getElementById('no-match');
function apply(){{var t=(q.value||'').toLowerCase(),s=st.value,v=sv.value,n=0;items.forEach(function(el){{var ok=(!t||el.dataset.search.indexOf(t)>=0)&&(!s||el.dataset.state===s)&&(!v||el.dataset.severity===v);el.hidden=!ok;if(ok)n++;}});none.hidden=n>0;}}
[q,st,sv].forEach(function(el){{el.addEventListener('input',apply);el.addEventListener('change',apply);}});}})();
</script>
</body></html>"""


def _csv_safe(value: Any) -> str:
    """Prevent spreadsheet formula execution without changing the stored value."""
    text = "" if value is None else str(value)
    stripped = text.lstrip()
    if stripped.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def to_csv(scan: dict, template: str = "technical", finding_id: str | None = None,
           comparison: dict | None = None, filters: dict | None = None,
           include_evidence: bool = True, sections: list[str] | None = None,
           branding: dict | None = None) -> str:
    """One row per selected finding; presentation filters never alter scan data."""
    r = build(scan, template, finding_id, comparison, filters, include_evidence, sections, branding)
    out = io.StringIO(newline="")
    fields = ["finding_id", "state", "severity", "confidence", "domain", "rule_id", "title",
              "asset", "component", "cwe", "cve", "verification_status", "remediation",
              "evidence_count", "first_seen", "last_observed"]
    w = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for f in r["findings"]:
        ident = (f.get("report") or {}).get("identification") or {}
        ver = (f.get("report") or {}).get("verification") or {}
        w.writerow({k: _csv_safe(v) for k, v in {
            "finding_id": f.get("id"), "state": f.get("state"), "severity": f.get("severity"),
            "confidence": f.get("confidence"), "domain": f.get("domain"), "rule_id": f.get("rule_id"),
            "title": f.get("title"), "asset": f.get("asset"), "component": f.get("component"),
            "cwe": ";".join(f.get("cwe") or []), "cve": ";".join(f.get("cve") or []),
            "verification_status": ver.get("status"), "remediation": f.get("remediation"),
            "evidence_count": len(f.get("evidence") or []), "first_seen": ident.get("first_seen"),
            "last_observed": ident.get("last_observed"),
        }.items()})
    return out.getvalue()


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(scan: dict) -> str:
    from ..core.registry import REGISTRY
    fs = scan.get("findings", []) or []
    rule_ids = sorted({f["rule_id"] for f in fs})
    rules = []
    for rid in rule_ids:
        t = REGISTRY.tests.get(rid)
        rules.append({"id": rid, "name": t.name if t else rid, "shortDescription": {"text": t.name if t else rid},
                      "fullDescription": {"text": (t.detection_method if t else "")[:500] or rid},
                      "help": {"text": t.remediation if t else ""},
                      "properties": {"tags": ([*t.cwe, *t.owasp] if t else [])}})
    results = []
    for f in _sorted(fs):
        src = f.get("source") if isinstance(f.get("source"), dict) else {}
        physical = {"artifactLocation": {"uri": str(src.get("file") or f["asset"])}}
        if src.get("line") is not None:
            region = {"startLine": int(src["line"])}
            if src.get("column") is not None:
                region["startColumn"] = int(src["column"])
            physical["region"] = region
        logical = [{"name": str(src.get("qualified_function") or src.get("function") or f["component"])}]
        props = {"state": f["state"], "confidence": f["confidence"], "severity": f["severity"], "verification": f["verification_method"],
                 "evidence": [x["summary"] for x in f.get("evidence", [])]}
        if src:
            props["source"] = {k: src.get(k) for k in ("file", "line", "column", "function", "qualified_function", "category", "rule", "parser", "provenance", "root_cause_key")}
        results.append({"ruleId": f["rule_id"], "ruleIndex": rule_ids.index(f["rule_id"]), "level": _SARIF_LEVEL.get(f["severity"], "note"),
                        "message": {"text": f"{f['title']} - {f['observation']}"[:1000]},
                        "locations": [{"physicalLocation": physical, "logicalLocations": logical}],
                        "partialFingerprints": {"apexFingerprint/v1": f["id"]},
                        "properties": props})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "APEX", "version": str(scan.get("tool_version")), "informationUri": "https://example.invalid/apex", "rules": rules}},
                     "results": results, "properties": {"scanId": scan.get("id"), "target": scan.get("target"), "notice": NOTICE}}]}
    return json.dumps(doc, indent=2, default=str)


def render(scan: dict, fmt: str, template: str = "technical", finding_id: str | None = None,
           comparison: dict | None = None, filters: dict | None = None,
           include_evidence: bool = True, sections: list[str] | None = None,
           branding: dict | None = None) -> tuple[Any, str]:
    """Return (content, media_type)."""
    if fmt == "json":
        return to_json(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "application/json"
    if fmt in ("md", "markdown"):
        return to_markdown(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "text/markdown"
    if fmt == "html":
        return to_html(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "text/html"
    if fmt == "csv":
        return to_csv(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "text/csv"
    if fmt == "docx":
        from .docx import to_docx
        return to_docx(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    if fmt == "sarif":
        return to_sarif(scan), "application/sarif+json"
    if fmt == "pdf":
        from .pdf import to_pdf
        return to_pdf(scan, template, finding_id, comparison, filters, include_evidence, sections, branding), "application/pdf"
    raise ValueError(f"unknown format {fmt}")
