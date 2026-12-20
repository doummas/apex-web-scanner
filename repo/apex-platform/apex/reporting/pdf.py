"""PDF export generated from the same validated report model as JSON/HTML.

This is not a screenshot of the dashboard.  Optional dependency: reportlab.
"""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from . import model
from .render import build


def _register_fonts() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    try:
        pdfmetrics.registerFont(TTFont("ApexSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
        pdfmetrics.registerFont(TTFont("ApexSans-Bold", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"))
        return "ApexSans", "ApexSans-Bold"
    except Exception:
        return "Helvetica", "Helvetica-Bold"


def _p(text, style):
    from reportlab.platypus import Paragraph
    return Paragraph(escape(str(text if text is not None else model.NOT_RECORDED)).replace("\n", "<br/>"), style)


def to_pdf(scan: dict, template: str = "technical", finding_id: str | None = None,
           comparison: dict | None = None, filters: dict | None = None,
           include_evidence: bool = True, sections: list[str] | None = None,
           branding: dict | None = None) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (PageBreak, SimpleDocTemplate, Spacer, Table, TableStyle)
    except ImportError as e:  # pragma: no cover - dependency may be absent
        raise RuntimeError("PDF export requires the optional 'reportlab' package") from e

    r = build(scan, template, finding_id, comparison, filters, include_evidence, sections, branding)
    font, bold = _register_fonts()
    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle("ApexTitle", parent=base["Title"], fontName=bold, fontSize=24, leading=29, textColor=colors.HexColor("#0b1f3a"), alignment=TA_LEFT, spaceAfter=8),
        "h1": ParagraphStyle("ApexH1", parent=base["Heading1"], fontName=bold, fontSize=16, leading=20, textColor=colors.HexColor("#174ea6"), spaceBefore=12, spaceAfter=7),
        "h2": ParagraphStyle("ApexH2", parent=base["Heading2"], fontName=bold, fontSize=12, leading=15, textColor=colors.HexColor("#17202a"), spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("ApexBody", parent=base["BodyText"], fontName=font, fontSize=8.7, leading=12, spaceAfter=4, allowWidows=0, allowOrphans=0),
        "small": ParagraphStyle("ApexSmall", parent=base["BodyText"], fontName=font, fontSize=7.5, leading=10, textColor=colors.HexColor("#5c6b7a")),
        "cell": ParagraphStyle("ApexCell", parent=base["BodyText"], fontName=font, fontSize=7.4, leading=9.5),
        "cellb": ParagraphStyle("ApexCellB", parent=base["BodyText"], fontName=bold, fontSize=7.4, leading=9.5),
    }
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"APEX {r['template_name']} report {r['scan'].get('id')}",
                            author="APEX", subject=str(r["scan"].get("target")))
    story = []
    selected_sections = {x.get("id") for x in r.get("sections") or [] if x.get("included")}
    def on(sid): return sid in selected_sections
    brand = r.get("branding") or {}
    if brand.get("organization"):
        story += [_p(brand["organization"], styles["h1"])]
    if brand.get("project"):
        story += [_p(f"Project: {brand['project']}", styles["body"])]
    if brand.get("classification"):
        story += [_p(f"Classification: {brand['classification']}", styles["small"])]
    story += [_p(f"APEX {r['template_name']} Report", styles["title"]),
              _p(f"Target: {r['scan'].get('target')} · Profile: {r['scan'].get('profile')} · Status: {r['scan'].get('status')}", styles["body"]),
              _p(f"Scan: {r['scan'].get('id')} · Scan tool: {r['tool_version']} · Generated: {r['generated_at']}", styles["small"]),
              Spacer(1, 7), _p(r["notice"], styles["body"]), Spacer(1, 8)]

    sm = r["summary"]
    summary_rows = [[_p("State", styles["cellb"]), _p("Count", styles["cellb"]), _p("Severity", styles["cellb"]), _p("Count", styles["cellb"])]]
    for i, state in enumerate(["CONFIRMED", "POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE", "RESEARCH_VALIDATED"]):
        sev = ["critical", "high", "medium", "low", "info"][i]
        summary_rows.append([_p(state, styles["cell"]), _p(sm.get("by_state", {}).get(state, 0), styles["cell"]),
                             _p(sev, styles["cell"]), _p(sm.get("by_severity", {}).get(sev, 0), styles["cell"])])
    if on("summary"):
      story += [_p("Assessment summary", styles["h1"]),
              _p(f"Total findings: {sm.get('total', 0)}. Included in this template: {r['selection']['included_findings']} of {r['selection']['total_scan_findings']}.", styles["body"]),
              _table(summary_rows, Table, TableStyle, colors), Spacer(1, 4),
              _p(f"Report quality: {'passed' if r['quality']['passed'] else 'needs attention'} ({r['quality']['errors']} errors, {r['quality']['warnings']} warnings).", styles["small"])]

    sc = r.get("scope") or {}
    if on("scope"):
      story += [_p("Scope and authorization", styles["h1"])]
      story += [_p(f"Allowed domains: {sc.get('allow_domains')}; allowed CIDRs: {sc.get('allow_cidrs')}; mode: {sc.get('mode')}; "
                 f"authorized by: {(sc.get('authorization') or {}).get('authorized_by')}; reference: {(sc.get('authorization') or {}).get('reference')}.", styles["body"])]

    if r.get("domain_scope", {}).get("domains"):
        story += [_p(r["domain_scope"]["statement"], styles["body"])]
    if on("narrative"):
        story += [_p("Evidence-based assessment narrative", styles["h1"]),
                  _p("Deterministic and derived from persisted scan records. Inferences require human review and do not change finding state.", styles["small"])]
        for item in (r.get("narrative") or {}).get("items") or []:
            tag = "Inference" if item.get("classification") == "inference" else ("Limitation" if item.get("classification") == "limitation" else "Observation")
            story += [_p(f"{tag}: {item.get('statement')} (basis: {item.get('evidence_basis')})", styles["body"])]

    if r.get("comparison") and on("comparison"):
        c = r["comparison"]
        story += [_p("Historical comparison", styles["h1"]),
                  _p(f"Baseline {c['baseline'].get('id')} to current {c['current'].get('id')}. "
                     f"New {c['findings']['counts']['new']}, changed {c['findings']['counts']['changed']}, "
                     f"not observed {c['findings']['counts']['not_observed']}, resolved 0. {c['findings']['resolution_policy']}", styles["body"])]

    if on("findings"):
        story += [_p("Findings", styles["h1"])]
        if not r["findings"]:
            story += [_p("No findings were produced by the executed tests. This is not a statement that the target is secure.", styles["body"])]
    for f in (r["findings"] if on("findings") else []):
        d = f.get("report") or {}
        det, ver, risk, rep, rem, rc, intel = (d.get(k) or {} for k in
                                               ("detection", "verification", "impact", "reproduction",
                                                "remediation", "root_cause", "intelligence"))
        aff = d.get("affected_component") or {}
        ident = d.get("identification") or {}
        src = f.get("source") if isinstance(f.get("source"), dict) else {}
        story += [_p(f"[{f.get('state')}] {f.get('title')}", styles["h2"]),
                  _p(f"ID {f.get('id')} · Rule {f.get('rule_id')} · Severity {f.get('severity')} · Confidence {f.get('confidence')} · "
                     f"Asset {f.get('asset')} · Component {f.get('component')}", styles["small"]),
                  _p(f"First seen: {ident.get('first_seen')} · Last observed: {ident.get('last_observed')}", styles["small"]),
                  _p(f"Observation: {f.get('observation')}", styles["body"]),
                  _p(f"Verification: {ver.get('status')} (reproduction: {ver.get('reproduction_status')}); "
                     f"method: {f.get('verification_method') or model.NOT_VERIFIED}; independent evidence: {ver.get('independent_evidence')}.", styles["body"]),
                  _p(f"Affected component: domain {aff.get('target_domain')}; URL {aff.get('url')}; endpoint {aff.get('endpoint')}; "
                     f"method {aff.get('http_method')}; parameter {aff.get('parameter')}; file {aff.get('file')}; line {aff.get('line')}; "
                     f"function {aff.get('function_name')}; plugin {aff.get('plugin_name')}; theme {aff.get('theme_name')}; "
                     f"component version {aff.get('component_version')}; software version {aff.get('affected_software_version')}.", styles["body"]),
                  *([_p(f"Source-code context: file {src.get('file') or model.NOT_RECORDED}; line {src.get('line') or model.NOT_RECORDED}; "
                        f"column {src.get('column') or model.NOT_RECORDED}; function {src.get('qualified_function') or src.get('function') or model.NOT_RECORDED}; "
                        f"category {src.get('category') or model.NOT_RECORDED}; parser {src.get('parser') or model.NOT_RECORDED}; "
                        f"provenance {src.get('provenance') or model.NOT_RECORDED}. "
                        f"Call chain: {'; '.join((str(c.get('caller') or '?') + ' -> ' + str(c.get('callee') or '?')) for c in (src.get('call_chain') or [])) or model.NOT_RECORDED}. "
                        f"Data flow: {'; '.join((str(x.get('source') or '?') + ' -> ' + str(x.get('sink') or '?')) for x in (src.get('data_flow') or [])) or model.NOT_RECORDED}.",
                        styles["small"])] if model.has_source_context(src) else []),
                  _p(f"Detection: module {det.get('module')}; method {det.get('detection_method')}; execution {det.get('execution_status')} at {det.get('executed_at')}; "
                     f"evidence source {det.get('evidence_source')}; rationale {str(det.get('detection_rationale') or '').rstrip('.')}.", styles["body"]),
                  _p(f"Reproduction: environment {rep.get('test_environment')}; target component {rep.get('target_component')}; "
                     f"preconditions {rep.get('preconditions')}; authorization {rep.get('required_authorization')}. "
                     f"Safe procedure: {rep.get('safe_reproduction_procedure')} Expected secure behavior: {rep.get('expected_secure_behavior')}. "
                     f"Actual observed behavior: {rep.get('actual_observed_behavior')}. Outcome: {rep.get('outcome')}. "
                     f"Limitations: {rep.get('reproducibility_limitations')}. Additional evidence required: {rep.get('additional_evidence_required')}.", styles["body"]),
                  _p(f"Root cause ({rc.get('status')}): {rc.get('assessment')} {rc.get('note')}", styles["body"]),
                  _p(f"Risk: severity {risk.get('severity')}. Severity rationale: {risk.get('severity_rationale')}. "
                     f"Exploitation: {risk.get('exploitation_status')}; business risk: {risk.get('business_risk')}; "
                     f"CVSS: {risk.get('cvss')} (version {risk.get('cvss_version')}); vector: {risk.get('cvss_vector')}.", styles["body"]),
                  _p(f"Risk factors: attack prerequisites {risk.get('attack_prerequisites')}; authentication {risk.get('authentication_requirements')}; "
                     f"user interaction {risk.get('user_interaction_requirements')}; scope {risk.get('scope_considerations')}; "
                     f"asset importance {risk.get('affected_asset_importance')}; EPSS {risk.get('epss')}; CISA KEV {risk.get('cisa_kev')}. "
                     f"CVSS note: {risk.get('cvss_note')}", styles["body"]),
                  _p(f"Remediation: immediate mitigation {rem.get('immediate_mitigation')}; permanent fix {rem.get('permanent_fix')}; "
                     f"fixed version {rem.get('fixed_version')}; vendor advisory {rem.get('vendor_advisory')}; "
                     f"verification {rem.get('verification')}; regression prevention {rem.get('regression_prevention')}.", styles["body"]),
                  _p(f"CVE: {', '.join(intel.get('cve') or []) or 'None recorded'}. {intel.get('cve_note')}", styles["small"])]
        if include_evidence:
            for ev in d.get("evidence") or []:
                story += [_p(f"Evidence {ev.get('kind')}: {ev.get('summary')} — source {ev.get('source')} — collected {ev.get('collected_at')} — "
                             f"SHA-256 {ev.get('sha256')}", styles["small"])]
                if ev.get("detail") and ev["detail"] != model.NOT_RECORDED:
                    story += [_p(f"Sealed detail: {ev.get('detail')}", styles["small"])]
        else:
            story += [_p("Evidence display disabled for this report view.", styles["small"])]
        story += [_p(f"Discovery provenance complete: {'yes' if d.get('discovery_complete') else 'no'}.", styles["small"]), Spacer(1, 5)]


    app = r.get("application_inventory") if on("application") else None
    if app:
        sm = app.get("summary") or {}
        story += [_p("Application intelligence", styles["h1"]),
                  _p("Generated only from persisted observations. Research hypotheses are not findings. "
                     f"Pages discovered {sm.get('pages_discovered', 0)}, observed {sm.get('pages_observed', 0)}, not visited {sm.get('pages_not_visited', 0)}, blocked {sm.get('pages_blocked', 0)}, "
                     f"failed {sm.get('pages_failed', 0)}; endpoints {sm.get('endpoints', 0)}; controls {sm.get('controls', 0)}; "
                     f"research hypotheses {sm.get('hypotheses', 0)}; assumption-ledger entries {sm.get('assumptions', 0)}.", styles["body"])]
        if template != "executive":
            rows = [[_p("Path", styles["cellb"]), _p("State", styles["cellb"]), _p("Title", styles["cellb"]), _p("Source", styles["cellb"])]]
            for x in sorted(app.get("pages") or [], key=lambda y: y.get("path") or "")[:80]:
                rows.append([_p(x.get("path") or "/", styles["cell"]), _p(x.get("state"), styles["cell"]),
                             _p(x.get("title") or "-", styles["cell"]), _p(x.get("discovery_source") or "unknown", styles["cell"])])
            story += [_p("Website sitemap", styles["h2"]), _table(rows, Table, TableStyle, colors)]
            crows = [[_p("Control", styles["cellb"]), _p("Result", styles["cellb"]), _p("Tested", styles["cellb"]), _p("Notes", styles["cellb"])]]
            for c in app.get("controls") or []:
                crows.append([_p(c.get("name"), styles["cell"]), _p(c.get("result"), styles["cell"]),
                              _p("yes" if c.get("tested") else "no", styles["cell"]), _p(c.get("notes") or "-", styles["cell"])])
            story += [_p("Security-control coverage", styles["h2"]), _table(crows, Table, TableStyle, colors)]
            story += [_p("Research hypotheses (unverified; not findings)", styles["h2"])]
            if not app.get("hypotheses"):
                story += [_p("No research hypotheses were generated. This does not mean the corresponding controls are effective.", styles["body"])]
            for h in (app.get("hypotheses") or [])[:40]:
                story += [_p(f"{h.get('id')} — {h.get('title')}", styles["h2"]),
                          _p(f"Status {h.get('status')}; confidence {h.get('confidence')}; asset {h.get('asset')}; CWE {', '.join(h.get('cwe') or []) or '-'}. "
                             f"Observed: {h.get('observed')} Expected control: {h.get('expected_control')} Unknown: {h.get('unknown')} "
                             f"Verification: {h.get('verification')}", styles["body"])]
            arows = [[_p("Identity", styles["cellb"]), _p("Resource", styles["cellb"]), _p("Expected", styles["cellb"]),
                      _p("Status", styles["cellb"]), _p("Conclusion", styles["cellb"])]]
            for x in app.get("authorization_matrix") or []:
                arows.append([_p(x.get("identity"), styles["cell"]), _p(x.get("resource"), styles["cell"]),
                              _p(x.get("expected"), styles["cell"]), _p(x.get("observed_status"), styles["cell"]),
                              _p(x.get("conclusion"), styles["cell"])])
            story += [_p("Authorization matrix", styles["h2"])]
            if len(arows) == 1:
                story += [_p("No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.", styles["body"])]
            else:
                story += [_table(arows, Table, TableStyle, colors)]
            lrows = [[_p("ID", styles["cellb"]), _p("Assumption", styles["cellb"]), _p("Basis", styles["cellb"]),
                      _p("Impact", styles["cellb"]), _p("Status", styles["cellb"])]]
            for a in (app.get("assumption_ledger") or [])[:60]:
                lrows.append([_p(a.get("id"), styles["cell"]), _p(a.get("assumption"), styles["cell"]),
                              _p(a.get("basis"), styles["cell"]), _p(a.get("impact"), styles["cell"]), _p(a.get("status"), styles["cell"])])
            story += [_p("Security assumption ledger", styles["h2"]), _table(lrows, Table, TableStyle, colors)]
            plan = app.get("plan") or {}
            if plan:
                story += [_p("Scan plan rationale", styles["h2"]),
                          _p(f"Registered {plan.get('summary', {}).get('registered')}; selected {plan.get('summary', {}).get('selected')}; "
                             f"decisions {plan.get('summary', {}).get('decisions')}. {plan.get('execution_note')} {plan.get('safety_note')}", styles["body"])]
            story += [_p("Diagram exports (Mermaid and SVG) are available from the application export API. The PDF contains tables, not a dashboard screenshot.", styles["small"])]
    else:
        story += [_p("Application intelligence", styles["h1"]),
                  _p("Not recorded for this scan. This is not evidence that the application has no pages or endpoints.", styles["body"])]

    si = r.get("source_intelligence")
    if on("source"):
      story += [_p("Source code intelligence", styles["h1"])]
    if not on("source"):
        pass
    elif not si:
        story += [_p("Not recorded for this scan. This is not evidence that the target has no source code or that its code is secure.", styles["body"])]
    else:
        sm = si.get("summary") or {}
        story += [_p(f"Projects {sm.get('projects', 0)}; files {sm.get('files', 0)}; lines {sm.get('lines', 0)}; languages {sm.get('languages', 0)}; "
                     f"frameworks {sm.get('frameworks', 0)}; dependencies {sm.get('dependencies', 0)}; symbols {sm.get('symbols', 0)}; calls {sm.get('calls', 0)}; "
                     f"data-flow paths {sm.get('flows', 0)}; observations {sm.get('defects', 0)}; source findings {sm.get('findings', 0)}.", styles["body"])]
        for p in (si.get("projects") or [])[:30]:
            ps = p.get("summary") or {}
            inc = p.get("incremental") or {}
            story += [_p(f"Project {p.get('root_label') or p.get('project_key')}", styles["h2"]),
                      _p(f"Schema {p.get('schema')}; complete {'yes' if p.get('complete') else 'no'}; snapshot analysis {inc.get('mode')}. "
                         f"{ps.get('files', 0)} files, {ps.get('lines', 0)} lines, {ps.get('defects', 0)} observations, {ps.get('findings', 0)} source findings. "
                         f"{inc.get('note') or 'Not recorded'}", styles["body"])]
            if template != "executive":
                lr = [[_p("Language", styles["cellb"]), _p("Files", styles["cellb"]), _p("Lines", styles["cellb"]), _p("Deep analysis", styles["cellb"])]]
                for x in p.get("languages") or []:
                    lr.append([_p(x.get("language"), styles["cell"]), _p(x.get("files"), styles["cell"]), _p(x.get("lines"), styles["cell"]), _p(x.get("deep_analysis"), styles["cell"])])
                story += [_p("Language and framework inventory", styles["h2"]), _table(lr, Table, TableStyle, colors)]
                fr = [[_p("Framework", styles["cellb"]), _p("Evidence", styles["cellb"])]]
                for x in p.get("frameworks") or []:
                    fr.append([_p(x.get("name"), styles["cell"]), _p(", ".join(x.get("evidence") or []) or x.get("provenance") or "recorded", styles["cell"])])
                story += [_table(fr, Table, TableStyle, colors)]
                dr = [[_p("Rule", styles["cellb"]), _p("Category", styles["cellb"]), _p("Location", styles["cellb"]), _p("Title", styles["cellb"])]]
                for d in p.get("defects") or []:
                    dr.append([_p(d.get("rule_id"), styles["cell"]), _p(d.get("category"), styles["cell"]), _p(f"{d.get('file')}:{d.get('line')}", styles["cell"]), _p(d.get("title"), styles["cell"])])
                story += [_p("Programming and security observations", styles["h2"]), _table(dr, Table, TableStyle, colors)]
                frows = [[_p("Finding", styles["cellb"]), _p("State", styles["cellb"]), _p("Rule", styles["cellb"]), _p("Location", styles["cellb"]), _p("Root cause", styles["cellb"])]]
                for x in p.get("findings") or []:
                    frows.append([_p(x.get("id"), styles["cell"]), _p(x.get("state"), styles["cell"]), _p(x.get("rule_id"), styles["cell"]), _p(f"{x.get('file')}:{x.get('line')}", styles["cell"]), _p(x.get("root_cause_key") or "-", styles["cell"])])
                story += [_p("Source findings", styles["h2"]), _table(frows, Table, TableStyle, colors)]
                story += [_p("Bug genealogy", styles["h2"])]
                if not p.get("genealogy"):
                    story += [_p("No multi-location root-cause groups recorded.", styles["body"])]
                for g in p.get("genealogy") or []:
                    story += [_p(f"{g.get('root_cause_key')}: {g.get('summary')} {g.get('caveat')}", styles["body"])]
                cg = p.get("call_graph") or {}
                df = p.get("data_flow") or {}
                story += [_p(f"Call graph: {len(cg.get('nodes') or [])} nodes and {len(cg.get('edges') or [])} edges. Data-flow graph: {len(df.get('flows') or [])} recorded paths.", styles["body"]),
                          _p("Fix verification: source findings retain their ordinary APEX verification states. Static analysis does not establish that a fix is present or effective; absence in a later snapshot is not resolution.", styles["small"])]
            story += [_p("Source-analysis limitations: " + "; ".join(str(x) for x in p.get("limitations") or []), styles["small"])]

    if template not in ("executive", "coverage") and on("coverage"):
        c = r.get("coverage") or {}
        rows = [[_p("Domain", styles["cellb"]), _p("Registered", styles["cellb"]), _p("Implemented", styles["cellb"]),
                 _p("Executed", styles["cellb"]), _p("Not run", styles["cellb"]), _p("Coverage", styles["cellb"])]]
        for k, d in sorted((c.get("domains") or {}).items()):
            rows.append([_p(k, styles["cell"]), _p(d.get("registered"), styles["cell"]), _p(d.get("implemented"), styles["cell"]),
                         _p(d.get("executed"), styles["cell"]), _p(d.get("not_run"), styles["cell"]), _p(f"{d.get('coverage_pct')}%", styles["cell"])])
        story += [_p("Coverage", styles["h1"]), _p(c.get("note", ""), styles["small"]), _table(rows, Table, TableStyle, colors)]

    if on("limitations"):
        story += [_p("Limitations", styles["h1"])] + [_p(f"• {x}", styles["body"]) for x in r["limitations"]]
    if on("quality") and r["quality"]["issues"]:
        story += [_p("Report quality issues", styles["h1"])] + [_p(f"{i['severity'].upper()} {i['code']}: {i['message']} ({i.get('finding_id') or 'report'})", styles["small"])
                                                              for i in r["quality"]["issues"][:50]]

    def footer(canv, doc_):
        canv.saveState()
        canv.setFont(font, 7)
        canv.setFillColor(colors.HexColor("#6b7280"))
        canv.drawString(16 * mm, 10 * mm, (str(brand.get("footer") or "") + " · " if brand.get("footer") else "") + f"APEX · scan {r['scan'].get('id')} · {r['template_name']}")
        canv.drawRightString(A4[0] - 16 * mm, 10 * mm, f"Page {doc_.page}")
        canv.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()


def _table(rows, Table, TableStyle, colors):
    t = Table(rows, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#dbe2ea")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef3f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t
