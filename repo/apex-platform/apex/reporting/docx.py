"""Optional DOCX export generated from the validated report model.

The document uses real headings, tables, severity labels and monospaced source
locations.  It is never a screenshot and never adds technical evidence.
"""
from __future__ import annotations

from . import model
from .render import build


def _shade(cell, hex_fill: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def _code_paragraph(doc, text: str):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.font.name = "Consolas"
    run.font.size = None
    return p


def _table(doc, headers: list[str], rows: list[list], widths: list[float] | None = None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    if widths:
        from docx.shared import Inches
        t.autofit = False
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = str(h)
        for r in c.paragraphs[0].runs:
            r.bold = True
        _shade(c, "E8EEF6")
    for row in rows:
        cells = t.add_row().cells
        for i, value in enumerate(row[:len(headers)]):
            cells[i].text = "" if value is None else str(value)
    if widths:
        for i, width in enumerate(widths[:len(headers)]):
            t.columns[i].width = Inches(width)
        for row in t.rows:
            for i, width in enumerate(widths[:len(headers)]):
                row.cells[i].width = Inches(width)
    return t


def to_docx(scan: dict, template: str = "technical", finding_id: str | None = None,
            comparison: dict | None = None, filters: dict | None = None,
            include_evidence: bool = True, sections: list[str] | None = None,
            branding: dict | None = None) -> bytes:
    try:
        from docx import Document
    except ImportError as e:  # pragma: no cover - optional dependency
        raise RuntimeError("DOCX export requires the optional 'python-docx' package") from e

    r = build(scan, template, finding_id, comparison, filters, include_evidence, sections, branding)
    selected = {x.get("id") for x in r.get("sections") or [] if x.get("included")}
    on = selected.__contains__
    brand = r.get("branding") or {}
    doc = Document()
    doc.core_properties.title = f"APEX {r['template_name']} report {r['scan'].get('id')}"
    doc.core_properties.author = "APEX"
    doc.core_properties.subject = str(r["scan"].get("target"))
    if brand.get("organization"):
        doc.add_heading(brand["organization"], level=0)
    doc.add_heading(f"APEX {r['template_name']} Report", level=0)
    if brand.get("project"):
        doc.add_paragraph(f"Project: {brand['project']}")
    if brand.get("classification"):
        doc.add_paragraph(f"Classification: {brand['classification']}")
    s = r["scan"]
    doc.add_paragraph(f"Target: {s.get('target')} | Profile: {s.get('profile')} | Status: {s.get('status')}")
    doc.add_paragraph(f"Scan: {s.get('id')} | Scan tool: {r.get('tool_version')} | Generated: {r.get('generated_at')}")
    doc.add_paragraph(r["notice"])
    if r.get("domain_scope", {}).get("domains"):
        doc.add_paragraph(r["domain_scope"]["statement"])

    if on("summary"):
        doc.add_heading("Assessment summary", level=1)
        sm = r["summary"]
        doc.add_paragraph(f"Total findings: {sm.get('total', 0)}. Included in this template: "
                          f"{r['selection']['included_findings']} of {r['selection']['total_scan_findings']}.")
        rows = [[k, (sm.get("by_state") or {}).get(k, 0), k2, (sm.get("by_severity") or {}).get(k2, 0)]
                for k, k2 in zip(["CONFIRMED", "POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE", "RESEARCH_VALIDATED"],
                                 ["critical", "high", "medium", "low", "info"])]
        _table(doc, ["State", "Count", "Severity", "Count"], rows, widths=[2.4, 0.9, 1.8, 0.9])
        doc.add_paragraph(f"Report quality: {'passed' if r['quality']['passed'] else 'needs attention'} "
                          f"({r['quality']['errors']} errors, {r['quality']['warnings']} warnings).")

    if on("scope"):
        doc.add_heading("Scope and authorization", level=1)
        sc = r.get("scope") or {}
        auth = sc.get("authorization") or {}
        doc.add_paragraph(f"Allowed domains: {sc.get('allow_domains')}; allowed CIDRs: {sc.get('allow_cidrs')}; "
                          f"mode: {sc.get('mode')}; authorized by: {auth.get('authorized_by')}; reference: {auth.get('reference')}.")

    if on("narrative"):
        doc.add_heading("Evidence-based assessment narrative", level=1)
        doc.add_paragraph("Deterministic and derived from persisted scan records. Inferences require human review "
                          "and do not change finding state.")
        for item in (r.get("narrative") or {}).get("items") or []:
            tag = "Inference" if item.get("classification") == "inference" else (
                "Limitation" if item.get("classification") == "limitation" else "Observation")
            p = doc.add_paragraph(style="List Bullet")
            p.add_run(f"{tag}: ").bold = True
            p.add_run(f"{item.get('statement')} (basis: {item.get('evidence_basis')}).")
            if item.get("human_review_required"):
                p.add_run(" Human review required.").italic = True

    if on("findings"):
        doc.add_heading("Vulnerability findings", level=1)
        if not r["findings"]:
            doc.add_paragraph("No findings were produced by the executed tests. This is not a statement that the target is secure.")
        for f in r["findings"]:
            d = f.get("report") or {}
            det = d.get("detection") or {}
            ver = d.get("verification") or {}
            aff = d.get("affected_component") or {}
            doc.add_heading(f"[{f.get('state')}] {f.get('title')}", level=2)
            doc.add_paragraph(f"ID {f.get('id')} | Rule {f.get('rule_id')} | Severity {f.get('severity')} | "
                              f"Confidence {f.get('confidence')} | Asset {f.get('asset')}")
            _table(doc, ["Attribute", "Value"], [
                ["State", f.get("state")], ["Severity", f.get("severity")], ["Confidence", f.get("confidence")],
                ["Observation", f.get("observation")], ["Verification", ver.get("status")],
                ["Method", f.get("verification_method") or model.NOT_VERIFIED],
                ["Detection module", det.get("module")], ["Assessment mode", det.get("assessment_mode")],
                ["CWE", ", ".join(f.get("cwe") or []) or "-"], ["CVE", ", ".join(f.get("cve") or []) or "-"],
                ["Remediation", f.get("remediation") or model.NOT_RECORDED],
            ])
            if on("dossiers"):
                doc.add_heading("Affected component", level=3)
                _table(doc, ["Field", "Recorded value"], [
                    ["URL", aff.get("url")], ["Endpoint", aff.get("endpoint")], ["HTTP method", aff.get("http_method")],
                    ["Parameter", aff.get("parameter")], ["File", aff.get("file")], ["Line", aff.get("line")],
                    ["Function", aff.get("function_name")], ["Plugin", aff.get("plugin_name")],
                    ["Component version", aff.get("component_version")],
                    ["Software version", aff.get("affected_software_version")],
                ])
                src = f.get("source") if isinstance(f.get("source"), dict) else {}
                if model.has_source_context(src):
                    doc.add_heading("Source-code context", level=3)
                    _code_paragraph(doc, f"{src.get('file') or model.NOT_RECORDED}:{src.get('line') or '?'} "
                                         f"in {src.get('qualified_function') or src.get('function') or 'unknown function'}")
                    doc.add_paragraph(f"Category: {src.get('category') or model.NOT_RECORDED}; parser: "
                                      f"{src.get('parser') or model.NOT_RECORDED}; provenance: {src.get('provenance') or model.NOT_RECORDED}")
                doc.add_heading("Verification and reproduction", level=3)
                rep = d.get("reproduction") or {}
                doc.add_paragraph(f"Status: {ver.get('status')}; reproduction: {ver.get('reproduction_status')}; "
                                  f"independent evidence: {ver.get('independent_evidence')}. "
                                  f"Safe procedure: {rep.get('safe_reproduction_procedure')}. "
                                  f"Outcome: {rep.get('outcome')}. Raw evidence is not modified.")
                doc.add_heading("Root cause and remediation", level=3)
                rc = d.get("root_cause") or {}
                rem = d.get("remediation") or {}
                doc.add_paragraph(f"Root-cause status: {rc.get('status')}. {rc.get('assessment')}")
                doc.add_paragraph(f"Remediation: {rem.get('summary') or f.get('remediation') or model.NOT_RECORDED}")
            if include_evidence and on("evidence"):
                doc.add_heading("Evidence", level=3)
                if f.get("evidence"):
                    _table(doc, ["Kind", "Summary", "Source", "SHA-256"],
                           [[e.get("kind"), e.get("summary"), e.get("source"), str(e.get("sha256"))[:16]] for e in f["evidence"]])
                else:
                    doc.add_paragraph("No evidence recorded for this finding.")

    if on("technologies") and r.get("technologies"):
        doc.add_heading("Technology inventory", level=1)
        _table(doc, ["Product", "Version", "Status", "Confidence"],
               [[t.get("product"), t.get("version"), t.get("version_status"), t.get("confidence")] for t in r["technologies"]])

    if on("coverage"):
        doc.add_heading("Coverage", level=1)
        doc.add_paragraph(str((r.get("coverage") or {}).get("note") or ""))
        rows = [[k, d.get("registered"), d.get("implemented"), d.get("executed"), d.get("not_run"), f"{d.get('coverage_pct')}%"]
                for k, d in sorted(((r.get("coverage") or {}).get("domains") or {}).items())]
        _table(doc, ["Domain", "Registered", "Implemented", "Executed", "Not run", "Coverage"], rows)

    if r.get("comparison") and on("comparison"):
        c = r["comparison"]
        doc.add_heading("Historical comparison", level=1)
        doc.add_paragraph(f"Baseline {c['baseline'].get('id')} to current {c['current'].get('id')}. "
                          f"New {c['findings']['counts']['new']}, changed {c['findings']['counts']['changed']}, "
                          f"not observed {c['findings']['counts']['not_observed']}, resolved 0. "
                          f"{c['findings']['resolution_policy']}")

    if on("limitations"):
        doc.add_heading("Limitations", level=1)
        for x in r["limitations"]:
            doc.add_paragraph(str(x), style="List Bullet")
    if on("quality"):
        doc.add_heading("Report quality", level=1)
        doc.add_paragraph(f"Passed: {r['quality']['passed']}; errors {r['quality']['errors']}; warnings {r['quality']['warnings']}.")
        if r["quality"]["issues"]:
            _table(doc, ["Severity", "Code", "Message", "Finding"],
                   [[i.get("severity"), i.get("code"), i.get("message"), i.get("finding_id")] for i in r["quality"]["issues"][:50]])
    if brand.get("footer"):
        doc.add_paragraph(brand["footer"])
    out = __import__("io").BytesIO()
    doc.save(out)
    return out.getvalue()
