"""Focused tests for the reporting-engine upgrade."""
from __future__ import annotations

import json
import time

import pytest

from apex.reporting import render, build, compare_scans, validate_report
from apex.reporting.model import build_timeline, filter_timeline, TEMPLATES


def _evidence(i: int = 1) -> dict:
    return {
        "id": f"EV{i}", "kind": "http_exchange", "summary": f"GET /item?id={i} returned 200",
        "detail": "HTTP 200 application/json", "source": f"https://example.test/item?id={i}",
        "independent_key": f"probe:{i}", "sha256": "a" * 64, "collected_at": 1700000000 + i,
    }


def _finding(i: int = 1, state: str = "CONFIRMED", severity: str = "high", **kw) -> dict:
    base = {
        "id": f"APX-TEST{i}", "rule_id": "WEB-SQLI-001", "title": "SQL injection indicator",
        "asset": "https://example.test", "component": "/item?id=1", "category": "injection",
        "cwe": ["CWE-89"], "cve": [], "observation": "Database error signature followed a single quote.",
        "test_conditions": "Send a quoted parameter and compare responses.",
        "evidence": [_evidence(1), _evidence(2)], "verification_method": "two independent observations agree",
        "state": state, "confidence": "high", "severity": severity,
        "remediation": "Use a parameterized query for this endpoint.",
        "references": [], "limitations": "No data extraction was attempted.", "domain": "web",
        "tags": [], "explanation": f"{state}: verification criteria met. Independent evidence items: 2.",
        "first_seen": 1700000001,
    }
    base.update(kw)
    return base


def _scan(findings: list[dict] | None = None) -> dict:
    fs = findings if findings is not None else [_finding(), _finding(2, "POTENTIAL", "medium")]
    return {
        "id": "scan-1", "target": "https://example.test", "profile": "web", "status": "completed",
        "started_at": 1700000000, "finished_at": 1700000060, "tool_version": "0.6.0",
        "scope": {"mode": "SAFE_ACTIVE", "allow_domains": ["example.test"], "allow_cidrs": [],
                  "authorization": {"authorized_by": "Test Owner", "reference": "T-1"}},
        "config": {}, "coverage": {"domains": {"web": {"registered": 3, "implemented": 3, "executed": 3,
                                                        "not_applicable": 0, "not_run": 0, "coverage_pct": 100.0}},
                                   "totals": {"executed": 3}},
        "modules": [{"module": "web", "status": "done", "detail": "", "started_at": 1700000001, "finished_at": 1700000050}],
        "test_runs": [{"test_id": "WEB-SQLI-001", "status": "executed", "detail": "", "findings": 2, "at": 1700000002}],
        "verifications": [{"finding_id": "APX-TEST1", "from_state": "CONFIRMED", "to_state": "CONFIRMED",
                           "reason": "verification criteria met", "at": 1700000003}],
        "graph": {"nodes": [{"id": "n1", "asset_type": "host", "key": "https://example.test",
                             "discovery_source": "scope", "confidence": "high", "first_seen": 1700000000}], "edges": []},
        "wordpress": [], "state": {"tech": [], "endpoints": []}, "findings": fs,
        "module_errors": {},
    }


def test_full_model_uses_actual_records_and_labels_provenance():
    r = build(_scan())
    assert r["schema"] == "apex-report/1" and r["report_version"] == "3.0"
    f = r["findings"][0]["report"]
    assert f["detection"]["execution_status"] == "executed"
    assert f["detection"]["rule_id"] == "WEB-SQLI-001"
    assert f["verification"]["attempts_recorded"] == 1
    assert f["root_cause"]["status"] == "INFERRED"
    assert f["discovery_complete"] is True
    assert f["provenance"]["observation"] == "OBSERVED"
    assert f["remediation"]["permanent_fix"]
    assert f["impact"]["exploitation_status"] == "Not tested"


def test_missing_data_is_not_invented():
    scan = _scan([_finding(3, "POTENTIAL", "low", evidence=[], cwe=[], cve=[], verification_method="",
                           remediation="", test_conditions="", observation="Observed header.")])
    scan["test_runs"] = []
    scan["graph"] = {"nodes": [], "edges": []}
    r = build(scan)
    f = r["findings"][0]["report"]
    assert f["discovery_complete"] is False
    assert any("provenance is incomplete" in s["detail"] for s in f["discovery"])
    assert f["remediation"]["permanent_fix"] == "Not recorded"
    assert f["impact"]["cvss"] == "Not recorded"
    assert f["verification"]["verification_method"] == "Not verified"


def test_quality_checks_invalid_cve_and_duplicate():
    bad = _finding(4, cve=["CVE-20-1"])
    scan = _scan([bad, bad])
    r = build(scan)
    codes = {i["code"] for i in r["quality"]["issues"]}
    assert "invalid_cve" in codes and "duplicate_id" in codes
    assert r["quality"]["passed"] is False


def test_templates_and_individual_finding_selection():
    scan = _scan()
    for template in TEMPLATES:
        fid = "APX-TEST1" if template == "finding" else None
        r = build(scan, template, fid)
        assert r["template"] == template
        assert r["selection"]["template"] == template
    with pytest.raises(ValueError):
        build(scan, "finding")
    with pytest.raises(ValueError):
        build(scan, "finding", "APX-NOPE")


def test_asset_state_and_date_filters():
    r = build(_scan(), filters={"asset": "example.test", "state": "POTENTIAL", "since": "2023-11-14", "until": "2023-11-16"})
    assert [f["id"] for f in r["findings"]] == ["APX-TEST2"]
    r2 = build(_scan(), filters={"severity": "high"})
    assert [f["id"] for f in r2["findings"]] == ["APX-TEST1"]


def test_timeline_is_derived_and_filterable():
    scan = _scan()
    events = build_timeline(scan, scan["findings"])
    assert events and all({"timestamp", "timezone", "module", "operation", "asset", "result", "finding_id"} <= set(e) for e in events)
    assert any(e["operation"] == "evidence_collected" for e in events)
    only = filter_timeline(events, q="evidence_collected", finding_id="APX-TEST1")
    assert only and all(e["operation"] == "evidence_collected" and e["finding_id"] == "APX-TEST1" for e in only)


def test_comparison_never_resolves_missing_finding():
    baseline = _scan([_finding(1)])
    current = _scan([_finding(2, "POTENTIAL", "medium")])
    c = compare_scans(baseline, current)
    assert c["findings"]["counts"]["new"] == 1
    assert c["findings"]["counts"]["not_observed"] == 1
    assert c["findings"]["resolved"] == []
    assert "not a resolution" in c["findings"]["not_observed"][0]["lifecycle_note"].lower()


def test_html_hides_evidence_when_requested_and_remains_escaped():
    scan = _scan([_finding(1, title="<script>alert(1)</script>")])
    body = render(scan, "html", include_evidence=False)[0]
    assert "Evidence display is disabled" in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_pdf_export_is_generated_from_report_data():
    pytest.importorskip("reportlab")
    from pypdf import PdfReader
    import io
    body, media = render(_scan(), "pdf")
    assert media == "application/pdf" and body.startswith(b"%PDF")
    text = PdfReader(io.BytesIO(body)).pages[0].extract_text()
    assert "APEX" in text and "Assessment summary" in text


def test_pdf_source_context_omits_absent_source_and_uses_not_recorded():
    pytest.importorskip("reportlab")
    from pypdf import PdfReader
    import io
    def text_for(finding):
        body, _ = render(_scan([finding]), "pdf")
        return "\n".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(body)).pages)
    for finding in (_finding(8), _finding(10, source={})):
        plain = text_for(finding)
        assert "Source-code context" not in plain
        assert "file None" not in plain and "line None" not in plain
    sourced = text_for(_finding(9, source={"file": "/srv/app.py", "line": 42, "qualified_function": "handler",
                                            "category": "injection", "parser": "python-ast", "provenance": "OBSERVED"}))
    assert "Source-code context: file /srv/app.py; line 42" in sourced
    assert "column Not recorded" in sourced and "file None" not in sourced


def test_quality_accepts_clean_report():
    r = build(_scan())
    assert r["quality"]["errors"] == 0, r["quality"]["issues"]
    assert validate_report(r)["passed"] is True


def test_json_keeps_backward_compatible_schema_and_new_sections():
    j = json.loads(render(_scan(), "json")[0])
    assert j["schema"] == "apex-report/1"
    assert j["timeline"] and j["quality"] and j["methodology_summary"] and j["provenance_summary"]
    assert j["findings"][0]["report"]["affected_component"]["endpoint"] == "/item?id=1"


def test_url_with_port_is_not_misread_as_file_and_line():
    url_ev = dict(_evidence(1), source="https://example.test:8443")
    file_ev = dict(_evidence(2), source="/srv/app.py:42")
    scan = _scan([_finding(5, evidence=[url_ev]), _finding(6, evidence=[file_ev])])
    report = build(scan)
    url_aff = report["findings"][0]["report"]["affected_component"]
    file_aff = report["findings"][1]["report"]["affected_component"]
    assert url_aff["file"] == "Not recorded" and url_aff["line"] == "Not recorded"
    assert file_aff["file"] == "/srv/app.py" and file_aff["line"] == 42


def test_required_model_fields_are_populated_or_explicitly_missing():
    scan = _scan()
    scan["wordpress"] = [{"plugins": [{"slug": "sample-plugin", "version": "1.4.2", "version_status": "exact"}]}]
    finding = _finding(
        7,
        asset="https://example.test/wp-content/plugins/sample-plugin/index.php",
        component="index.php",
        tags=["ip:192.0.2.10", "function:render_page", "application:WordPress"],
    )
    scan["findings"] = [finding]
    report = build(scan)["findings"][0]["report"]
    aff = report["affected_component"]
    impact = report["impact"]
    assert aff["target_domain"] == "example.test"
    assert aff["plugin_name"] == "sample-plugin"
    assert aff["component_version"] == "1.4.2 (exact)"
    assert aff["function_name"] == "render_page"
    assert aff["ip_address"] == "192.0.2.10"
    assert impact["cvss_version"] == "Not recorded"
    assert "CVSS was not calculated" in impact["cvss_note"]
    assert impact["authentication_requirements"] == "Not recorded"
    assert impact["affected_asset_importance"] == "Not recorded"
    assert report["verification"]["false_positive_considerations"] != ""
    assert report["identification"]["last_observed"] != "Not recorded"
    rep = report["reproduction"]
    assert rep["required_authorization"].startswith("Test Owner")
    assert rep["actual_observed_behavior"]
    assert rep["expected_secure_behavior"] == "Not recorded"
    assert "do not repeat it against production" in rep["safe_reproduction_procedure"]


def test_all_templates_are_distinct_and_domain_templates_do_not_invent_findings():
    from apex.reporting.model import TEMPLATE_DOMAINS, TEMPLATE_DEFAULT_SECTIONS
    assert len(TEMPLATES) == 21 and len(set(TEMPLATES.values())) == 21
    assert len({tuple(v) for v in TEMPLATE_DEFAULT_SECTIONS.values()}) > 1
    scan = _scan()
    network = build(scan, "network")
    assert network["findings"] == []
    assert network["domain_scope"]["domains"] == ["network", "dns"]
    assert "No findings for the network, dns domain were recorded" in network["domain_scope"]["statement"]
    assert network["selection"]["total_scan_findings"] == len(scan["findings"])
    api = build(scan, "api_security")
    assert api["domain_scope"]["domains"] == list(TEMPLATE_DOMAINS["api_security"])


def test_section_selection_changes_presentation_not_findings():
    scan = _scan()
    full = build(scan)
    focused = build(scan, sections=["summary", "findings"])
    assert len(focused["findings"]) == len(full["findings"]) == 2
    assert [s["id"] for s in focused["sections"] if s["included"]] == ["summary", "findings"]
    assert focused["selection"] == full["selection"]
    with pytest.raises(ValueError):
        build(scan, sections=["not-a-section"])


def test_narrative_is_evidence_linked_and_marks_inferences_for_review():
    report = build(_scan())
    narrative = report["narrative"]
    assert narrative["mode"] == "deterministic-evidence-summary"
    assert narrative["human_review_required"] is True
    assert narrative["items"]
    assert all(item["evidence_basis"] for item in narrative["items"])
    inferences = [i for i in narrative["items"] if i["classification"] == "inference"]
    assert inferences and all(i["human_review_required"] for i in inferences)
    assert all(i["source_refs"] for i in inferences)
    empty = build(_scan([]))["narrative"]
    text = " ".join(i["statement"] for i in empty["items"]).lower()
    assert "not evidence of absence" in text and "is secure" not in text


def test_csv_escapes_spreadsheet_formulas_without_changing_data():
    from apex.reporting import to_csv
    scan = _scan([_finding(9, title="=HYPERLINK(\"https://bad.test\")", remediation="+cmd|' /C calc'!A0")])
    body = to_csv(scan)
    lines = [line for line in body.splitlines() if "HYPERLINK" in line]
    assert lines and "'=HYPERLINK" in lines[0] and "+cmd" in lines[0]
    assert scan["findings"][0]["title"].startswith("=")  # stored value is untouched


def test_docx_export_preserves_headings_tables_and_source_code():
    pytest.importorskip("docx")
    import io
    from docx import Document
    scan = _scan([_finding(10, evidence=[dict(_evidence(11), source="/srv/app.py:42")],
                           source={"file": "/srv/app.py", "line": 42, "qualified_function": "handler",
                                   "category": "injection", "parser": "python-ast", "provenance": "OBSERVED"})])
    body, media = render(scan, "docx")
    assert body.startswith(b"PK") and "wordprocessing" in media
    doc = Document(io.BytesIO(body))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "APEX" in text and "SQL injection indicator" in text
    assert "/srv/app.py:42 in handler" in text
    code = [p for p in doc.paragraphs if "/srv/app.py:42 in handler" in p.text][0]
    assert code.runs[0].font.name == "Consolas"
    assert doc.tables and any("Severity" in cell.text for table in doc.tables for cell in table.rows[0].cells)
    plain_body, _ = render(_scan([_finding(11, source={})]), "docx")
    plain_doc = Document(io.BytesIO(plain_body))
    assert "Source-code context" not in "\n".join(p.text for p in plain_doc.paragraphs)
