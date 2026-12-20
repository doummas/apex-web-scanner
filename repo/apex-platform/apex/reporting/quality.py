"""Automated quality checks for generated reports.

The checks operate on the report's own structured data.  They flag missing,
inconsistent, or unsafe content; they never repair a value silently.
"""
from __future__ import annotations

import re
from typing import Any

from ..core.findings import redact

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_SEV = {"critical", "high", "medium", "low", "info"}
_STATE = {"CONFIRMED", "POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE", "RESEARCH_VALIDATED"}
_CONF = {"high", "medium", "low"}


def _issue(code: str, severity: str, message: str, finding_id: str = "", field: str = "") -> dict:
    return {"code": code, "severity": severity, "message": message, "finding_id": finding_id, "field": field}


def validate_report(report: dict) -> dict:
    issues: list[dict] = []
    findings = report.get("findings") or []
    seen: set[str] = set()
    for f in findings:
        fid = str(f.get("id") or "")
        detail = f.get("report") or {}
        if not fid:
            issues.append(_issue("missing_id", "error", "Finding has no identifier.", field="id"))
        elif fid in seen:
            issues.append(_issue("duplicate_id", "error", "Duplicate finding identifier.", fid, "id"))
        seen.add(fid)
        for field in ("title", "rule_id", "asset", "observation", "state", "severity", "confidence"):
            if not f.get(field):
                issues.append(_issue("missing_required", "error", f"Required field '{field}' is missing.", fid, field))
        if f.get("state") and f["state"] not in _STATE:
            issues.append(_issue("invalid_state", "error", f"Unknown state '{f['state']}'.", fid, "state"))
        if f.get("severity") and f["severity"] not in _SEV:
            issues.append(_issue("invalid_severity", "error", f"Unknown severity '{f['severity']}'.", fid, "severity"))
        if f.get("confidence") and f["confidence"] not in _CONF:
            issues.append(_issue("invalid_confidence", "error", f"Unknown confidence '{f['confidence']}'.", fid, "confidence"))
        for cve in f.get("cve") or []:
            if not _CVE_RE.match(str(cve)):
                issues.append(_issue("invalid_cve", "error", f"Invalid CVE format '{cve}'.", fid, "cve"))
        for cwe in f.get("cwe") or []:
            if not _CWE_RE.match(str(cwe)):
                issues.append(_issue("invalid_cwe", "error", f"Invalid CWE format '{cwe}'.", fid, "cwe"))
        ev = f.get("evidence") or []
        if f.get("state") == "CONFIRMED" and not ev:
            issues.append(_issue("confirmed_without_evidence", "error", "Confirmed finding has no evidence.", fid, "evidence"))
        if f.get("state") in ("CONFIRMED", "POTENTIAL") and not f.get("verification_method"):
            issues.append(_issue("missing_verification", "warning", "Verification method is not recorded.", fid, "verification_method"))
        if not f.get("remediation"):
            issues.append(_issue("missing_remediation", "warning", "Remediation is not recorded.", fid, "remediation"))
        if detail and not detail.get("discovery_complete"):
            issues.append(_issue("incomplete_provenance", "info", "Discovery provenance is incomplete for this finding.", fid, "discovery"))
        for e in ev:
            raw = str(e.get("summary") or "") + " " + str(e.get("detail") or "")
            if redact(raw, limit=len(raw) + 1) != raw:
                issues.append(_issue("possible_unredacted_secret", "error", "Evidence may contain an unredacted secret value.", fid, "evidence"))
            if not e.get("sha256"):
                issues.append(_issue("evidence_missing_hash", "warning", "Evidence has no integrity hash.", fid, "evidence"))
        for c in (detail.get("root_cause") or {}).get("basis") or []:
            if redact(str(c), limit=len(str(c)) + 1) != str(c):
                issues.append(_issue("possible_unredacted_secret", "error", "Root-cause basis may contain an unredacted secret.", fid, "root_cause"))
    if not report.get("scan", {}).get("started_at"):
        issues.append(_issue("missing_timestamp", "warning", "Scan start timestamp is not recorded.", field="scan.started_at"))
    if not report.get("generated_at"):
        issues.append(_issue("missing_timestamp", "error", "Report generation timestamp is missing.", field="generated_at"))
    if report.get("schema") != "apex-report/1":
        issues.append(_issue("schema_mismatch", "error", "Unexpected report schema.", field="schema"))
    if not report.get("report_version"):
        issues.append(_issue("missing_report_version", "error", "Report model version is missing.", field="report_version"))
    if not report.get("app_version"):
        issues.append(_issue("missing_app_version", "error", "Generating APEX version is missing.", field="app_version"))
    if not report.get("template_name"):
        issues.append(_issue("missing_template_name", "error", "Report template name is missing.", field="template_name"))
    if report.get("summary", {}).get("total") != report.get("selection", {}).get("total_scan_findings"):
        issues.append(_issue("summary_mismatch", "error", "Summary total does not match the scan finding count.", field="summary.total"))
    if len(findings) != (report.get("selection") or {}).get("included_findings"):
        issues.append(_issue("selection_mismatch", "error", "Included finding count does not match the findings in the report.", field="selection.included_findings"))
    if report.get("summary", {}).get("total") != sum((report.get("summary") or {}).get("by_state", {}).values()):
        issues.append(_issue("state_summary_mismatch", "error", "State totals do not add up to the summary total.", field="summary.by_state"))
    if report.get("summary", {}).get("total") != sum((report.get("summary") or {}).get("by_severity", {}).values()):
        issues.append(_issue("severity_summary_mismatch", "error", "Severity totals do not add up to the summary total.", field="summary.by_severity"))
    if not isinstance(report.get("sections"), list) or not report.get("sections"):
        issues.append(_issue("missing_section_catalog", "warning", "Section inclusion metadata is missing.", field="sections"))
    else:
        known = {"summary", "narrative", "scope", "methodology", "findings", "dossiers", "evidence",
                 "verification", "root_cause", "remediation", "technologies", "assets", "application",
                 "wordpress", "source", "timeline", "coverage", "limitations", "comparison", "quality", "appendix"}
        for sec in report.get("sections") or []:
            if sec.get("id") not in known:
                issues.append(_issue("unknown_section", "error", f"Unknown report section '{sec.get('id')}'.", field="sections"))
    if not report.get("domain_scope"):
        issues.append(_issue("missing_domain_scope", "warning", "Domain scope statement is missing.", field="domain_scope"))
    narrative = report.get("narrative") or {}
    for i, item in enumerate(narrative.get("items") or []):
        if not item.get("statement") or not item.get("evidence_basis"):
            issues.append(_issue("narrative_without_basis", "error", "Narrative statement has no stored evidence basis.", field=f"narrative.items[{i}]"))
        if item.get("classification") == "inference" and not item.get("human_review_required"):
            issues.append(_issue("inference_without_review", "warning", "Inference is not flagged for human review.", field=f"narrative.items[{i}]"))
    if not report.get("evidence_visibility"):
        issues.append(_issue("missing_evidence_policy", "warning", "Evidence visibility policy is missing.", field="evidence_visibility"))
    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    return {"passed": errors == 0, "errors": errors, "warnings": warnings,
            "issues": issues, "checked_at": report.get("generated_at"),
            "note": "Quality checks validate report completeness and consistency; they do not validate exploitation."}
