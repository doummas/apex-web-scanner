"""Report enrichment built only from persisted scan records.

Nothing in this module performs new testing, guesses missing values, or promotes a
finding state.  Where the scan did not record a value the report carries an
explicit "Not recorded" marker.  Inferences are labelled ``INFERRED`` and are
never presented as observations.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from collections import Counter
from typing import Any, Iterable

from ..core.findings import redact
from ..core.registry import REGISTRY

NOT_RECORDED = "Not recorded"
NOT_VERIFIED = "Not verified"
SOURCE_CONTEXT_FIELDS = ("file", "line", "column", "qualified_function", "function",
                         "category", "parser", "provenance", "call_chain", "data_flow")


def has_source_context(source: object) -> bool:
    """True only when a source record contains at least one recorded value."""
    return isinstance(source, dict) and any(
        source.get(key) not in (None, "", [], {}) for key in SOURCE_CONTEXT_FIELDS
    )
TEMPLATES = {
    "technical": "Complete technical security assessment",
    "executive": "Executive summary",
    "finding": "Individual finding dossier",
    "bug_bounty": "Bug bounty submission",
    "web_application": "Web application security assessment",
    "api_security": "API security assessment",
    "wordpress": "WordPress security assessment",
    "network": "Network and infrastructure assessment",
    "dns_email": "DNS, domain and email security assessment",
    "cloud": "Cloud security posture assessment",
    "container": "Container and Kubernetes security assessment",
    "source_audit": "Source code audit",
    "supply_chain": "Software supply-chain assessment",
    "mobile": "Mobile application assessment",
    "identity": "Identity and access management assessment",
    "ai_llm": "AI and LLM security assessment",
    "edge_research": "Edge-case and business-logic research",
    "research": "Vulnerability research",
    "remediation_plan": "Remediation planning",
    "retest_comparison": "Retest and historical comparison",
    "coverage": "Coverage and limitations",
}

# A template narrows presentation; it never changes stored finding state.  An
# empty domain set means all findings are eligible, subject to the ordinary
# state/severity/confidence filters.
TEMPLATE_DOMAINS: dict[str, tuple[str, ...]] = {
    "web_application": ("web", "api"),
    "api_security": ("api",),
    "wordpress": ("wordpress",),
    "network": ("network", "dns"),
    "dns_email": ("dns",),
    "cloud": ("cloud",),
    "container": ("container",),
    "source_audit": ("source",),
    "supply_chain": ("source", "sca"),
    "mobile": ("mobile",),
    "identity": ("identity",),
    "ai_llm": ("ai",),
    "edge_research": ("edge", "research"),
    "research": ("research", "edge"),
}

SECTION_LABELS = {
    "summary": "Assessment summary",
    "narrative": "Evidence-based assessment narrative",
    "scope": "Scope and authorization",
    "methodology": "Methodology and provenance",
    "findings": "Vulnerability findings",
    "dossiers": "Finding dossiers",
    "evidence": "Evidence",
    "verification": "Verification",
    "root_cause": "Root cause",
    "remediation": "Remediation",
    "technologies": "Technology inventory",
    "assets": "Asset inventory",
    "application": "Application architecture and sitemap",
    "wordpress": "WordPress inventory",
    "source": "Source code intelligence",
    "timeline": "Discovery timeline",
    "coverage": "Coverage",
    "limitations": "Limitations",
    "comparison": "Historical comparison",
    "quality": "Report quality",
    "appendix": "Appendix",
}
SECTION_ORDER = tuple(SECTION_LABELS)
# Complete reports include every available section.  Focused templates keep
# scope, coverage and limitations so a reader can always judge what was tested.
TEMPLATE_DEFAULT_SECTIONS: dict[str, tuple[str, ...]] = {
    "technical": SECTION_ORDER,
    "executive": ("summary", "narrative", "findings", "coverage", "limitations", "quality"),
    "finding": ("summary", "dossiers", "findings", "evidence", "verification", "root_cause", "remediation", "quality"),
    "bug_bounty": ("summary", "scope", "dossiers", "findings", "evidence", "verification", "remediation", "limitations"),
    "web_application": ("summary", "narrative", "scope", "methodology", "findings", "evidence", "application", "technologies", "coverage", "limitations", "quality"),
    "api_security": ("summary", "narrative", "scope", "methodology", "findings", "evidence", "application", "coverage", "limitations", "quality"),
    "wordpress": ("summary", "narrative", "scope", "findings", "evidence", "wordpress", "technologies", "coverage", "limitations", "quality"),
    "network": ("summary", "narrative", "scope", "methodology", "findings", "assets", "coverage", "limitations", "quality"),
    "dns_email": ("summary", "narrative", "scope", "findings", "assets", "coverage", "limitations", "quality"),
    "cloud": ("summary", "narrative", "scope", "findings", "evidence", "assets", "coverage", "limitations", "quality"),
    "container": ("summary", "narrative", "scope", "findings", "evidence", "assets", "coverage", "limitations", "quality"),
    "source_audit": ("summary", "narrative", "scope", "findings", "evidence", "verification", "root_cause", "remediation", "source", "coverage", "limitations", "quality"),
    "supply_chain": ("summary", "narrative", "scope", "findings", "source", "coverage", "limitations", "quality"),
    "mobile": ("summary", "narrative", "scope", "findings", "evidence", "assets", "coverage", "limitations", "quality"),
    "identity": ("summary", "narrative", "scope", "findings", "evidence", "assets", "coverage", "limitations", "quality"),
    "ai_llm": ("summary", "narrative", "scope", "findings", "evidence", "assets", "coverage", "limitations", "quality"),
    "edge_research": ("summary", "narrative", "scope", "findings", "evidence", "verification", "root_cause", "coverage", "limitations", "quality"),
    "research": ("summary", "narrative", "scope", "findings", "evidence", "verification", "root_cause", "coverage", "limitations", "quality"),
    "remediation_plan": ("summary", "narrative", "findings", "remediation", "coverage", "limitations", "quality"),
    "retest_comparison": ("summary", "narrative", "comparison", "findings", "verification", "coverage", "limitations", "quality"),
    "coverage": ("summary", "coverage", "limitations", "quality"),
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATES = ("CONFIRMED", "POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE", "RESEARCH_VALIDATED")
PROVENANCE_LEVELS = ("OBSERVED", "DERIVED", "INFERRED", "HYPOTHESIS", "VERIFIED", "NOT_RECORDED")

_CAUSE_BY_CWE = {
    "CWE-89": "Untrusted input reaches a SQL statement without effective parameterization.",
    "CWE-79": "Untrusted input reaches an HTML response without context-appropriate encoding.",
    "CWE-78": "Untrusted input reaches an operating-system command boundary.",
    "CWE-22": "A filesystem path is built from input without sufficient canonicalization and boundary checks.",
    "CWE-98": "Input influences a file include or require operation.",
    "CWE-434": "An upload path accepts a file type without adequate server-side validation.",
    "CWE-352": "A state-changing request lacks a verified anti-CSRF control.",
    "CWE-639": "An object identifier is used without an authorization check tied to the current principal.",
    "CWE-200": "A response or resource exposes information beyond the intended audience.",
    "CWE-798": "A credential or key is embedded in the delivered artifact.",
    "CWE-502": "Untrusted serialized data is deserialized without a safe type allow-list.",
    "CWE-611": "XML input is parsed with external entity resolution enabled.",
    "CWE-918": "A server-side request target is derived from user-controlled input without destination restrictions.",
}
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b", re.I)
_PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_.\[\]-]{1,80})=")
_FILE_LINE_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?$")


def _iso(ts: Any) -> str | None:
    try:
        v = float(ts)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v))


def _text(value: Any, default: str = NOT_RECORDED) -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value if value.strip() else default
    if isinstance(value, (list, tuple, set, dict)):
        return value if value else default  # type: ignore[return-value]
    return str(value)


def _list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _evidence(f: dict) -> list[dict]:
    return [e for e in _list(f.get("evidence")) if isinstance(e, dict)]


def _run_for(scan: dict, rule_id: str) -> dict | None:
    for r in scan.get("test_runs") or []:
        if r.get("test_id") == rule_id:
            return r
    return None


def _module_for(scan: dict, domain: str, rule_id: str) -> dict | None:
    for m in scan.get("modules") or []:
        if m.get("module") == domain:
            return m
    # WordPress findings are produced by the WordPress module even when the
    # finding domain is the narrower "vulnerability-intel" label.
    if rule_id.startswith("WP-") or domain == "wordpress":
        for m in scan.get("modules") or []:
            if m.get("module") == "wordpress":
                return m
    return None


def _asset_node(scan: dict, asset: str) -> dict | None:
    for n in (scan.get("graph") or {}).get("nodes", []) or []:
        if n.get("key") == asset or n.get("id") == asset:
            return n
    return None


def _provenance(**fields: str) -> dict[str, str]:
    return {k: (v if v in PROVENANCE_LEVELS else "NOT_RECORDED") for k, v in fields.items()}


def _tag_value(f: dict, *prefixes: str) -> str:
    for tag in f.get("tags") or []:
        if not isinstance(tag, str):
            continue
        for prefix in prefixes:
            if tag.startswith(prefix):
                return tag.split(":", 1)[1].strip()
    return ""


def _hostname(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        return ""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _wp_slug(texts: list[str], kind: str) -> str:
    pattern = re.compile(r"/wp-content/" + ("plugins" if kind == "plugin" else "themes") + r"/([A-Za-z0-9_.\-]+)/")
    for text in texts:
        m = pattern.search(text)
        if m:
            return m.group(1)
    return ""


def _wp_component_version(scan: dict, slug: str, kind: str) -> str:
    if not slug:
        return ""
    for install in scan.get("wordpress") or []:
        if not isinstance(install, dict):
            continue
        key = "plugins" if kind == "plugin" else "themes"
        for comp in install.get(key) or []:
            if isinstance(comp, dict) and str(comp.get("slug") or "") == slug:
                version = comp.get("version")
                status = comp.get("version_status") or "unknown"
                if version:
                    return f"{version} ({status})"
    return ""


def _affected(scan: dict, f: dict) -> dict:
    asset = str(f.get("asset") or "")
    component = str(f.get("component") or "")
    ev = _evidence(f)
    source = next((str(e.get("source") or "") for e in ev if e.get("source")), "")
    method = ""
    for e in ev:
        m = _METHOD_RE.search(str(e.get("summary") or "") + " " + str(e.get("detail") or ""))
        if m:
            method = m.group(1).upper()
            break
    parameter = ""
    m = _PARAM_RE.search(component)
    if m:
        parameter = m.group(1)
    for tag in f.get("tags") or []:
        if isinstance(tag, str) and tag.startswith("parameter:"):
            parameter = tag.split(":", 1)[1]
            break
    file_name, line = "", None
    src = f.get("source") if isinstance(f.get("source"), dict) else {}
    if src.get("file"):
        file_name = str(src["file"])
        try:
            line = int(src["line"]) if src.get("line") is not None else None
        except (TypeError, ValueError):
            line = None
    # A URL ending in a port (https://host:8443) must never be read as file:line.
    if not file_name and source and not source.startswith(("http://", "https://")):
        fm = _FILE_LINE_RE.match(source)
        if fm:
            candidate = fm.group("file")
            has_path = "/" in candidate or "\\" in candidate
            has_file_ext = bool(re.search(r"\.[A-Za-z][A-Za-z0-9]{0,5}$", candidate))
            if has_path or has_file_ext:
                file_name, line = candidate, int(fm.group("line"))
    endpoint = component if component.startswith("/") else ""
    texts = [asset, component] + [str(e.get("source") or "") for e in ev]
    plugin = _wp_slug(texts, "plugin") or _tag_value(f, "plugin:", "plugin_name:")
    theme = _wp_slug(texts, "theme") or _tag_value(f, "theme:", "theme_name:")
    component_version = (_wp_component_version(scan, plugin, "plugin") if plugin else "") or \
                        (_wp_component_version(scan, theme, "theme") if theme else "") or \
                        _tag_value(f, "component_version:")
    domain = _hostname(asset)
    software_version = _tag_value(f, "software_version:", "version:")
    return {
        "asset": _text(asset),
        "target_domain": _text(domain, NOT_RECORDED),
        "ip_address": _text(_tag_value(f, "ip:", "ip_address:"), NOT_RECORDED),
        "application_name": _text(_tag_value(f, "application:", "application_name:"), NOT_RECORDED),
        "component": _text(component),
        "url": asset if asset.startswith(("http://", "https://")) else NOT_RECORDED,
        "endpoint": endpoint or NOT_RECORDED,
        "http_method": method or NOT_RECORDED,
        "parameter": parameter or NOT_RECORDED,
        "file": file_name or NOT_RECORDED,
        "line": line if line is not None else NOT_RECORDED,
        "function_name": _text((src.get("function") if src else None) or _tag_value(f, "function:", "function_name:"), NOT_RECORDED),
        "plugin_name": _text(plugin, NOT_RECORDED),
        "theme_name": _text(theme, NOT_RECORDED),
        "component_version": _text(component_version, NOT_RECORDED),
        "affected_software_version": _text(software_version, NOT_RECORDED),
        "provenance": _provenance(asset="OBSERVED", component="OBSERVED", url="OBSERVED",
                                  target_domain="DERIVED" if domain else "NOT_RECORDED",
                                  endpoint="OBSERVED", http_method="DERIVED" if method else "NOT_RECORDED",
                                  parameter="OBSERVED" if parameter else "NOT_RECORDED",
                                  file="DERIVED" if file_name else "NOT_RECORDED",
                                  line="DERIVED" if line is not None else "NOT_RECORDED",
                                  plugin_name="OBSERVED" if plugin else "NOT_RECORDED",
                                  theme_name="OBSERVED" if theme else "NOT_RECORDED",
                                  component_version="OBSERVED" if component_version else "NOT_RECORDED"),
    }


def _detection(scan: dict, f: dict) -> dict:
    rid = str(f.get("rule_id") or "")
    reg = REGISTRY.tests.get(rid)
    run = _run_for(scan, rid)
    mod = _module_for(scan, str(f.get("domain") or ""), rid)
    return {
        "scanner": "APEX",
        "module": str((mod or {}).get("module") or f.get("domain") or NOT_RECORDED),
        "domain": _text(f.get("domain")),
        "rule_id": _text(rid),
        "rule_version": _text(reg.rule_version if reg else None, NOT_RECORDED),
        "assessment_mode": _text(reg.mode.name if reg else None, NOT_RECORDED),
        "detection_method": _text(reg.detection_method if reg else None, NOT_RECORDED),
        "technique": _text(f.get("category")),
        "test_conditions": _text(f.get("test_conditions")),
        "execution_status": _text((run or {}).get("status"), NOT_RECORDED),
        "executed_at": _iso((run or {}).get("at")) or NOT_RECORDED,
        "module_started_at": _iso((mod or {}).get("started_at")) or NOT_RECORDED,
        "module_finished_at": _iso((mod or {}).get("finished_at")) or NOT_RECORDED,
        "initial_observation": _text(f.get("observation")),
        "detected_at": _iso((run or {}).get("at")) or NOT_RECORDED,
        "evidence_source": _text("; ".join(sorted({str(e.get("source")) for e in _evidence(f) if e.get("source")})), NOT_RECORDED),
        "detection_rationale": _text(f.get("explanation")),
        "explanation": _text(f.get("explanation")),
        "evidence_count": len(_evidence(f)),
        "provenance": _provenance(detection_method="OBSERVED" if reg else "NOT_RECORDED",
                                  technique="OBSERVED", test_conditions="OBSERVED",
                                  execution_status="OBSERVED" if run else "NOT_RECORDED",
                                  initial_observation="OBSERVED",
                                  detected_at="OBSERVED" if run else "NOT_RECORDED",
                                  detection_rationale="DERIVED" if f.get("explanation") else "NOT_RECORDED"),
    }


def _verification(scan: dict, f: dict) -> dict:
    fid = str(f.get("id") or "")
    attempts = [v for v in scan.get("verifications") or [] if v.get("finding_id") == fid]
    ev = _evidence(f)
    independent = len({str(e.get("independent_key") or e.get("sha256") or e.get("id") or i) for i, e in enumerate(ev)})
    state = str(f.get("state") or "")
    if state == "CONFIRMED":
        status = "Verified by the declared deterministic or multi-evidence criteria"
        repro = "verified_in_scan"
    elif state == "RESEARCH_VALIDATED":
        status = "Research review recorded; this is not a confirmed vulnerability"
        repro = "research_validated"
    elif state == "RESEARCH_CANDIDATE":
        status = "Hypothesis only; reproduction not established"
        repro = "hypothesis"
    elif state == "POTENTIAL":
        status = "Requires manual review; exploitation was not established"
        repro = "not_verified"
    else:
        status = "Informational observation; no vulnerability claim"
        repro = "not_applicable"
    dq = f.get("detection_quality") if isinstance(f.get("detection_quality"), dict) else {}
    quality = ({
        "status": _text(dq.get("status")),
        "downgraded_by_quality_gate": bool(dq.get("downgraded")),
        "evidence_total": dq.get("evidence_total"),
        "independent_evidence": dq.get("independent_evidence"),
        "evidence_kinds": _list(dq.get("evidence_kinds")),
        "checks": dq.get("checks") if isinstance(dq.get("checks"), list) else [],
        "limitations": [str(x) for x in _list(dq.get("limitations")) if str(x)],
        "method_note": _text(dq.get("note")),
        "provenance": _provenance(status="OBSERVED", checks="OBSERVED", limitations="DERIVED"),
    } if dq else {"status": NOT_RECORDED, "provenance": _provenance(status="NOT_RECORDED")})
    return {
        "status": status,
        "reproduction_status": repro,
        "verification_method": _text(f.get("verification_method"), NOT_VERIFIED),
        "confidence": _text(f.get("confidence")),
        "rationale": _text(f.get("explanation")),
        "independent_evidence": independent,
        "attempts": [{"from_state": a.get("from_state"), "to_state": a.get("to_state"),
                      "reason": a.get("reason"), "at": _iso(a.get("at")) or NOT_RECORDED} for a in attempts],
        "attempts_recorded": len(attempts),
        "manual_review_required": state in ("POTENTIAL", "RESEARCH_CANDIDATE"),
        "independent_corroboration": (f"{independent} independent evidence item(s) recorded" if ev else NOT_RECORDED),
        "confidence_explanation": _text(REGISTRY.tests.get(str(f.get("rule_id") or "")).confidence_methodology
                                        if REGISTRY.tests.get(str(f.get("rule_id") or "")) else None, NOT_RECORDED),
        "false_positive_considerations": _text(REGISTRY.tests.get(str(f.get("rule_id") or "")).false_positive_prevention
                                               if REGISTRY.tests.get(str(f.get("rule_id") or "")) else None, NOT_RECORDED),
        "known_limitations": _text(f.get("limitations"), NOT_RECORDED),
        "detection_quality": quality,
        "review_disposition": _text(f.get("review_disposition")),
        "exploitation_established": False,
        "provenance": _provenance(status="VERIFIED" if state == "CONFIRMED" else "DERIVED",
                                  verification_method="OBSERVED" if f.get("verification_method") else "NOT_RECORDED",
                                  rationale="DERIVED" if f.get("explanation") else "NOT_RECORDED",
                                  attempts="OBSERVED" if attempts else "NOT_RECORDED"),
    }


def _reproduction(scan: dict, f: dict, aff: dict, ver: dict) -> dict:
    reg = REGISTRY.tests.get(str(f.get("rule_id") or ""))
    scope = scan.get("scope") or {}
    auth = scope.get("authorization") or {}
    authorized = ""
    if auth.get("authorized_by"):
        authorized = str(auth.get("authorized_by"))
        if auth.get("reference"):
            authorized += f" (reference {auth['reference']})"
    target = str(scan.get("target") or "")
    profile = str(scan.get("profile") or "")
    environment = f"Target {target}" + (f"; {profile} profile" if profile else "") if target else NOT_RECORDED
    procedure = _text(reg.detection_method if reg else None, NOT_RECORDED)
    if procedure != NOT_RECORDED:
        procedure = (procedure.rstrip(".") + ". Recorded detection procedure only; do not repeat it "
                     "against production without authorization.")
    confirmed = str(f.get("state")) == "CONFIRMED"
    additional = "None recorded as required." if confirmed else _text(
        reg.verification_criteria if reg else None,
        "Additional independent evidence and verification are required before this can be treated as reproduced.")
    return {
        "test_environment": environment,
        "target_component": _text(f.get("component") or f.get("asset")),
        "preconditions": _text(reg.preconditions if reg else None, NOT_RECORDED),
        "required_authorization": authorized or NOT_RECORDED,
        "endpoint_or_location": aff.get("endpoint") if aff.get("endpoint") != NOT_RECORDED else (
            aff.get("file") if aff.get("file") != NOT_RECORDED else _text(f.get("component"), NOT_RECORDED)),
        "http_method": aff.get("http_method", NOT_RECORDED),
        "parameter": aff.get("parameter", NOT_RECORDED),
        "safe_reproduction_procedure": procedure,
        "expected_secure_behavior": NOT_RECORDED,
        "actual_observed_behavior": _text(f.get("observation")),
        "outcome": ver.get("status", NOT_RECORDED),
        "reproducibility_limitations": _text(f.get("limitations"), NOT_RECORDED),
        "additional_evidence_required": str(additional).rstrip("."),
        "provenance": _provenance(test_environment="DERIVED" if target else "NOT_RECORDED",
                                  target_component="OBSERVED", preconditions="OBSERVED" if reg and reg.preconditions else "NOT_RECORDED",
                                  required_authorization="OBSERVED" if authorized else "NOT_RECORDED",
                                  endpoint_or_location="OBSERVED", safe_reproduction_procedure="OBSERVED" if reg and reg.detection_method else "NOT_RECORDED",
                                  actual_observed_behavior="OBSERVED", outcome="DERIVED",
                                  reproducibility_limitations="OBSERVED" if f.get("limitations") else "NOT_RECORDED"),
    }


def _root_cause(f: dict, ev: list[dict]) -> dict:
    cwes = [str(x) for x in _list(f.get("cwe")) if str(x).startswith("CWE-")]
    inferred = next((_CAUSE_BY_CWE[c] for c in cwes if c in _CAUSE_BY_CWE), "")
    basis = [str(e.get("summary") or "") for e in ev if e.get("summary")]
    if inferred:
        return {
            "assessment": inferred,
            "status": "INFERRED",
            "basis": basis,
            "note": "Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.",
        }
    return {
        "assessment": "The underlying implementation root cause was not established by the recorded evidence.",
        "status": "NOT_ESTABLISHED",
        "basis": basis,
        "note": "The finding records the observed condition only. Do not treat this as a confirmed causal analysis.",
    }


def _impact(f: dict) -> dict:
    reg = REGISTRY.tests.get(str(f.get("rule_id") or ""))
    risk = f.get("risk") if isinstance(f.get("risk"), dict) else {}
    severity = _text(f.get("severity"))
    rationale = str(risk.get("rationale") or (reg.severity_methodology if reg else "") or "").strip()
    vector = str(risk.get("cvss_vector") or "")
    cvss_version = str(risk.get("cvss_version") or "")
    if not cvss_version and vector.startswith("CVSS:"):
        cvss_version = vector.split("/", 1)[0].split(":", 1)[1]
    cvss = risk.get("cvss")
    cvss_note = str(risk.get("cvss_note") or "").strip()
    if not cvss_note:
        cvss_note = ("CVSS is recorded with the finding." if cvss not in (None, "") else
                     "CVSS was not calculated. The impact metrics needed for a score (attack vector, attack "
                     "complexity, privileges required, user interaction, scope, and confidentiality, integrity and "
                     "availability impact) were not recorded for this finding.")
    return {
        "severity": severity,
        "severity_rationale": rationale or "Severity was assigned by the detection rule; a separate impact assessment was not recorded.",
        "confidence": _text(f.get("confidence")),
        "confidence_methodology": _text(reg.confidence_methodology if reg else None, NOT_RECORDED),
        "exploitation_status": "Not tested" if not risk.get("exploitation_status") else str(risk["exploitation_status"]),
        "exploitation_probability": str(risk.get("exploitation_probability") or "Not estimated"),
        "business_risk": str(risk.get("business_risk") or "Not assessed by this scan"),
        "attack_prerequisites": str(risk.get("attack_prerequisites") or (reg.preconditions if reg else "") or NOT_RECORDED),
        "authentication_requirements": str(risk.get("authentication_requirements") or NOT_RECORDED),
        "user_interaction_requirements": str(risk.get("user_interaction_requirements") or NOT_RECORDED),
        "scope_considerations": str(risk.get("scope_considerations") or NOT_RECORDED),
        "affected_asset_importance": str(risk.get("affected_asset_importance") or NOT_RECORDED),
        "cvss": cvss if cvss not in (None, "") else "Not recorded",
        "cvss_version": cvss_version or "Not recorded",
        "cvss_vector": vector or "Not recorded",
        "cvss_source": str(risk.get("cvss_source") or "Not recorded"),
        "cvss_note": cvss_note,
        "epss": str(risk.get("epss") or NOT_RECORDED),
        "cisa_kev": str(risk.get("cisa_kev") or NOT_RECORDED),
        "risk_calculation_explanation": str(risk.get("risk_explanation") or rationale or NOT_RECORDED),
        "provenance": _provenance(severity="DERIVED", severity_rationale="DERIVED" if rationale else "NOT_RECORDED",
                                  confidence="DERIVED", exploitation_status="DERIVED",
                                  business_risk="DERIVED", cvss="OBSERVED" if cvss not in (None, "") else "NOT_RECORDED",
                                  cvss_vector="OBSERVED" if vector else "NOT_RECORDED",
                                  cvss_version="OBSERVED" if cvss_version else "NOT_RECORDED",
                                  attack_prerequisites="OBSERVED" if risk.get("attack_prerequisites") or (reg and reg.preconditions) else "NOT_RECORDED"),
    }


def _remediation(f: dict) -> dict:
    d = f.get("remediation_detail") if isinstance(f.get("remediation_detail"), dict) else {}
    reg = REGISTRY.tests.get(str(f.get("rule_id") or ""))
    permanent = str(d.get("permanent_fix") or f.get("remediation") or "").strip()
    verify = str(d.get("verification") or (reg.verification_criteria if reg else "") or "").strip()
    return {
        "immediate_mitigation": str(d.get("immediate_mitigation") or "Not recorded"),
        "permanent_fix": permanent or "Not recorded",
        "secure_example": str(d.get("secure_example") or "Not recorded"),
        "patch": str(d.get("patch") or "Not recorded"),
        "verification": verify or "Not recorded",
        "fixed_version": str(d.get("fixed_version") or "Not recorded"),
        "vendor_advisory": str(d.get("vendor_advisory") or "Not recorded"),
        "regression_prevention": str(d.get("regression_prevention") or "Not recorded"),
        "priority": str(d.get("priority") or "Not assigned"),
        "provenance": _provenance(immediate_mitigation="OBSERVED" if d.get("immediate_mitigation") else "NOT_RECORDED",
                                  permanent_fix="OBSERVED" if permanent else "NOT_RECORDED",
                                  secure_example="OBSERVED" if d.get("secure_example") else "NOT_RECORDED",
                                  patch="OBSERVED" if d.get("patch") else "NOT_RECORDED",
                                  verification="OBSERVED" if verify else "NOT_RECORDED",
                                  regression_prevention="OBSERVED" if d.get("regression_prevention") else "NOT_RECORDED"),
    }


def _intelligence(f: dict) -> dict:
    cves = [str(x) for x in _list(f.get("cve")) if str(x)]
    return {
        "cve": cves,
        "cve_present": bool(cves),
        "cve_note": ("CVE identifiers are recorded from the detection or advisory correlation. "
                     "No CVE was invented by the report generator; exploitation was not tested.") if cves else
                    "No CVE identifier is associated with this finding.",
        "references": [str(x) for x in _list(f.get("references")) if str(x)],
    }


def discovery_steps(scan: dict, f: dict) -> list[dict]:
    """A per-finding methodology using only records from this scan."""
    steps: list[dict] = []
    scope = scan.get("scope") or {}
    auth = scope.get("authorization") or {}
    steps.append({
        "step": "Authorization and scope",
        "detail": f"Mode {scope.get('mode') or NOT_RECORDED}; authorized by {auth.get('authorized_by') or NOT_RECORDED}; reference {auth.get('reference') or NOT_RECORDED}.",
        "provenance": "OBSERVED" if scope else "NOT_RECORDED",
        "timestamp": _iso(scan.get("started_at")) or NOT_RECORDED,
    })
    node = _asset_node(scan, str(f.get("asset") or ""))
    if node:
        steps.append({
            "step": "Asset discovery",
            "detail": f"Asset recorded with discovery source '{node.get('discovery_source') or NOT_RECORDED}' and confidence '{node.get('confidence') or NOT_RECORDED}'.",
            "provenance": "OBSERVED",
            "timestamp": _iso(node.get("first_seen")) or NOT_RECORDED,
        })
    else:
        steps.append({
            "step": "Asset discovery",
            "detail": "Discovery provenance is incomplete: this asset is not present in the persisted asset graph.",
            "provenance": "NOT_RECORDED",
            "timestamp": NOT_RECORDED,
        })
    run = _run_for(scan, str(f.get("rule_id") or ""))
    if run:
        steps.append({
            "step": "Detection test",
            "detail": f"Rule {f.get('rule_id')} reported status '{run.get('status')}' with {run.get('findings', 0)} finding(s).",
            "provenance": "OBSERVED",
            "timestamp": _iso(run.get("at")) or NOT_RECORDED,
        })
    else:
        steps.append({
            "step": "Detection test",
            "detail": "Discovery provenance is incomplete: no persisted execution record exists for this rule identifier.",
            "provenance": "NOT_RECORDED",
            "timestamp": NOT_RECORDED,
        })
    steps.append({
        "step": "Observation",
        "detail": _text(f.get("observation")),
        "provenance": "OBSERVED" if f.get("observation") else "NOT_RECORDED",
        "timestamp": _iso(f.get("first_seen")) or NOT_RECORDED,
    })
    ev = _evidence(f)
    steps.append({
        "step": "Evidence collection",
        "detail": f"{len(ev)} evidence item(s): " + (", ".join(sorted({str(e.get('kind') or 'unknown') for e in ev})) or NOT_RECORDED),
        "provenance": "OBSERVED" if ev else "NOT_RECORDED",
        "timestamp": _iso(min((e.get("collected_at", 0) or 0) for e in ev)) if ev else NOT_RECORDED,
    })
    steps.append({
        "step": "Classification",
        "detail": f"Recorded state {f.get('state') or NOT_RECORDED}. {f.get('explanation') or ''}".strip(),
        "provenance": "VERIFIED" if f.get("state") == "CONFIRMED" else "DERIVED" if f.get("state") else "NOT_RECORDED",
        "timestamp": NOT_RECORDED,
    })
    return steps


def enrich_finding(scan: dict, f: dict) -> dict:
    ev = _evidence(f)
    affected = _affected(scan, f)
    verification = _verification(scan, f)
    detail = {
        "identification": {
            "id": _text(f.get("id")),
            "title": _text(f.get("title")),
            "rule_id": _text(f.get("rule_id")),
            "category": _text(f.get("category")),
            "cwe": [str(x) for x in _list(f.get("cwe"))],
            "owasp": [str(x) for x in _list((REGISTRY.tests.get(str(f.get("rule_id") or "")).owasp if REGISTRY.tests.get(str(f.get("rule_id") or "")) else []))],
            "mitre": [str(x) for x in _list((REGISTRY.tests.get(str(f.get("rule_id") or "")).mitre if REGISTRY.tests.get(str(f.get("rule_id") or "")) else []))],
            "cve": [str(x) for x in _list(f.get("cve"))],
            "state": _text(f.get("state")),
            "first_seen": _iso(f.get("first_seen")) or NOT_RECORDED,
            "last_observed": _iso(f.get("last_observed")) or (
                _iso(max((e.get("collected_at", 0) or 0) for e in ev)) if ev else NOT_RECORDED),
        },
        "affected_component": affected,
        "detection": _detection(scan, f),
        "verification": verification,
        "reproduction": _reproduction(scan, f, affected, verification),
        "root_cause": _root_cause(f, ev),
        "impact": _impact(f),
        "remediation": _remediation(f),
        "intelligence": _intelligence(f),
        "evidence": [{
            "id": _text(e.get("id")),
            "kind": _text(e.get("kind")),
            "summary": _text(e.get("summary")),
            "detail": _text(e.get("detail")),
            "source": _text(e.get("source")),
            "sha256": _text(e.get("sha256")),
            "collected_at": _iso(e.get("collected_at")) or NOT_RECORDED,
        } for e in ev],
        "limitations": [str(x) for x in _list(f.get("limitations")) if str(x)],
        "discovery": discovery_steps(scan, f),
    }
    complete = all(s["provenance"] != "NOT_RECORDED" for s in detail["discovery"])
    detail["discovery_complete"] = complete
    detail["provenance"] = _provenance(
        observation="OBSERVED" if f.get("observation") else "NOT_RECORDED",
        affected_component="OBSERVED",
        root_cause=detail["root_cause"]["status"],
        impact="DERIVED",
        remediation="DERIVED" if detail["remediation"]["permanent_fix"] != NOT_RECORDED else "NOT_RECORDED",
        verification=detail["verification"]["provenance"]["status"],
        evidence="OBSERVED" if ev else "NOT_RECORDED",
    )
    out = dict(f)
    out["report"] = detail
    return out


def _finding_selected(scan: dict, f: dict, template: str, finding_id: str | None) -> bool:
    if finding_id and f.get("id") != finding_id:
        return False
    if template == "finding":
        return bool(finding_id) and f.get("id") == finding_id
    if template == "research":
        return (str(f.get("domain")) in ("research", "edge")
                or str(f.get("rule_id", "")).startswith("RES-")
                or str(f.get("state", "")).startswith("RESEARCH_"))
    if template == "wordpress":
        return str(f.get("domain")) == "wordpress" or str(f.get("rule_id", "")).startswith("WP-")
    if template == "source_audit":
        return str(f.get("domain")) in ("source", "code") or str(f.get("rule_id", "")).startswith(("SAST-", "SRC-", "RES-"))
    if template == "remediation_plan":
        return str(f.get("state", "")) != "INFORMATIONAL"
    domains = TEMPLATE_DOMAINS.get(template)
    if domains:
        return str(f.get("domain") or "") in domains
    return True


def build_timeline(scan: dict, findings: Iterable[dict] | None = None) -> list[dict]:
    findings = list(findings if findings is not None else scan.get("findings", []) or [])
    events: list[dict] = []

    def add(ts: Any, module: str, operation: str, asset: str, result: str, *,
            finding_id: str = "", duration: Any = None, evidence_ref: str = "", provenance: str = "OBSERVED") -> None:
        iso = _iso(ts)
        if not iso:
            return
        events.append({
            "timestamp": iso, "timestamp_epoch": float(ts), "timezone": "UTC",
            "module": module or NOT_RECORDED, "operation": operation, "asset": asset or NOT_RECORDED,
            "result": result or NOT_RECORDED, "finding_id": finding_id or "", "duration_ms": duration,
            "evidence_ref": evidence_ref or "", "provenance": provenance,
        })

    add(scan.get("started_at"), "scan", "scan_started", str(scan.get("target") or ""), f"profile {scan.get('profile') or NOT_RECORDED}")
    add(scan.get("finished_at"), "scan", "scan_finished", str(scan.get("target") or ""), str(scan.get("status") or NOT_RECORDED))
    for m in scan.get("modules") or []:
        dur = None
        if m.get("started_at") and m.get("finished_at"):
            dur = round(max(0.0, float(m["finished_at"]) - float(m["started_at"])) * 1000, 1)
        add(m.get("started_at"), str(m.get("module") or ""), "module_started", str(scan.get("target") or ""), "started")
        add(m.get("finished_at"), str(m.get("module") or ""), "module_finished", str(scan.get("target") or ""),
            str(m.get("status") or NOT_RECORDED), duration=dur)
    for r in scan.get("test_runs") or []:
        add(r.get("at"), "detection", f"test_{r.get('status') or 'unknown'}", str(scan.get("target") or ""),
            f"{r.get('test_id')}: {r.get('detail') or r.get('status')}")
    for f in findings:
        add(f.get("first_seen"), str(f.get("domain") or "detection"), "finding_recorded", str(f.get("asset") or ""),
            f"{f.get('state')} {f.get('rule_id')}: {f.get('title')}", finding_id=str(f.get("id") or ""))
        for e in _evidence(f):
            add(e.get("collected_at"), str(f.get("domain") or "evidence"), "evidence_collected", str(f.get("asset") or ""),
                f"{e.get('kind')}: {e.get('summary')}", finding_id=str(f.get("id") or ""),
                evidence_ref=str(e.get("id") or ""))
    for v in scan.get("verifications") or []:
        add(v.get("at"), "verification", "verification_attempt", "", f"{v.get('from_state')} -> {v.get('to_state')}: {v.get('reason')}",
            finding_id=str(v.get("finding_id") or ""), provenance="OBSERVED")
    events.sort(key=lambda e: (e["timestamp_epoch"], e["operation"], e["module"]))
    for i, ev in enumerate(events, 1):
        ev["id"] = f"EV-{i:05d}"
    return events


def filter_timeline(events: list[dict], *, module: str | None = None, asset: str | None = None,
                    finding_id: str | None = None, q: str | None = None) -> list[dict]:
    out = events
    if module:
        out = [e for e in out if e.get("module") == module]
    if asset:
        out = [e for e in out if asset.lower() in str(e.get("asset", "")).lower()]
    if finding_id:
        out = [e for e in out if e.get("finding_id") == finding_id]
    if q:
        needle = q.lower()
        out = [e for e in out if needle in " ".join(str(e.get(k, "")) for k in
                                                   ("module", "operation", "asset", "result", "finding_id", "evidence_ref")).lower()]
    return out


def provenance_summary(findings: Iterable[dict]) -> dict:
    counts: Counter[str] = Counter()
    for f in findings:
        for _, label in ((f.get("report") or {}).get("provenance") or {}).items():
            counts[str(label)] += 1
    return {k: counts.get(k, 0) for k in PROVENANCE_LEVELS}


def methodology_summary(findings: Iterable[dict]) -> dict:
    fs = list(findings)
    complete = sum(1 for f in fs if (f.get("report") or {}).get("discovery_complete"))
    return {
        "findings": len(fs),
        "complete_provenance": complete,
        "incomplete_provenance": len(fs) - complete,
        "note": ("Discovery provenance is built only from persisted scan records. "
                 "Incomplete provenance is reported explicitly rather than filled with assumptions."),
    }


def _epoch(value: Any) -> float | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _csv(value: Any) -> set[str]:
    if value in (None, ""):
        return set()
    return {x.strip().lower() for x in str(value).split(",") if x.strip()}


def apply_filters(findings: Iterable[dict], filters: dict | None) -> list[dict]:
    """Filter stored findings for report presentation. Never changes their state."""
    f = filters or {}
    out = list(findings)
    asset = str(f.get("asset") or "").strip().lower()
    if asset:
        out = [x for x in out if asset in (str(x.get("asset") or "") + " " + str(x.get("component") or "")).lower()]
    states, sevs, confs = _csv(f.get("state")), _csv(f.get("severity")), _csv(f.get("confidence"))
    if states:
        out = [x for x in out if str(x.get("state") or "").lower() in states]
    if sevs:
        out = [x for x in out if str(x.get("severity") or "").lower() in sevs]
    if confs:
        out = [x for x in out if str(x.get("confidence") or "").lower() in confs]
    since, until = _epoch(f.get("since")), _epoch(f.get("until"))
    if since is not None:
        out = [x for x in out if float(x.get("first_seen") or 0) >= since]
    if until is not None:
        out = [x for x in out if float(x.get("first_seen") or 0) <= until + (86399 if str(f.get("until", "")).count("-") == 2 and "T" not in str(f.get("until")) else 0)]
    return out


def selection_counts(scan: dict, findings: list[dict], template: str, filters: dict | None = None) -> dict:
    return {"template": template, "total_scan_findings": len(scan.get("findings", []) or []),
            "included_findings": len(findings),
            "filters": {k: v for k, v in (filters or {}).items() if v not in (None, "")},
            "excluded_by_template_or_filter": len(scan.get("findings", []) or []) - len(findings)}


def redaction_status(findings: Iterable[dict]) -> dict:
    total = suspect = 0
    for f in findings:
        for e in _evidence(f):
            total += 1
            raw = (str(e.get("summary") or "") + " " + str(e.get("detail") or ""))
            if redact(raw) != raw[:1500]:
                suspect += 1
    return {"evidence_items": total, "items_with_redacted_values": suspect,
            "note": "Evidence is redacted when sealed at collection time; reports never display detected secret values."}
