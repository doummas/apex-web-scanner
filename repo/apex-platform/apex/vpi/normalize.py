"""Deterministic intelligence normalization.

Incoming advisories are reduced to one common vulnerability representation.
Extraction is heuristic and rule-based; every derived root-cause or remediation
field is explicitly marked ``reported_summary_unverified``. An automatically
generated summary is never promoted to a verified technical fact.
"""
from __future__ import annotations

import hashlib
import re
from .catalog import PATTERNS, pattern_for_cwe

_CWE_RE = re.compile(r"CWE-(\d+)", re.I)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("authz.cross_tenant", ("cross-tenant", "cross tenant", "tenant isolation", "tenant boundary", "another tenant")),
    ("authz.idor", ("idor", "insecure direct object", "object reference")),
    ("authz.ui_api_mismatch", ("ui and api", "ui/api", "permission mismatch", "hidden button", "client-side only")),
    ("authz.missing_function_auth", ("missing function", "function-level", "broken function level", "bfla")),
    ("authz.rbac_mismatch", ("role-based", "rbac", "role permission", "role mismatch")),
    ("authz.sensitive_property", ("sensitive data exposure", "sensitive property", "excessive data exposure", "password hash exposed")),
    ("authz.stale_token", ("revoked token", "stale token", "token still valid", "token not revoked")),
    ("authz.revoked_session", ("session survives", "session not invalidated", "account deletion", "disabled account")),
    ("authz.legacy_endpoint", ("legacy endpoint", "legacy api", "v1 endpoint")),
    ("resource.unbounded_decompression", ("decompression bomb", "zip bomb", "unbounded decompression", "gzip bomb")),
    ("resource.recursive_parser", ("recursive parser", "recursion", "stack exhaustion")),
    ("resource.sparse_array_allocation", ("sparse array", "sparse-array")),
    ("resource.deeply_nested_input", ("deeply nested", "nested json", "nested xml", "nesting depth")),
    ("resource.algorithmic_complexity", ("algorithmic complexity", "redos", "catastrophic backtracking", "quadratic")),
    ("content.unsafe_svg_processing", ("svg", "xss via svg")),
    ("content.xml_processing", ("xxe", "xml external entity", "external entity")),
    ("content.markdown_raw_html", ("markdown",)),
    ("content.mermaid_diagram_rendering", ("mermaid",)),
    ("content.pdf_rendering", ("pdf",)),
    ("content.file_upload", ("file upload", "upload", "content-type confusion")),
    ("content.csp_interaction", ("content-security-policy", "csp", "content security policy")),
    ("content.html_sanitizer_mismatch", ("sanitizer", "sanitize", "html injection", "stored xss", "reflected xss", "cross-site scripting")),
    ("protocol.ipv4_mapped_ipv6", ("ipv4-mapped", "ipv4 mapped", "::ffff")),
    ("protocol.ipv6_normalization", ("ipv6", "ipv6 normalization", "embedded ipv4", "teredo", "6to4")),
    ("protocol.ssrf_protection", ("ssrf", "server-side request forgery", "server side request forgery")),
    ("protocol.redirect_handling", ("open redirect", "redirect", "redirect_uri")),
    ("protocol.http_https_transition", ("http to https", "https to http", "scheme downgrade", "secure flag", "connection identity")),
    ("protocol.credential_propagation", ("credential leak", "authorization header forwarded", "cookie forwarded", "cross-origin redirect")),
    ("protocol.url_parsing", ("url parser", "url parsing", "parser differential", "host confusion")),
    ("protocol.path_canonicalization", ("path traversal", "directory traversal", "encoded path", "path canonicalization")),
    ("protocol.unicode_normalization", ("unicode normalization", "homoglyph", "fullwidth")),
    ("logic.concurrency_state", ("race condition", "toctou", "concurrent", "double spend", "double-spend")),
    ("logic.refund_handling", ("refund",)),
    ("logic.coupon_discount", ("coupon", "discount", "promo code")),
    ("logic.account_recovery", ("password reset", "account recovery", "reset token", "recovery token")),
    ("logic.duplicate_financial_operation", ("duplicate payment", "double charge", "duplicate transaction", "idempotency")),
    ("logic.workflow_state_violation", ("workflow", "state machine", "state transition", "approval bypass")),
    ("patch.incomplete_fix", ("incomplete fix", "incomplete patch", "bypass the fix", "patch bypass", "insufficient fix")),
    ("patch.variant_detection", ("variant", "same root cause", "similar component", "elsewhere in the codebase")),
]


def _key(pattern: str) -> str:
    return hashlib.sha1(pattern.encode()).hexdigest()[:12].upper()


def _cwes(raw: dict) -> list[str]:
    out: list[str] = []
    for x in raw.get("cwe") or []:
        m = _CWE_RE.search(str(x))
        if m:
            out.append(f"CWE-{m.group(1)}")
    for field in ("summary", "title", "description", "technical_description"):
        for m in _CWE_RE.finditer(str(raw.get(field) or "")):
            cid = f"CWE-{m.group(1)}"
            if cid not in out:
                out.append(cid)
    return list(dict.fromkeys(out))


def _choose_pattern(raw: dict, cwes: list[str], text: str) -> tuple[str, str]:
    """Return (detection pattern, basis). A specific phrase beats a generic CWE."""
    low = text.lower()
    best: tuple[int, str] | None = None
    for pattern, words in _KEYWORDS:
        for w in words:
            if w in low:
                score = len(w)
                if best is None or score > best[0]:
                    best = (score, pattern)
    # A keyword of at least six characters is specific enough to separate
    # manifestations that share one broad CWE (for example cross-tenant access,
    # IDOR and UI/API permission mismatch all commonly carry CWE-639/CWE-863).
    if best and best[0] >= 6:
        return best[1], f"keyword:{best[0]}"
    for cwe in cwes:
        p = pattern_for_cwe(cwe)
        if p:
            return p, f"cwe:{cwe}"
    if best:
        return best[1], "keyword"
    return "resource.incomplete_resource_limits", "default"


def root_cause_signature(family: str) -> str:
    return f"root-cause:{family}"


def pattern_id_for_family(family: str) -> str:
    return "VPI-PAT-" + _key(family)


def normalize_record(raw: dict) -> dict:
    """Convert one source record into the common VPI vulnerability representation."""
    title = str(raw.get("title") or raw.get("summary") or raw.get("external_id") or "Untitled record")[:500]
    summary = str(raw.get("summary") or raw.get("description") or "")[:8000]
    technical = str(raw.get("technical_description") or raw.get("details") or "")[:8000]
    raw_root = str(raw.get("root_cause") or "")[:1000]
    text = " ".join([title, summary, technical, raw_root, " ".join(raw.get("affected_products") or raw.get("products") or [])])
    cwes = _cwes(raw)
    pattern, basis = _choose_pattern(raw, cwes, text)
    meta = PATTERNS[pattern]
    engine = meta["engine"]
    family = meta["family"]
    pattern_id = pattern_id_for_family(family)
    products = [str(p)[:160] for p in (raw.get("affected_products") or raw.get("products") or [])][:30]

    component = raw.get("affected_component") or {
        "A": "API/object authorization layer", "B": "Input parser or resource-processing pipeline",
        "C": "Content rendering and sanitization pipeline", "D": "URL/address canonicalization and request policy layer",
        "E": "Stateful business workflow", "F": "Patched component and related callers",
    }[engine]
    boundary = {
        "A": "Tenant, role and object ownership boundary", "B": "Parser resource boundary (CPU, memory, depth, steps)",
        "C": "Untrusted content to browser/rendering trust boundary", "D": "Network address, origin and parser trust boundary",
        "E": "Transactional workflow and business-invariant boundary", "F": "Security boundary addressed by the advisory patch",
    }[engine]
    input_source = {
        "A": "Authenticated API requests, UI actions and stored objects", "B": "Untrusted structured input or media supplied by a client",
        "C": "Uploaded or user-supplied content rendered in a browser or converter", "D": "URLs, hostnames, IP literals, redirects and DNS answers",
        "E": "State-changing API operations and concurrent client workflows", "F": "Patch diff, advisory references and related components",
    }[engine]
    weakness = {
        "A": "Authorization decision is missing, inconsistent or applied to the wrong identity/object",
        "B": "Input complexity is not bounded before or during parsing",
        "C": "Validation, sanitization, output encoding and browser policy disagree about the content type or origin",
        "D": "Security checks use a different representation than the one actually used to connect or route",
        "E": "Operation state, idempotency or actor permission is not enforced atomically",
        "F": "Remediation does not cover every path, component or variant of the root cause",
    }[engine]
    auth_context = {
        "A": "Authorization context is central: role, tenant, object owner and credential state matter.",
        "B": "Any caller able to submit input can trigger the parser; authorization does not reduce resource impact.",
        "C": "Untrusted content crosses into a rendering context with different encoding and origin rules.",
        "D": "The caller controls a URL, host or address that the server later resolves or connects to.",
        "E": "An authenticated or anonymous actor repeats or sequences operations to escape the intended workflow.",
        "F": "Review access to the patch and affected component; no live exploitation is required.",
    }[engine]
    conditions = {
        "A": ["a valid test identity or observed authorization decision", "an object or function covered by the policy"],
        "B": ["an input accepted by the parser or media processor", "a measurable resource budget for that input class"],
        "C": ["untrusted content accepted by the processing pipeline", "an output context that interprets active markup or embeds"],
        "D": ["an attacker-controlled URL, host or address", "a server-side fetch, redirect or origin decision"],
        "E": ["a state-changing operation that can be repeated or raced", "a documented policy for the workflow"],
        "F": ["the original advisory or patch reference", "the affected component and its related callers"],
    }[engine]
    impact = raw.get("impact") or {
        "A": "Unauthorized read or change across role, tenant or object boundaries.",
        "B": "Availability loss or resource exhaustion from bounded parsing work.",
        "C": "Script execution, content injection or policy bypass in the browser or renderer.",
        "D": "Requests to restricted networks, origin confusion or credential leakage.",
        "E": "Duplicate financial effects, state corruption or workflow bypass.",
        "F": "The vulnerability remains exploitable through an incomplete fix or variant.",
    }[engine]
    remediation = raw.get("remediation") or meta["remediation"]
    root_cause = raw_root or (f"Inferred from the advisory classification: {weakness}. "
                              "This is a normalization hypothesis, not a verified technical root cause.")
    false_pos = raw.get("false_positive_conditions") or [
        "the advisory summary is incomplete or wrong",
        "a compensating control exists outside the observed path",
        "the observation was collected without the required context or authorization",
    ]
    if isinstance(false_pos, str):
        false_pos = [false_pos]
    required_conditions = raw.get("required_conditions") or conditions
    if isinstance(required_conditions, str):
        required_conditions = [required_conditions]
    explicit_source = bool(cwes) or raw.get("root_cause") or raw.get("technical_description")
    confidence = raw.get("confidence") or ("high" if explicit_source and basis.startswith("cwe:") else "medium" if explicit_source or basis == "keyword" else "low")
    if confidence not in ("high", "medium", "low"):
        confidence = "low"
    detection_opportunity = (f"Run {meta['rule_id']} ({meta['name']}) in Engine {engine} against a safe bounded observation bundle; "
                             "connect matching findings to this pattern and its regression fixtures.")
    evidence_level = raw.get("evidence_level") or ("confirmed_vulnerability" if raw.get("official") or raw.get("kev") else "research_hypothesis")
    if evidence_level not in ("confirmed_vulnerability", "research_hypothesis", "potential_pattern"):
        evidence_level = "research_hypothesis"
    return {
        "vulnerability_class": pattern,
        "pattern_name": meta["name"],
        "vulnerability_family": family,
        "engine": engine,
        "detector": meta["detector"],
        "root_cause_family": family,
        "root_cause": root_cause,
        "root_cause_signature": root_cause_signature(family),
        "pattern_id": pattern_id,
        "detection_pattern": pattern,
        "suggested_rule_id": meta["rule_id"],
        "affected_component": component,
        "trust_boundary": boundary,
        "input_source": input_source,
        "validation_weakness": weakness,
        "authorization_context": auth_context,
        "required_conditions": list(required_conditions)[:20],
        "impact": impact,
        "remediation_pattern": remediation,
        "detection_opportunity": detection_opportunity,
        "false_positive_conditions": list(false_pos)[:20],
        "cwe": cwes or list(meta["cwe"]),
        "affected_products": products,
        "references": [str(r)[:500] for r in (raw.get("references") or [])][:40],
        "confidence": confidence,
        "extraction_basis": basis,
        "fact_status": "reported_summary_unverified",
        "evidence_level": evidence_level,
        "triage": {
            "confirmed_vulnerability": "Published vulnerability record from an official source. Technical root cause text is still reported, not independently verified by APEX.",
            "research_hypothesis": "Research or disclosed-report hypothesis. It is not counted as a confirmed vulnerability.",
            "potential_pattern": "Derived pattern. It describes a class of weakness, not a confirmed instance.",
        }[evidence_level],
        "note": "Derived fields are deterministic hypotheses. A summary is not a verified technical fact.",
    }


def extract_external_id(raw: dict) -> str:
    for k in ("external_id", "id", "cve_id", "osv_id", "ghsa_id", "report_id"):
        if raw.get(k):
            return str(raw[k])
    cve = _CVE_RE.search(str(raw.get("title") or "") + " " + str(raw.get("summary") or ""))
    return cve.group(0).upper() if cve else hashlib.sha1(str(raw).encode()).hexdigest()[:16]

