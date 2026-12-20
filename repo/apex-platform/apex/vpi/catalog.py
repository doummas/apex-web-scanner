"""Built-in VPI pattern catalogue and safe synthetic fixture builders.

A pattern entry is the bridge between a normalized root cause and a detection
engine. Fixtures contain *observations*, not exploits. They are local,
deterministic and safe; no engine performs network requests or allocates
attacker-controlled resources.
"""
from __future__ import annotations

from typing import Any

AUTHZ = [
    ("authz.ui_api_mismatch", "VPI-AUTHZ-001", "UI and API authorization mismatch", ["CWE-863"], "high", "Enforce the same server-side permission check for UI actions and API operations."),
    ("authz.cross_tenant", "VPI-AUTHZ-002", "Cross-tenant object access", ["CWE-639", "CWE-284"], "critical", "Bind every object query to the authenticated tenant and verify ownership server-side."),
    ("authz.idor", "VPI-AUTHZ-003", "Insecure direct object reference", ["CWE-639"], "high", "Authorize object access by owner or explicit grant on every request."),
    ("authz.rbac_mismatch", "VPI-AUTHZ-004", "Role permission matrix drift", ["CWE-863", "CWE-269"], "high", "Derive effective permissions from one reviewed role definition; remove undeclared grants."),
    ("authz.missing_function_auth", "VPI-AUTHZ-005", "Missing function-level authorization", ["CWE-862"], "high", "Require an explicit server-side permission for every privileged function."),
    ("authz.missing_object_auth", "VPI-AUTHZ-006", "Missing object-level authorization", ["CWE-639", "CWE-862"], "critical", "Check object ownership or grant after loading the object and before returning or changing it."),
    ("authz.sensitive_property", "VPI-AUTHZ-007", "Sensitive property exposure", ["CWE-200", "CWE-213"], "high", "Use response allowlists and never serialize credential, secret or internal fields."),
    ("authz.stale_token", "VPI-AUTHZ-008", "Stale API token after revocation", ["CWE-613"], "high", "Check revocation and expiry on every token use; invalidate server-side state."),
    ("authz.revoked_session", "VPI-AUTHZ-009", "Session survives account revocation", ["CWE-613", "CWE-384"], "high", "Invalidate sessions when an account is disabled or a credential is revoked."),
    ("authz.method_mismatch", "VPI-AUTHZ-010", "Authorization differs across HTTP methods", ["CWE-863"], "high", "Apply the same authorization policy to every HTTP method for a route."),
    ("authz.legacy_endpoint", "VPI-AUTHZ-011", "Legacy endpoint permission inconsistency", ["CWE-863", "CWE-1059"], "high", "Route legacy endpoints through the current authorization layer or retire them."),
    ("authz.permission_matrix", "VPI-AUTHZ-012", "Permission matrix violation", ["CWE-863"], "high", "Test the role/action matrix against the declared policy and deny by default."),
    ("authz.anonymous_nonce", "VPI-AUTHZ-013", "Anonymous access protected only by a public nonce", ["CWE-288", "CWE-306"], "high", "Replace public nonces with an authenticated, server-side authorization check."),
]
RESOURCE = [
    ("resource.cpu_consumption", "VPI-RES-001", "Excessive CPU consumption", ["CWE-400", "CWE-405"], "medium", "Bound CPU time per parse/request and reject inputs above the budget."),
    ("resource.memory_consumption", "VPI-RES-002", "Excessive memory consumption", ["CWE-400", "CWE-770"], "medium", "Bound memory allocation and input size before parsing."),
    ("resource.algorithmic_complexity", "VPI-RES-003", "Algorithmic complexity weakness", ["CWE-407"], "medium", "Use linear-time validation or cap parse steps for the input class."),
    ("resource.recursive_parser", "VPI-RES-004", "Recursive parser behaviour", ["CWE-674"], "medium", "Use an iterative parser or enforce a strict recursion depth limit."),
    ("resource.deeply_nested_input", "VPI-RES-005", "Deeply nested input processing", ["CWE-674", "CWE-400"], "medium", "Reject nesting above a documented limit before allocating structures."),
    ("resource.sparse_array_allocation", "VPI-RES-006", "Sparse-array allocation issue", ["CWE-770"], "medium", "Allocate from actual element count, not from attacker-supplied index or length."),
    ("resource.expensive_reference_resolution", "VPI-RES-007", "Expensive reference resolution", ["CWE-407", "CWE-400"], "medium", "Cache or bound reference resolution and reject cycles."),
    ("resource.malformed_media_processing", "VPI-RES-008", "Malformed media processing", ["CWE-20", "CWE-400"], "medium", "Reject malformed media early and enforce a media processing budget."),
    ("resource.unbounded_decompression", "VPI-RES-009", "Unbounded decompression", ["CWE-409"], "high", "Limit decompressed size and ratio before reading the stream."),
    ("resource.missing_execution_budget", "VPI-RES-010", "Missing execution budget", ["CWE-400", "CWE-770"], "medium", "Enforce CPU, memory, step and wall-clock budgets for every parser."),
    ("resource.incomplete_resource_limits", "VPI-RES-011", "Incomplete resource limits", ["CWE-400", "CWE-770"], "medium", "Define and enforce a complete limit set: CPU, memory, depth and steps."),
]
CONTENT = [
    ("content.unsafe_svg_processing", "VPI-CNT-001", "Unsafe SVG processing", ["CWE-79", "CWE-116"], "high", "Sanitize SVG with an allowlist and serve it as an inactive image with a restrictive CSP."),
    ("content.html_sanitizer_mismatch", "VPI-CNT-002", "HTML sanitizer mismatch", ["CWE-79", "CWE-116"], "high", "Use a maintained allowlist sanitizer after parsing and encode at the output boundary."),
    ("content.markdown_raw_html", "VPI-CNT-003", "Markdown raw HTML rendering", ["CWE-79"], "high", "Disable raw HTML or sanitize rendered Markdown before insertion into the page."),
    ("content.mermaid_diagram_rendering", "VPI-CNT-004", "Mermaid and diagram renderer injection", ["CWE-79"], "high", "Use strict renderer security, disable HTML labels and sanitize diagram output."),
    ("content.xml_processing", "VPI-CNT-005", "XML external entity processing", ["CWE-611"], "high", "Disable DTD and external entity resolution in the XML parser."),
    ("content.file_upload", "VPI-CNT-006", "Upload content-type mismatch", ["CWE-434", "CWE-436"], "high", "Sniff content, enforce an allowlist and store uploads outside executable paths."),
    ("content.image_conversion", "VPI-CNT-007", "Image conversion to active content", ["CWE-79", "CWE-436"], "medium", "Re-encode images to a safe raster type and never serve converted output as HTML."),
    ("content.video_processing", "VPI-CNT-008", "Unsafe video processing embed", ["CWE-79", "CWE-829"], "medium", "Sandbox third-party players and allowlist embed origins."),
    ("content.pdf_rendering", "VPI-CNT-009", "PDF rendering with active content", ["CWE-79", "CWE-829"], "medium", "Strip JavaScript/OpenAction/Launch from untrusted PDFs and isolate the renderer."),
    ("content.third_party_embed", "VPI-CNT-010", "Unsafe third-party embed", ["CWE-829", "CWE-1021"], "medium", "Allowlist embed origins, use HTTPS and apply sandbox attributes."),
    ("content.browser_rendering", "VPI-CNT-011", "Browser-side rendering trust-boundary escape", ["CWE-79"], "high", "Encode untrusted content for the browser context and avoid DOM sinks."),
    ("content.csp_interaction", "VPI-CNT-012", "Weak CSP for rendered untrusted content", ["CWE-693", "CWE-79"], "high", "Deploy a nonce/hash-based CSP and remove unsafe-inline and wildcards."),
]
PROTOCOL = [
    ("protocol.ipv4_mapped_ipv6", "VPI-PRO-001", "IPv4-mapped IPv6 restriction bypass", ["CWE-20", "CWE-918"], "high", "Extract embedded IPv4 addresses and re-check restrictions after canonicalization."),
    ("protocol.ipv6_embedded_ipv4", "VPI-PRO-002", "IPv6-embedded IPv4 handling gap", ["CWE-20", "CWE-918"], "high", "Handle 6to4 and Teredo embedded addresses in address policy checks."),
    ("protocol.ipv4_representation", "VPI-PRO-003", "Alternative IPv4 representation bypass", ["CWE-20", "CWE-918"], "high", "Parse numeric, octal and hex IPv4 forms to one canonical address before policy checks."),
    ("protocol.ipv6_normalization", "VPI-PRO-004", "IPv6 normalization gap", ["CWE-20", "CWE-918"], "high", "Normalize IPv6 with a standard parser and validate every embedded address."),
    ("protocol.url_parsing", "VPI-PRO-005", "URL parser differential", ["CWE-436", "CWE-918"], "high", "Use one strict URL parser and validate the same canonical fields at every hop."),
    ("protocol.scheme_normalization", "VPI-PRO-006", "Scheme normalization inconsistency", ["CWE-436"], "medium", "Lowercase and allowlist schemes before any security decision."),
    ("protocol.hostname_normalization", "VPI-PRO-007", "Hostname normalization inconsistency", ["CWE-436"], "medium", "Canonicalize hostnames and remove trailing dots before allowlist matching."),
    ("protocol.dns_resolution", "VPI-PRO-008", "DNS resolution allows restricted address", ["CWE-918"], "high", "Resolve once, validate every address and connect to the validated address."),
    ("protocol.redirect_handling", "VPI-PRO-009", "Redirect handling reaches restricted destination", ["CWE-918", "CWE-601"], "high", "Re-validate scheme, host and resolved address on every redirect hop."),
    ("protocol.http_https_transition", "VPI-PRO-010", "HTTP and HTTPS origin identity confusion", ["CWE-346", "CWE-918"], "medium", "Treat scheme as part of origin and never downgrade credentials or trust."),
    ("protocol.port_origin_validation", "VPI-PRO-011", "Port and origin validation gap", ["CWE-346"], "medium", "Include scheme, host and port in every origin comparison."),
    ("protocol.path_canonicalization", "VPI-PRO-012", "Path canonicalization inconsistency", ["CWE-22", "CWE-436"], "high", "Decode and canonicalize path separators once, then enforce root containment."),
    ("protocol.unicode_normalization", "VPI-PRO-013", "Unicode normalization inconsistency", ["CWE-436", "CWE-20"], "medium", "Normalize Unicode to a defined form before validation and authorization."),
    ("protocol.proxy_parsing", "VPI-PRO-014", "Proxy and application parsing difference", ["CWE-436"], "high", "Reject ambiguous requests and validate the canonical request at both layers."),
    ("protocol.credential_propagation", "VPI-PRO-015", "Credential propagation across origins", ["CWE-522", "CWE-346"], "high", "Never forward credentials to a different origin or across a scheme downgrade."),
    ("protocol.ssrf_protection", "VPI-PRO-016", "SSRF protection bypass", ["CWE-918"], "high", "Deny private, loopback, link-local and metadata ranges after canonicalization and DNS resolution."),
    ("protocol.allowlist_bypass", "VPI-PRO-017", "Allowlist bypass through canonicalization", ["CWE-918", "CWE-436"], "high", "Match the allowlist against the canonical destination actually connected to."),
]
LOGIC = [
    ("logic.duplicate_financial_operation", "VPI-LOG-001", "Duplicate financial operation", ["CWE-837", "CWE-362"], "high", "Make the operation idempotent and enforce a unique operation reference."),
    ("logic.missing_idempotency", "VPI-LOG-002", "Missing idempotency on repeated operations", ["CWE-837"], "medium", "Require and persist an idempotency key for state-changing operations."),
    ("logic.refund_handling", "VPI-LOG-003", "Incorrect refund handling", ["CWE-840", "CWE-837"], "high", "Track refunds per payment and reject totals above the paid amount."),
    ("logic.workflow_state_violation", "VPI-LOG-004", "Workflow state violation", ["CWE-841"], "high", "Enforce allowed transitions in one transactional state machine."),
    ("logic.coupon_discount", "VPI-LOG-005", "Coupon and discount inconsistency", ["CWE-840"], "medium", "Validate coupon limits and single-use consumption atomically."),
    ("logic.unauthorized_workflow_transition", "VPI-LOG-006", "Unauthorized workflow transition", ["CWE-862", "CWE-841"], "high", "Authorize the actor for the specific transition before changing state."),
    ("logic.quantity_pricing", "VPI-LOG-007", "Quantity and pricing validation gap", ["CWE-840", "CWE-20"], "medium", "Recalculate totals server-side from validated quantity, unit price and discount."),
    ("logic.repeated_api_operation", "VPI-LOG-008", "Repeated API operation side effects", ["CWE-837"], "medium", "Detect repeated side-effecting calls and collapse them with idempotency."),
    ("logic.concurrency_state", "VPI-LOG-009", "Concurrency state inconsistency", ["CWE-362"], "high", "Use atomic conditional updates or transactions with row locks."),
    ("logic.account_recovery", "VPI-LOG-010", "Account recovery workflow weakness", ["CWE-640", "CWE-613"], "high", "Use single-use, short-lived recovery tokens and bind the session to the recovered account."),
]
PATCH = [
    ("patch.incomplete_fix", "VPI-PAT-001", "Incomplete security fix", ["CWE-1059", "CWE-20"], "high", "Fix every path that reaches the sink, then add regression coverage for the root property."),
    ("patch.boundary_mismatch", "VPI-PAT-002", "Patch does not cover the trust boundary", ["CWE-1059", "CWE-284"], "high", "Move the fix to the shared trust boundary so all callers are covered."),
    ("patch.component_mismatch", "VPI-PAT-003", "Patch component mismatch", ["CWE-1059"], "medium", "Verify the patched component is the one that processes untrusted input."),
    ("patch.variant_detection", "VPI-PAT-004", "Vulnerability variant remains", ["CWE-1059", "CWE-20"], "high", "Search related components for the same root cause and fix all variants."),
    ("patch.regression_coverage", "VPI-PAT-005", "Regression test does not catch the defect", ["CWE-1059"], "medium", "Add positive and negative fixture tests covering the root cause and variants."),
    ("patch.original_poc_reuse", "VPI-PAT-006", "Blind reuse of original proof of concept", ["CWE-1059"], "medium", "Test the root-cause property with safe fixtures rather than replaying the original payload."),
    ("patch.variant_rule_connection", "VPI-PAT-007", "Vulnerability not connected to detection rules", ["CWE-1059"], "medium", "Map the vulnerability to APEX engines, rules and regression tests."),
]

DETECTOR_OF = {"A": "authorization.matrix", "B": "resource.complexity", "C": "content.pipeline", "D": "protocol.canonicalization",
               "E": "logic.state_machine", "F": "patch.regression"}
CATEGORY_OF = {"A": "authorization", "B": "resource-complexity", "C": "content-trust-boundary", "D": "protocol-canonicalization",
               "E": "business-logic", "F": "patch-regression"}
FAMILY_OF = {"A": "authorization-check-gap", "B": "unbounded-resource-handling", "C": "content-trust-boundary-gap",
             "D": "canonicalization-validation-gap", "E": "workflow-invariant-gap", "F": "incomplete-remediation"}
CWE_FOR = {}


PATTERNS: dict[str, dict] = {}
for _group, _engine in ((AUTHZ, "A"), (RESOURCE, "B"), (CONTENT, "C"), (PROTOCOL, "D"), (LOGIC, "E"), (PATCH, "F")):
    for _key, _rid, _name, _cwe, _sev, _rem in _group:
        PATTERNS[_key] = {"pattern": _key, "rule_id": _rid, "name": _name, "cwe": _cwe, "severity": _sev,
                          "remediation": _rem, "engine": _engine, "detector": DETECTOR_OF[_engine],
                          "category": CATEGORY_OF[_engine], "family": FAMILY_OF[_engine], "remediation_pattern": _rem}
        CWE_FOR[_key] = _cwe


def pattern_for_cwe(cwe: str) -> str | None:
    """Deterministic mapping from a CWE to the most relevant detection pattern."""
    table = {
        "CWE-639": "authz.missing_object_auth", "CWE-862": "authz.missing_function_auth", "CWE-863": "authz.permission_matrix",
        "CWE-269": "authz.rbac_mismatch", "CWE-200": "authz.sensitive_property", "CWE-213": "authz.sensitive_property",
        "CWE-613": "authz.stale_token", "CWE-384": "authz.revoked_session", "CWE-284": "authz.cross_tenant",
        "CWE-407": "resource.algorithmic_complexity", "CWE-674": "resource.recursive_parser", "CWE-409": "resource.unbounded_decompression",
        "CWE-770": "resource.incomplete_resource_limits", "CWE-400": "resource.incomplete_resource_limits",
        "CWE-79": "content.browser_rendering", "CWE-116": "content.html_sanitizer_mismatch", "CWE-611": "content.xml_processing",
        "CWE-434": "content.file_upload", "CWE-436": "protocol.url_parsing", "CWE-829": "content.third_party_embed",
        "CWE-1021": "content.third_party_embed", "CWE-918": "protocol.ssrf_protection", "CWE-601": "protocol.redirect_handling",
        "CWE-346": "protocol.port_origin_validation", "CWE-22": "protocol.path_canonicalization", "CWE-20": "resource.deeply_nested_input",
        "CWE-837": "logic.duplicate_financial_operation", "CWE-840": "logic.quantity_pricing", "CWE-841": "logic.workflow_state_violation",
        "CWE-362": "logic.concurrency_state", "CWE-640": "logic.account_recovery", "CWE-1059": "patch.incomplete_fix",
        "CWE-522": "protocol.credential_propagation", "CWE-693": "content.csp_interaction",
    }
    return table.get(str(cwe).upper())


# ---------------------------------------------------------------------------
# Fixture builders: one positive and one negative observation bundle each
# ---------------------------------------------------------------------------
_LIMITS = {"max_cpu_ms": 50, "max_memory_mb": 32, "max_depth": 16, "max_steps": 5000, "max_nodes": 5000, "max_expansion_ratio": 20}
_SAFE_LIMITS = dict(_LIMITS)


def _a(pattern: str, pos: bool) -> dict:
    if pattern == "authz.ui_api_mismatch":
        return {"policy": {"role": "viewer", "action": "delete", "expected": "deny"}, "ui": {"visible": False}, "api": {"status": 200 if pos else 403},
                "source": "fixture://authz/ui-api"}
    if pattern in ("authz.cross_tenant", "authz.idor", "authz.missing_object_auth"):
        req = {"actor": {"id": "user-a", "tenant": "tenant-a", "role": "viewer"}, "object": {"id": "obj-1", "owner": "user-a", "tenant": "tenant-a", "required_role": "admin"},
               "status": 403, "delegated": False}
        if pos and pattern == "authz.cross_tenant":
            req.update({"object": {"id": "obj-b", "owner": "user-b", "tenant": "tenant-b"}, "status": 200})
        elif pos and pattern == "authz.idor":
            req.update({"object": {"id": "obj-b", "owner": "user-b", "tenant": "tenant-a", "required_role": "viewer"}, "status": 200})
        elif pos:
            req.update({"object": {"id": "obj-b", "owner": "user-b", "tenant": "tenant-b", "required_role": "admin"}, "status": 200})
        else:
            req["object"] = {**req["object"], "required_role": "viewer"}
        return {"request": req, "source": "fixture://authz/object"}
    if pattern == "authz.rbac_mismatch":
        return {"role": "viewer", "declared_permissions": ["read"], "effective_permissions": ["read", "delete"] if pos else ["read"], "source": "fixture://authz/rbac"}
    if pattern == "authz.missing_function_auth":
        return {"role": "viewer", "required_role": "admin", "request": {"role": "viewer", "required_role": "admin", "action": "export-all", "status": 200 if pos else 403},
                "source": "fixture://authz/function"}
    if pattern == "authz.sensitive_property":
        fields = ["id", "name", "email"] + (["password_hash"] if pos else [])
        return {"endpoint": "/api/users/me", "role": "viewer", "audience": "customer", "sensitive_fields": ["password_hash", "mfa_secret", "api_key"],
                "returned_fields": fields, "allowed_fields": ["id", "name", "email"], "source": "fixture://authz/properties"}
    if pattern in ("authz.stale_token", "authz.revoked_session"):
        cred = {"revoked_at": 1000, "now": 1100, "expires_at": 5000, "state": "active", "status_after": 401, "account_disabled": False}
        if pattern == "authz.revoked_session":
            cred.update({"session_revoked_at": 1000, "account_disabled": True if pos else False})
        if pos:
            cred["status_after"] = 200
        return {"credential": cred, "request": {"at": 1100, "status": cred["status_after"]}, "source": "fixture://authz/credential"}
    if pattern == "authz.method_mismatch":
        rows = [{"method": "GET", "status": 403}, {"method": "POST", "status": 200} if pos else {"method": "POST", "status": 403}]
        return {"path": "/api/orders", "role": "viewer", "observations": rows, "source": "fixture://authz/methods"}
    if pattern == "authz.legacy_endpoint":
        return {"role": "viewer", "modern_endpoint": "/api/v2/orders", "legacy_endpoint": "/api/v1/orders", "modern_status": 403,
                "legacy_status": 200 if pos else 403, "source": "fixture://authz/legacy"}
    if pattern == "authz.anonymous_nonce":
        return {"request": {"anonymous": True, "status": 200 if pos else 401, "action": "export-all", "nonce": "public-page-nonce",
                            "nonce_public": True, "nonce_source": "/index.html", "required_auth": True},
                "source": "fixture://authz/nonce"}
    row = {"identity": "viewer", "role": "viewer", "expected": "deny", "status": 200 if pos else 403, "action": "delete-order", "method": "DELETE"}
    return {"identity": {"id": "viewer", "role": "viewer"}, "policy": {"expected": "deny"}, "observations": [row], "source": "fixture://authz/matrix"}


def _b(pattern: str, pos: bool) -> dict:
    m = {"elapsed_ms": 5.0, "peak_memory_mb": 2.0, "parse_steps": 100, "recursion_depth": 2, "allocated_nodes": 20, "expansion_ratio": 1.0, "budget_enforced": True}
    inp = {"kind": "json", "nesting_depth": 3, "declared_size": 1000, "actual_size": 1000, "malformed": False, "accepted": True}
    limits = dict(_SAFE_LIMITS)
    if pos:
        if pattern in ("resource.cpu_consumption", "resource.algorithmic_complexity", "resource.expensive_reference_resolution"):
            m.update({"elapsed_ms": 400.0, "parse_steps": 40000})
        elif pattern in ("resource.memory_consumption", "resource.sparse_array_allocation", "resource.unbounded_decompression"):
            m.update({"peak_memory_mb": 128.0, "allocated_nodes": 20000, "expansion_ratio": 80.0})
        elif pattern in ("resource.recursive_parser", "resource.deeply_nested_input"):
            inp["nesting_depth"] = 40
            m["recursion_depth"] = 64
        elif pattern == "resource.malformed_media_processing":
            inp.update({"kind": "media", "malformed": True, "accepted": True})
            limits["max_media_ms"] = 100
            m["elapsed_ms"] = 250.0
        elif pattern == "resource.missing_execution_budget":
            m["budget_enforced"] = False
        elif pattern == "resource.incomplete_resource_limits":
            limits = {"max_cpu_ms": 50}
            m["budget_enforced"] = True
    return {"input": inp, "measurement": m, "limits": limits, "source": "fixture://resource/bounded-measurement"}


class _D(dict):
    """Small dict with attribute access used only to keep fixture builders compact."""
    def __getattr__(self, key):
        if key.startswith("__"):
            raise AttributeError(key)
        return self[key]

    __setattr__ = dict.__setitem__


def _c(pattern: str, pos: bool) -> dict:
    d = _D(source="fixture://content/pipeline")
    safe_body = "<p>Reviewed content</p>"
    if pattern == "content.unsafe_svg_processing":
        d.input = {"kind": "svg", "body": "<svg onload=alert(1)><script>alert(2)</script></svg>" if pos else "<svg><rect width='2' height='2'/></svg>"}
        d.output = {"content_type": "image/svg+xml", "body": d.input["body"]}
        d.pipeline = {"stages": ["validate", "sanitize"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "none"}
    elif pattern == "content.html_sanitizer_mismatch":
        d.input = {"kind": "html", "body": "<img src=x onerror=alert(1)>" if pos else "<p>hello</p>"}
        d.output = {"content_type": "text/html", "body": d.input["body"]}
        d.pipeline = {"stages": ["validate"] if pos else ["validate", "sanitize", "encode"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "none" if pos else "html"}
    elif pattern == "content.markdown_raw_html":
        d.input = {"kind": "markdown", "allows_raw_html": True, "body": "# Title\n<script>alert(1)</script>" if pos else "# Title\n**safe**"}
        d.output = {"content_type": "text/html", "body": "<h1>Title</h1><script>alert(1)</script>" if pos else "<h1>Title</h1><p><strong>safe</strong></p>"}
        d.pipeline = {"stages": ["validate", "render"], "sanitizer": "none", "output_encoding": "html"}
    elif pattern == "content.mermaid_diagram_rendering":
        d.input = {"kind": "mermaid", "body": "graph TD; A-->B" if not pos else "graph TD; A-->B; click A callback"}
        d.output = {"content_type": "text/html", "body": "<svg><script>alert(1)</script></svg>" if pos else "<svg><g><rect/></g></svg>"}
        d.pipeline = {"stages": ["validate", "render"], "sanitizer": "none" if pos else "allowlist", "renderer_security_level": "loose" if pos else "strict"}
    elif pattern == "content.xml_processing":
        d.input = {"kind": "xml", "body": '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' if pos else "<x>safe</x>"}
        d.output = {"content_type": "application/xml", "body": "<x>resolved</x>" if pos else "<x>safe</x>"}
        d.pipeline = {"stages": ["validate", "parse"], "sanitizer": "none", "resolve_external_entities": pos}
    elif pattern == "content.file_upload":
        d.input = {"kind": "upload", "declared_type": "image/png", "body": "GIF89a<script>alert(1)</script>" if pos else "GIF89a-safe"}
        d.output = {"content_type": "text/html" if pos else "image/png", "body": "<script>alert(1)</script>" if pos else "GIF89a-safe"}
        d.pipeline = {"stages": ["validate", "store"], "sanitizer": "none", "accepted": True, "content_type_enforced": not pos}
        d.output["sniffed_type"] = "text/html" if pos else "image/png"
    elif pattern == "content.image_conversion":
        d.input = {"kind": "image", "body": "GIF89a"}
        d.output = {"content_type": "text/html" if pos else "image/png", "body": "<script>alert(1)</script>" if pos else "PNG-safe"}
        d.pipeline = {"stages": ["validate", "convert"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "none" if pos else "binary"}
    elif pattern == "content.video_processing":
        d.input = {"kind": "video", "body": "synthetic-video"}
        d.output = {"content_type": "text/html", "body": '<iframe src="https://video.example/embed/1"></iframe>' if pos else "<video controls></video>"}
        d.pipeline = {"stages": ["validate", "transcode"], "sanitizer": "none", "sandboxed": not pos}
    elif pattern == "content.pdf_rendering":
        d.input = {"kind": "pdf", "body": "%PDF-1.7 synthetic"}
        d.output = {"content_type": "application/pdf", "body": "%PDF-1.7 /OpenAction /JavaScript alert(1)" if pos else "%PDF-1.7 benign"}
        d.pipeline = {"stages": ["validate", "render"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "binary"}
    elif pattern == "content.third_party_embed":
        d.input = {"kind": "embed", "url": "http://third-party.example/widget" if pos else "https://trusted.example/widget"}
        d.output = {"content_type": "text/html", "url": d.input["url"], "body": '<iframe src="' + d.input["url"] + '"></iframe>'}
        d.pipeline = {"stages": ["validate", "render"], "sanitizer": "none", "sandboxed": not pos}
    elif pattern == "content.browser_rendering":
        d.input = {"kind": "html", "body": '<img src=x onerror=alert(1)>' if pos else "<p>safe</p>"}
        d.output = {"content_type": "text/html", "body": d.input["body"]}
        d.browser = {"script_executed": pos, "origin": "https://app.example"}
        d.pipeline = {"stages": ["validate"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "none" if pos else "html"}
    else:  # csp_interaction
        d.input = {"kind": "html", "body": '<img src=x onerror=alert(1)>' if pos else "<p>safe</p>"}
        d.output = {"content_type": "text/html", "body": d.input["body"]}
        d.pipeline = {"stages": ["validate"], "sanitizer": "none" if pos else "allowlist", "output_encoding": "none" if pos else "html"}
        d.headers = {"content_security_policy": "" if pos else "default-src 'self'; script-src 'nonce-abc123'"}
    return d


def _d(pattern: str, pos: bool) -> dict:
    d: dict[str, Any] = {"source": "fixture://protocol/canonicalization",
                         "input": {"host": "93.184.216.34"}, "canonical": {"host": "93.184.216.34", "address": "93.184.216.34"},
                         "request": {"allowed": True, "origin": "https://app.example", "target_origin": "https://app.example", "credentials_forwarded": False},
                         "allowlist": {"schemes": ["http", "https"], "origins": ["https://app.example"]}, "dns": {"addresses": ["93.184.216.34"]},
                         "parser_a": {"scheme": "https", "host": "app.example", "port": 443, "path": "/docs"},
                         "parser_b": {"scheme": "https", "host": "app.example", "port": 443, "path": "/docs"}}
    if not pos:
        if pattern in ("protocol.http_https_transition", "protocol.credential_propagation"):
            d["request"].update({"origin": "https://app.example", "target_origin": "https://app.example"})
        return d
    if pattern in ("protocol.ipv4_mapped_ipv6", "protocol.ssrf_protection"):
        d.update({"input": {"host": "[::ffff:127.0.0.1]"}, "canonical": {"host": "::ffff:127.0.0.1", "address": "::ffff:127.0.0.1", "url": "http://[::ffff:127.0.0.1]/admin"}})
    elif pattern == "protocol.ipv6_embedded_ipv4":
        d.update({"input": {"host": "2002:7f00:1::1"}, "canonical": {"host": "2002:7f00:1::1", "address": "2002:7f00:1::1"}})
    elif pattern == "protocol.ipv4_representation":
        d.update({"input": {"host": "2130706433"}, "canonical": {"host": "127.0.0.1", "address": "127.0.0.1"}})
    elif pattern == "protocol.ipv6_normalization":
        d.update({"input": {"host": "[0:0:0:0:0:ffff:7f00:1]"}, "canonical": {"host": "::ffff:7f00:1", "address": "::ffff:7f00:1"}})
    elif pattern == "protocol.url_parsing":
        d["parser_a"].update({"host": "trusted.example", "path": "/api"})
        d["parser_b"].update({"host": "evil.example", "path": "/api"})
    elif pattern == "protocol.scheme_normalization":
        d["parser_a"]["scheme"] = "https"; d["parser_b"]["scheme"] = "http"
    elif pattern == "protocol.hostname_normalization":
        d["parser_a"]["host"] = "app.example."; d["parser_b"]["host"] = "app.example"
    elif pattern == "protocol.path_canonicalization":
        d["parser_a"]["path"] = "/admin/%2e%2e/secret"; d["parser_b"]["path"] = "/secret"
    elif pattern == "protocol.unicode_normalization":
        d["parser_a"]["path"] = "/\uff0e\uff0e/admin"; d["parser_b"]["path"] = "/../admin"
    elif pattern == "protocol.proxy_parsing":
        d["parser_a"].update({"host": "app.example", "port": 443}); d["parser_b"].update({"host": "app.example", "port": 8443, "path": "/admin"})
    elif pattern == "protocol.dns_resolution":
        d["dns"]["addresses"] = ["127.0.0.1"]
    elif pattern == "protocol.redirect_handling":
        d["request"].update({"followed_redirect": True, "redirect_cross_origin": True, "redirect_to_restricted": True, "final_url": "http://127.0.0.1/admin"})
    elif pattern == "protocol.http_https_transition":
        d["request"].update({"scheme_transition": "https_to_http", "treated_as_same_origin": True})
    elif pattern == "protocol.port_origin_validation":
        d["request"]["target_origin"] = "https://app.example:8443"
    elif pattern == "protocol.credential_propagation":
        d["request"].update({"target_origin": "http://app.example", "credentials_forwarded": True, "scheme_transition": "https_to_http"})
    else:  # allowlist_bypass
        d.update({"input": {"host": "0x7f000001"}, "canonical": {"host": "127.0.0.1", "address": "127.0.0.1"}})
    return d


def _e(pattern: str, pos: bool) -> dict:
    base = {"source": "fixture://logic/state-machine", "policy": {"transitions": {"pending": ["paid", "cancelled"], "paid": ["shipped"]}, "single_use": True, "max_discount": 20}}
    op = {"id": "op-1", "type": "payment", "state_before": "pending", "state_after": "paid", "actor": "user-a", "result": "ok", "allowed": True,
          "side_effect": True, "idempotency_key": "key-1", "operation_ref": "ref-1", "amount": 100, "quantity": 1, "unit_price": 100, "total": 100, "currency": "USD"}
    if pattern == "logic.duplicate_financial_operation":
        base["operations"] = [dict(op), {**op, "id": "op-2"}] if pos else [dict(op)]
    elif pattern == "logic.missing_idempotency":
        r = {**op, "type": "payment", "retry": True, "idempotency_key": None, "operation_ref": None}
        base["operations"] = [{**r, "id": "op-1"}, {**r, "id": "op-2"}] if pos else [{**r, "id": "op-1", "idempotency_key": "retry-1"}]
    elif pattern == "logic.refund_handling":
        pay = {**op, "id": "pay-1", "type": "payment", "amount": 100, "operation_ref": "pay-1"}
        ref = {**op, "id": "ref-1", "type": "refund", "amount": 60, "payment_ref": "pay-1"}
        base["operations"] = [pay, ref, {**ref, "id": "ref-2"}] if pos else [pay, ref]
    elif pattern in ("logic.workflow_state_violation", "logic.unauthorized_workflow_transition"):
        if pattern == "logic.workflow_state_violation":
            bad = {**op, "state_before": "pending", "state_after": "shipped"}
            base["operations"] = [bad] if pos else [dict(op)]
        else:
            base["policy"]["allowed_actors"] = ["admin"]
            good_transition = {**op, "state_before": "pending", "state_after": "paid", "actor": "user-a"}
            base["operations"] = [good_transition] if pos else [{**good_transition, "actor": "admin"}]
    elif pattern == "logic.coupon_discount":
        c = {**op, "id": "op-1", "type": "coupon_redeem", "coupon": "SAVE10", "discount": 10, "discount_percent": 10}
        base["operations"] = [c, {**c, "id": "op-2"}] if pos else [c]
    elif pattern == "logic.quantity_pricing":
        base["operations"] = [{**op, "quantity": 2, "unit_price": 10, "total": 5}] if pos else [{**op, "quantity": 2, "unit_price": 10, "total": 20}]
    elif pattern == "logic.repeated_api_operation":
        n = 3 if pos else 2
        base["operations"] = [{**op, "id": f"op-{i}", "idempotency_key": f"key-{i}", "operation_ref": f"ref-{i}"} for i in range(n)]
        base["policy"]["repeat_threshold"] = 3
    elif pattern == "logic.concurrency_state":
        base["operations"] = [{**op, "id": "op-1", "concurrent": True, "amount": 60}, {**op, "id": "op-2", "concurrent": True, "amount": 60}] if pos else [{**op, "id": "op-1", "concurrent": True, "amount": 20}]
        base["effects"] = {"invariant": "balance>=0", "balance_before": 100, "balance_after": -20 if pos else 80}
    else:  # account_recovery
        base["operations"] = []
        base["policy"]["account_recovery"] = {"token_single_use": True, "token_ttl_seconds": 900, "session_ttl_seconds": 3600}
        base["recovery"] = {"token_used_count": 2 if pos else 1, "token_age_seconds": 60, "verified_channel": True, "session_ttl_seconds": 600,
                            "session_account": "user-a", "request_account": "user-a"}
    return base


def _f(pattern: str, pos: bool) -> dict:
    fix = {"requirements": [{"id": "req-guard", "description": "authorization/validation guard applied at the shared boundary", "satisfied": not pos}],
           "residual_paths": ["legacy handler still reaches the sink"] if pos else [], "variant_matches": ["other exported endpoint"] if pos and pattern == "patch.variant_detection" else [],
           "tests": [{"id": "reg-1", "catches_regression": not pos or pattern != "patch.regression_coverage"}],
           "connected_engines": [] if pos and pattern == "patch.variant_rule_connection" else ["A"],
           "rule_ids": [] if pos and pattern == "patch.variant_rule_connection" else ["VPI-AUTHZ-001"],
           "reuses_original_poc": pos and pattern == "patch.original_poc_reuse"}
    if pattern == "patch.variant_detection":
        fix["requirements"] = [{"id": "req-guard", "description": "original guard present", "satisfied": True}]
        fix["residual_paths"] = []
    if pattern == "patch.regression_coverage":
        fix["requirements"] = [{"id": "req-guard", "description": "original guard present", "satisfied": True}]
        fix["residual_paths"] = []
        fix["tests"] = [{"id": "reg-1", "catches_regression": not pos}]
    if pattern in ("patch.original_poc_reuse", "patch.variant_rule_connection"):
        fix["requirements"] = [{"id": "req-guard", "description": "original guard present", "satisfied": True}]
        fix["residual_paths"] = []
        fix["tests"] = [{"id": "reg-1", "catches_regression": True}]
    return {"source": "fixture://patch/root-cause", "advisory": {"cve": "CVE-2099-0001", "root_cause": "shared guard missing", "component": "handler"},
            "fix": fix, "patch": {"before": "return load(user_id)", "after": "assert_can_read(user); return load(user_id)" if not pos else "return load(user_id)"}}


_BUILDERS = {"A": _a, "B": _b, "C": _c, "D": _d, "E": _e, "F": _f}


def fixture_pair(pattern: str) -> list[dict]:
    meta = PATTERNS[pattern]
    build = _BUILDERS[meta["engine"]]
    return [
        {"id": f"{meta['rule_id']}-pos", "expected": "positive", "case": {"kind": meta["pattern"], "target": "synthetic://vpi/positive", "source": f"fixture://{pattern}/positive", "data": build(pattern, True)}},
        {"id": f"{meta['rule_id']}-neg", "expected": "negative", "case": {"kind": meta["pattern"], "target": "synthetic://vpi/negative", "source": f"fixture://{pattern}/negative", "data": build(pattern, False)}},
    ]
