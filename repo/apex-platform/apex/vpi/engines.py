"""Six deterministic VPI detection engines.

Every engine evaluates a *safe observation bundle* against a versioned rule.
Observation bundles come from local synthetic fixtures, from a lab adapter, or
from other APEX modules through ``ScanContext.shared['vpi_cases']``. The engines
never send network requests, never execute untrusted content, and never run
unbounded resource tests. Uncontrolled denial-of-service testing is out of scope.

Each evaluator returns a dict::

    {"matched": bool, "reason": str, "evidence": [{"summary", "detail", "source", "key"}],
     "facts": {...}}

An observation bundle is data. A bundle can describe a live observation that an
authorized collector made earlier; it is never treated as a verified fact by the
normalization layer.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit


def _txt(value: Any, limit: int = 600) -> str:
    return str(value if value is not None else "")[:limit]


def _ev(summary: str, detail: str, source: str, key: str) -> dict:
    return {"summary": summary, "detail": _txt(detail, 1200), "source": _txt(source, 300), "key": key}


def _result(matched: bool, reason: str, evidence: list[dict] | None = None, facts: dict | None = None) -> dict:
    return {"matched": bool(matched), "reason": reason, "evidence": evidence or [], "facts": facts or {}}


# ---------------------------------------------------------------------------
# Engine A: Authorization Drift Intelligence
# ---------------------------------------------------------------------------
class AuthorizationEngine:
    engine = "A"
    name = "Authorization Drift Intelligence"

    @staticmethod
    def _matrix_mismatch(data: dict) -> tuple[bool, str, dict]:
        policy = data.get("policy") or {}
        identity = data.get("identity") or {}
        rows = data.get("observations") or []
        violations: list[dict] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            expected = str(row.get("expected") or policy.get("expected") or "deny").lower()
            status = int(row.get("status") or 0)
            allowed = status < 400
            if expected == "deny" and allowed:
                violations.append({"action": row.get("action") or row.get("path") or "", "method": row.get("method") or "GET",
                                   "status": status, "identity": row.get("identity") or identity.get("id") or identity.get("role") or "test-identity"})
        return bool(violations), ("policy expected deny but the API allowed the action" if violations else "no authorization drift observed"), {"violations": violations}

    @staticmethod
    def evaluate(rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/authz")
        target = _txt(case.get("target") or "synthetic://vpi/authz")

        def out(matched: bool, reason: str, ev: list[dict], facts: dict | None = None) -> dict:
            return _result(matched, reason, ev, facts)

        if p == "authz.ui_api_mismatch":
            policy = data.get("policy") or {}
            action = policy.get("action") or "unknown-action"
            role = policy.get("role") or "viewer"
            expected = str(policy.get("expected") or "deny").lower()
            ui = data.get("ui") or {}
            api = data.get("api") or {}
            visible = bool(ui.get("visible", ui.get("actions", {}).get(action, False)) if isinstance(ui.get("actions", {}), dict) else ui.get("visible"))
            api_status = int(api.get("status") or (200 if api.get("allowed") else 403))
            api_allowed = api_status < 400
            mismatch = (expected == "deny" and api_allowed) or (visible != api_allowed)
            reason = (f"role {role}: UI visible={visible}, API allowed={api_allowed}, policy={expected}") if mismatch else "UI and API agree with policy"
            ev = [_ev("UI capability", f"role={role} action={action} visible={visible}", src + "#ui", "authz:ui")] if mismatch else []
            if mismatch:
                ev.append(_ev("API authorization decision", f"status={api_status} allowed={api_allowed} expected={expected}", src + "#api", "authz:api"))
            return out(mismatch, reason, ev, {"role": role, "action": action, "ui_visible": visible, "api_allowed": api_allowed})

        if p in ("authz.cross_tenant", "authz.idor", "authz.missing_object_auth"):
            req = data.get("request") or {}
            actor = req.get("actor") or {}
            obj = req.get("object") or {}
            status = int(req.get("status") or 0)
            allowed = 200 <= status < 300
            actor_tenant = actor.get("tenant") or data.get("actor_tenant") or ""
            object_tenant = obj.get("tenant") or data.get("object_tenant") or ""
            owner = obj.get("owner") or data.get("object_owner") or ""
            actor_id = actor.get("id") or data.get("actor_id") or ""
            role = actor.get("role") or data.get("role") or ""
            required_role = obj.get("required_role") or data.get("required_role") or ""
            if p == "authz.cross_tenant":
                matched = allowed and bool(actor_tenant) and bool(object_tenant) and actor_tenant != object_tenant
                reason = f"actor tenant {actor_tenant!r} received HTTP {status} for object in tenant {object_tenant!r}" if matched else "no cross-tenant access observed"
            elif p == "authz.idor":
                matched = allowed and bool(owner) and actor_id != owner and not bool(req.get("delegated"))
                reason = f"actor {actor_id!r} received HTTP {status} for an object owned by {owner!r}" if matched else "no object-owner mismatch observed"
            else:
                role_ok = not required_role or role == required_role
                matched = allowed and not role_ok
                reason = f"role {role!r} received HTTP {status} for an object needing {required_role!r}" if matched else "object-level authorization did not drift"
            ev = []
            if matched:
                ev = [_ev("Object authorization observation", f"actor={actor_id or actor_tenant} tenant={actor_tenant} role={role}; object_owner={owner} object_tenant={object_tenant}; HTTP {status}",
                          src + "#object", "authz:object")]
            return out(matched, reason, ev, {"status": status, "actor_tenant": actor_tenant, "object_tenant": object_tenant, "owner": owner, "actor": actor_id})

        if p == "authz.rbac_mismatch":
            declared = {str(x) for x in (data.get("declared_permissions") or [])}
            effective = {str(x) for x in (data.get("effective_permissions") or [])}
            extra = sorted(effective - declared)
            missing = sorted(declared - effective)
            matched = bool(extra)
            reason = f"effective permissions exceed declared permissions: {', '.join(extra)}" if matched else "effective permissions stay within the declared role"
            ev = [_ev("Role permission matrix", f"role={data.get('role', 'unknown')} declared={sorted(declared)} effective={sorted(effective)} extra={extra} missing={missing}", src + "#role", "authz:rbac")] if matched else []
            return out(matched, reason, ev, {"extra": extra, "missing": missing})

        if p == "authz.missing_function_auth":
            req = data.get("request") or {}
            role = req.get("role") or data.get("role") or ""
            required = req.get("required_role") or data.get("required_role") or ""
            status = int(req.get("status") or 0)
            allowed = 200 <= status < 300
            matched = allowed and bool(required) and role != required and required not in (req.get("role_aliases") or [])
            reason = f"role {role!r} reached a function that requires {required!r} (HTTP {status})" if matched else "function-level authorization held"
            ev = [_ev("Function authorization observation", f"action={req.get('action', '')} role={role} required={required} HTTP {status}", src + "#function", "authz:function")] if matched else []
            return out(matched, reason, ev, {"role": role, "required_role": required, "status": status})

        if p == "authz.sensitive_property":
            sensitive = {str(x) for x in (data.get("sensitive_fields") or ["password_hash", "mfa_secret", "internal_notes", "api_key", "ssn"])}
            returned = {str(x) for x in (data.get("returned_fields") or [])}
            allowed = {str(x) for x in (data.get("allowed_fields") or [])}
            exposed = sorted((returned & sensitive) - allowed)
            matched = bool(exposed)
            reason = f"response exposes sensitive properties: {', '.join(exposed)}" if matched else "no sensitive properties exposed beyond the allowed response shape"
            ev = [_ev("Sensitive property exposure", f"endpoint={data.get('endpoint', '')} exposed={exposed} role={data.get('role', '')} audience={data.get('audience', '')}", src + "#properties", "authz:properties")] if matched else []
            return out(matched, reason, ev, {"exposed": exposed})

        if p in ("authz.stale_token", "authz.revoked_session"):
            credential = data.get("credential") or data.get("token") or data.get("session") or {}
            req = data.get("request") or {}
            status = int(req.get("status") or credential.get("status_after") or 0)
            allowed = 200 <= status < 300
            now = float(credential.get("now") or req.get("at") or 0)
            if p == "authz.stale_token":
                revoked_at = credential.get("revoked_at")
                expires_at = credential.get("expires_at")
                stale = bool((revoked_at is not None and now >= float(revoked_at)) or (expires_at is not None and now > float(expires_at)))
                kind = "token"
            else:
                revoked_at = credential.get("session_revoked_at", credential.get("revoked_at"))
                account_disabled = bool(credential.get("account_disabled", False))
                stale = bool(account_disabled or (revoked_at is not None and now >= float(revoked_at)))
                kind = "session"
            matched = allowed and stale
            reason = f"revoked or expired {kind} still received HTTP {status}" if matched else f"no surviving revoked {kind} observed"
            ev = [_ev(f"Stale {kind} observation", f"credential_state={credential.get('state', 'revoked')} revoked_at={credential.get('revoked_at')} now={now} HTTP {status}", src + "#credential", f"authz:{kind}")] if matched else []
            return out(matched, reason, ev, {"credential_kind": kind, "status": status})

        if p == "authz.method_mismatch":
            rows = data.get("observations") or []
            denied = [r for r in rows if int(r.get("status") or 0) in (401, 403)]
            allowed = [r for r in rows if 200 <= int(r.get("status") or 0) < 300]
            methods = sorted({str(r.get("method") or "").upper() for r in rows})
            matched = bool(denied and allowed and len({str(r.get("method")) for r in rows}) > 1)
            reason = f"authorization differs across HTTP methods {methods}: denied={[(r.get('method'), r.get('status')) for r in denied]} allowed={[(r.get('method'), r.get('status')) for r in allowed]}" if matched else "no method-dependent authorization difference observed"
            ev = [_ev("Method authorization comparison", f"path={data.get('path', '')} role={data.get('role', '')} observations={[(r.get('method'), r.get('status')) for r in rows]}", src + "#methods", "authz:methods")] if matched else []
            return out(matched, reason, ev, {"methods": methods})

        if p == "authz.legacy_endpoint":
            modern = int(data.get("modern_status") or 0)
            legacy = int(data.get("legacy_status") or 0)
            matched = modern in (401, 403) and 200 <= legacy < 300
            reason = f"modern endpoint denies (HTTP {modern}) while legacy endpoint allows (HTTP {legacy}) for the same identity" if matched else "legacy and modern endpoints agree"
            ev = [_ev("Legacy endpoint authorization comparison", f"modern={data.get('modern_endpoint', '')} HTTP {modern}; legacy={data.get('legacy_endpoint', '')} HTTP {legacy}; role={data.get('role', '')}", src + "#legacy", "authz:legacy")] if matched else []
            return out(matched, reason, ev, {"modern_status": modern, "legacy_status": legacy})

        if p == "authz.anonymous_nonce":
            req = data.get("request") or data
            status = int(req.get("status") or 0)
            allowed = 200 <= status < 300
            anonymous = bool(req.get("anonymous", False))
            nonce_public = bool(req.get("nonce_public", False))
            required_auth = bool(req.get("required_auth", True))
            matched = allowed and anonymous and nonce_public and required_auth
            reason = (f"anonymous caller reached {req.get('action', 'protected action')!r} with HTTP {status} using a nonce published at {req.get('nonce_source', 'a public location')}"
                      if matched else "anonymous access was denied or the nonce was not publicly available")
            ev = [_ev("Anonymous nonce-only access observation",
                      f"anonymous={anonymous} action={req.get('action', '')} nonce_public={nonce_public} nonce_source={req.get('nonce_source', '')} HTTP {status} required_auth={required_auth}",
                      src + "#nonce", "authz:nonce")] if matched else []
            return out(matched, reason, ev, {"anonymous": anonymous, "nonce_public": nonce_public, "status": status})

        if p == "authz.permission_matrix":
            matched, reason, facts = AuthorizationEngine._matrix_mismatch(data)
            ev = [_ev("Permission matrix", f"violations={facts.get('violations')}", src + "#matrix", "authz:matrix")] if matched else []
            return out(matched, reason, ev, facts)

        # Unknown pattern is an authoring error, not a silent pass.
        return out(False, f"unsupported authorization pattern: {p}", [], {"unsupported": True})

    # Compatibility alias used by the engine registry.
    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


# ---------------------------------------------------------------------------
# Engine B: Parser and Resource Complexity Intelligence
# ---------------------------------------------------------------------------
class ResourceComplexityEngine:
    engine = "B"
    name = "Parser and Resource Complexity Intelligence"
    REQUIRED_LIMITS = ("max_cpu_ms", "max_memory_mb", "max_depth", "max_steps")

    @classmethod
    def evaluate(cls, rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        params = rule.get("params") or {}
        provided_limits = {k: params[k] for k in ("max_cpu_ms", "max_memory_mb", "max_depth", "max_steps", "max_nodes", "max_expansion_ratio") if k in params}
        provided_limits.update(data.get("limits") or {})
        limits = provided_limits
        default = {"max_cpu_ms": 50, "max_memory_mb": 32, "max_depth": 16, "max_steps": 5000, "max_nodes": 5000, "max_expansion_ratio": 20}
        lim = {**default, **limits}
        inp = data.get("input") or {}
        m = data.get("measurement") or {}
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/resource")
        budget_enforced = bool(m.get("budget_enforced", True))
        elapsed = float(m.get("elapsed_ms") or 0)
        memory = float(m.get("peak_memory_mb") or 0)
        depth = max(int(inp.get("nesting_depth") or 0), int(m.get("recursion_depth") or 0))
        steps = int(m.get("parse_steps") or 0)
        nodes = int(m.get("allocated_nodes") or 0)
        ratio = float(m.get("expansion_ratio") or 0)
        missing_limits = [k for k in cls.REQUIRED_LIMITS if k not in provided_limits]
        reasons: list[str] = []
        readouts: list[str] = []

        if p in ("resource.cpu_consumption", "resource.algorithmic_complexity", "resource.expensive_reference_resolution"):
            if elapsed > lim["max_cpu_ms"] or steps > lim["max_steps"]:
                reasons.append(f"observed {elapsed:.2f} ms / {steps} parse steps; limit is {lim['max_cpu_ms']} ms / {lim['max_steps']} steps")
            readouts.append(f"elapsed_ms={elapsed} parse_steps={steps}")
        elif p in ("resource.memory_consumption", "resource.sparse_array_allocation", "resource.unbounded_decompression"):
            if memory > lim["max_memory_mb"] or nodes > lim["max_nodes"] or ratio > lim["max_expansion_ratio"]:
                reasons.append(f"observed {memory:.2f} MB / {nodes} nodes / expansion ratio {ratio:.1f}; limits are {lim['max_memory_mb']} MB / {lim['max_nodes']} nodes / {lim['max_expansion_ratio']}")
            readouts.append(f"peak_memory_mb={memory} allocated_nodes={nodes} expansion_ratio={ratio}")
        elif p in ("resource.recursive_parser", "resource.deeply_nested_input"):
            if depth > lim["max_depth"]:
                reasons.append(f"input depth/nesting {depth} exceeds limit {lim['max_depth']}")
            readouts.append(f"depth={depth}")
        elif p == "resource.malformed_media_processing":
            accepted = bool(inp.get("accepted", True))
            malformed = bool(inp.get("malformed", False))
            media_limit = float(data.get("limits", {}).get("max_media_ms", 100))
            if accepted and malformed and elapsed > media_limit:
                reasons.append(f"malformed {inp.get('kind', 'media')} input was accepted and cost {elapsed:.2f} ms, over the {media_limit} ms media budget")
            readouts.append(f"malformed={malformed} accepted={accepted} elapsed_ms={elapsed}")
        elif p == "resource.missing_execution_budget":
            if not budget_enforced:
                reasons.append("parser executed without an enforced CPU/memory/step budget")
            readouts.append(f"budget_enforced={budget_enforced}")
        elif p == "resource.incomplete_resource_limits":
            if not budget_enforced or missing_limits:
                reasons.append(f"resource limits are incomplete or not enforced: missing={missing_limits} budget_enforced={budget_enforced}")
            readouts.append(f"limits={sorted(lim)}")
        else:
            return _result(False, f"unsupported resource pattern: {p}", [], {"unsupported": True})

        matched = bool(reasons)
        detail = "; ".join(reasons) if matched else ("within budgets: " + "; ".join(readouts))
        ev = [_ev("Bounded complexity measurement", detail, src + "#measurement", "resource:measurement"),
              _ev("Input shape", f"kind={inp.get('kind', 'unknown')} depth={depth} declared_size={inp.get('declared_size', 'n/a')} actual_size={inp.get('actual_size', 'n/a')}", src + "#input", "resource:input")] if matched else []
        return _result(matched, detail, ev, {"elapsed_ms": elapsed, "peak_memory_mb": memory, "depth": depth, "parse_steps": steps, "limits": lim, "budget_enforced": budget_enforced})

    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


# ---------------------------------------------------------------------------
# Engine C: Content and Trust-Boundary Intelligence
# ---------------------------------------------------------------------------
class ContentTrustBoundaryEngine:
    engine = "C"
    name = "Content and Trust-Boundary Intelligence"
    SAFE_SCHEMES = ("https://", "/")
    SCRIPT_RE = re.compile(r"(?is)<\s*script\b|on(?:load|error|click|mouseover)\s*=|javascript\s*:|<iframe\b|<object\b|<embed\b")

    @classmethod
    def evaluate(cls, rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        inp = data.get("input") or {}
        pipe = data.get("pipeline") or {}
        out = data.get("output") or {}
        headers = data.get("headers") or {}
        browser = data.get("browser") or {}
        kind = str(inp.get("kind") or "").lower()
        body = str(out.get("body") or "")
        lower = body.lower()
        stages = [str(x).lower() for x in (pipe.get("stages") or [])]
        sanitizer = str(pipe.get("sanitizer") or "none").lower()
        output_encoding = str(pipe.get("output_encoding") or "none").lower()
        ctype = str(out.get("content_type") or "").lower()
        csp = str(headers.get("content_security_policy") or headers.get("csp") or "")
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/content")
        reasons: list[str] = []
        facts: dict[str, Any] = {"input_kind": kind, "content_type": ctype, "stages": stages, "has_csp": bool(csp)}

        script_in_output = bool(cls.SCRIPT_RE.search(body))
        untrusted_html = kind in ("svg", "html", "markdown", "mermaid", "xml", "embed", "third_party_embed")
        csp_weak = (not csp) or ("unsafe-inline" in csp) or ("*" in csp.split()) or ("unsafe-eval" in csp)

        if p == "content.unsafe_svg_processing":
            if kind == "svg" and (script_in_output or bool(browser.get("script_executed"))) and (sanitizer in ("none", "regex", "allowlist") or bool(browser.get("script_executed"))):
                reasons.append("SVG content containing active markup survived processing or executed in the browser context")
        elif p == "content.html_sanitizer_mismatch":
            if kind == "html" and (sanitizer == "none" or not any(s in stages for s in ("sanitize", "encode"))) and script_in_output:
                reasons.append("HTML input reached output without an effective sanitization/encoding stage and active markup remains")
            elif kind == "html" and sanitizer == "regex" and script_in_output:
                reasons.append("regex-based HTML sanitizer left active markup in the output")
        elif p == "content.markdown_raw_html":
            if kind in ("markdown", "md") and inp.get("allows_raw_html", True) and script_in_output and "sanitize" not in stages:
                reasons.append("Markdown raw HTML reached the rendered output without sanitization")
        elif p == "content.mermaid_diagram_rendering":
            if kind in ("mermaid", "diagram") and (str(pipe.get("renderer_security_level") or "strict").lower() == "loose" or script_in_output or bool(browser.get("script_executed"))):
                reasons.append("diagram renderer uses a loose security level or emits active markup")
        elif p == "content.xml_processing":
            xml = str(inp.get("body") or "")
            if kind == "xml" and re.search(r"(?is)<!DOCTYPE|<!ENTITY", xml) and bool(pipe.get("resolve_external_entities", False)):
                reasons.append("XML parser resolves DTD/entities from untrusted input")
        elif p == "content.file_upload":
            declared = str(inp.get("declared_type") or "").lower()
            sniffed = str(out.get("sniffed_type") or "").lower()
            if bool(pipe.get("accepted", True)) and declared and sniffed and declared != sniffed and not bool(pipe.get("content_type_enforced", False)):
                reasons.append(f"upload declared as {declared} was accepted with sniffed type {sniffed} without content-type enforcement")
        elif p == "content.image_conversion":
            if kind in ("image", "svg") and (ctype in ("text/html", "image/svg+xml") and script_in_output):
                reasons.append("image conversion produced an active content type with script-capable markup")
        elif p == "content.video_processing":
            if kind == "video" and ("<iframe" in lower or "javascript:" in lower) and not bool(pipe.get("sandboxed", False)):
                reasons.append("video processing embeds active third-party markup without sandboxing")
        elif p == "content.pdf_rendering":
            if kind == "pdf" and ("/javascript" in lower or "/openaction" in lower or "/launch" in lower or bool(browser.get("script_executed"))):
                reasons.append("PDF output contains JavaScript/OpenAction/Launch directives or executed script")
        elif p == "content.third_party_embed":
            url = str(out.get("url") or inp.get("url") or "").lower()
            if (url and not url.startswith(cls.SAFE_SCHEMES)) or (("<iframe" in lower or "<object" in lower or "<embed" in lower) and not bool(pipe.get("sandboxed", False))):
                reasons.append("third-party embed uses an unapproved URL or lacks sandbox restrictions")
        elif p == "content.browser_rendering":
            if bool(browser.get("script_executed")) and (script_in_output or "javascript:" in lower):
                reasons.append("untrusted content executed script in the browser-side rendering context")
        elif p == "content.csp_interaction":
            if untrusted_html and (script_in_output or "unsafe-inline" in csp or not csp) and (csp_weak or "nonce-" not in csp):
                reasons.append("rendered untrusted HTML meets an absent or weak Content-Security-Policy (no nonce/hash protection)")
        else:
            return _result(False, f"unsupported content pattern: {p}", [], {"unsupported": True})

        matched = bool(reasons)
        detail = "; ".join(reasons) if matched else "content pipeline kept untrusted input within its validation and encoding boundary"
        ev = []
        if matched:
            ev = [
                _ev("Content pipeline observation", f"input={kind} stages={stages} sanitizer={sanitizer} output_encoding={output_encoding} content_type={ctype}",
                    src + "#pipeline", "content:pipeline"),
                _ev("Trust-boundary output observation", f"active_markup={script_in_output} script_executed={bool(browser.get('script_executed'))} csp={csp or 'absent'}",
                    src + "#output", "content:output"),
            ]
        facts.update({"active_markup": script_in_output, "script_executed": bool(browser.get("script_executed")), "csp_weak": csp_weak})
        return _result(matched, detail, ev, facts)

    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


# ---------------------------------------------------------------------------
# Engine D: Protocol and Canonicalization Intelligence
# ---------------------------------------------------------------------------
RESTRICTED_V4 = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                                                    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
                                                    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")]
RESTRICTED_V6 = [ipaddress.ip_network(n) for n in ("::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
                                                    "fc00::/7", "fe80::/10", "ff00::/8")]


def classify_address(value: str | None) -> dict:
    """Canonicalize an IP literal and report every embedded IPv4 candidate."""
    raw = str(value or "").strip().strip("[]")
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    out: dict[str, Any] = {"raw": value, "canonical": "", "family": "", "restricted": False, "reasons": [], "candidates": []}
    if not raw:
        return out
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return out
    out["canonical"] = str(ip)
    out["family"] = "ipv6" if ip.version == 6 else "ipv4"
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
            out["reasons"].append("ipv4-mapped IPv6")
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
            out["reasons"].append("6to4 embedded IPv4")
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
            out["reasons"].append("Teredo embedded IPv4")
    out["candidates"] = sorted({str(c) for c in candidates})
    for candidate in candidates:
        nets = RESTRICTED_V6 if candidate.version == 6 else RESTRICTED_V4
        if any(candidate in n for n in nets) or candidate.is_private or candidate.is_loopback or candidate.is_link_local or candidate.is_multicast or candidate.is_reserved or candidate.is_unspecified:
            out["restricted"] = True
            if "restricted address range" not in out["reasons"]:
                out["reasons"].append("restricted address range")
    return out


class ProtocolCanonicalizationEngine:
    engine = "D"
    name = "Protocol and Canonicalization Intelligence"

    @classmethod
    def evaluate(cls, rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        inp = data.get("input") or {}
        canon = data.get("canonical") or {}
        req = data.get("request") or {}
        allow = data.get("allowlist") or {}
        dns = data.get("dns") or {}
        parsed_a = data.get("parser_a") or {}
        parsed_b = data.get("parser_b") or {}
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/protocol")
        allowed = bool(req.get("allowed", False))
        reasons: list[str] = []
        facts: dict[str, Any] = {"pattern": p, "request_allowed": allowed}

        host_candidates = [canon.get("host"), canon.get("address"), inp.get("host")]
        if isinstance(canon.get("url"), str):
            try:
                host_candidates.append(urlsplit(canon["url"]).hostname)
            except ValueError:
                pass
        # Resolve DNS fixtures locally only. No resolver is contacted here.
        for addr in dns.get("addresses") or []:
            host_candidates.append(addr)
        classifications = [classify_address(str(h)) for h in host_candidates if h]
        restricted = [c for c in classifications if c.get("restricted")]
        facts["restricted_candidates"] = [{"raw": c["raw"], "canonical": c["canonical"], "reasons": c["reasons"]} for c in restricted]

        def restricted_allowed() -> bool:
            return allowed and bool(restricted)

        if p in ("protocol.ipv4_mapped_ipv6", "protocol.ipv6_embedded_ipv4", "protocol.ipv4_representation",
                 "protocol.ipv6_normalization", "protocol.ssrf_protection", "protocol.allowlist_bypass"):
            if restricted_allowed():
                c = restricted[0]
                reasons.append(f"request to restricted address {c['canonical']!r} was allowed after canonicalization ({', '.join(c['reasons'])})")
            else:
                # A canonical restricted target that is explicitly denied is correct.
                pass
        elif p in ("protocol.url_parsing", "protocol.scheme_normalization", "protocol.hostname_normalization",
                   "protocol.path_canonicalization", "protocol.unicode_normalization", "protocol.proxy_parsing"):
            diffs: list[str] = []
            for field in ("scheme", "host", "port", "path"):
                if field in parsed_a or field in parsed_b:
                    if parsed_a.get(field) != parsed_b.get(field):
                        diffs.append(f"{field}: {parsed_a.get(field)!r} != {parsed_b.get(field)!r}")
            if p == "protocol.unicode_normalization":
                raw_path = str(parsed_a.get("path") or "")
                if unicodedata.normalize("NFKC", raw_path) != raw_path:
                    diffs.append("path changes under Unicode NFKC normalization")
            if p == "protocol.path_canonicalization":
                raw_path = str(parsed_a.get("path") or "")
                if re.search(r"(?i)%2e|%2f|%5c|\.\.|//", raw_path):
                    diffs.append("encoded or ambiguous path separators are present")
            if diffs and (allowed or bool(data.get("security_decision_depends_on_parse", True))):
                reasons.append("proxy and application parse the same input differently: " + "; ".join(diffs))
            facts["parser_differences"] = diffs
        elif p == "protocol.dns_resolution":
            if restricted_allowed():
                reasons.append("DNS resolution returned a restricted address and the request was still allowed")
        elif p == "protocol.redirect_handling":
            if bool(req.get("followed_redirect")) and (bool(req.get("redirect_to_restricted")) or bool(req.get("redirect_cross_origin"))):
                reasons.append("redirect handling followed a cross-origin or restricted destination")
        elif p == "protocol.http_https_transition":
            if bool(req.get("treated_as_same_origin")) and str(req.get("scheme_transition") or "") in ("https_to_http", "http_to_https"):
                reasons.append("HTTP and HTTPS endpoints were treated as the same origin across a scheme transition")
        elif p == "protocol.port_origin_validation":
            origin = str(req.get("origin") or "")
            target = str(req.get("target_origin") or "")
            o, t = urlsplit(origin), urlsplit(target)
            if allowed and o.scheme == t.scheme and o.hostname == t.hostname and (o.port or 0) != (t.port or 0):
                reasons.append("origin validation ignored the port difference")
        elif p == "protocol.credential_propagation":
            if allowed and bool(req.get("credentials_forwarded")) and str(req.get("origin")) != str(req.get("target_origin")):
                reasons.append("credentials were forwarded to a different origin")
            elif allowed and bool(req.get("credentials_forwarded")) and str(req.get("target_origin") or "").startswith("http://") and str(req.get("origin") or "").startswith("https://"):
                reasons.append("credentials were forwarded across an HTTPS-to-HTTP downgrade")
        else:
            return _result(False, f"unsupported protocol pattern: {p}", [], {"unsupported": True})

        matched = bool(reasons)
        detail = "; ".join(reasons) if matched else "canonicalization and security decisions agree for this input"
        ev = []
        if matched:
            ev = [
                _ev("Canonicalization result", f"input={inp} canonical_host={canon.get('host') or canon.get('address')} resolved={dns.get('addresses')} restricted={facts['restricted_candidates']}",
                    src + "#canonical", "protocol:canonical"),
                _ev("Authorization decision for canonical target", f"allowed={allowed} parser_a={parsed_a} parser_b={parsed_b} request={req}",
                    src + "#decision", "protocol:decision"),
            ]
        return _result(matched, detail, ev, facts)

    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


# ---------------------------------------------------------------------------
# Engine E: Business Logic and Concurrency Intelligence
# ---------------------------------------------------------------------------
class BusinessLogicEngine:
    engine = "E"
    name = "Business Logic and Concurrency Intelligence"

    @classmethod
    def evaluate(cls, rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        ops = data.get("operations") or []
        policy = data.get("policy") or {}
        effects = data.get("effects") or {}
        recovery = data.get("recovery") or {}
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/logic")
        reasons: list[str] = []
        facts: dict[str, Any] = {"pattern": p, "operation_count": len(ops)}

        succeeded = [o for o in ops if str(o.get("result") or "ok").lower() in ("ok", "success", "succeeded", "200") and bool(o.get("allowed", True))]
        side_effects = [o for o in succeeded if bool(o.get("side_effect", True))]
        ids: dict[str, int] = {}
        for o in side_effects:
            key = str(o.get("idempotency_key") or o.get("operation_ref") or "")
            if key:
                ids[key] = ids.get(key, 0) + 1
        duplicate_keys = sorted(k for k, n in ids.items() if n > 1)

        if p == "logic.duplicate_financial_operation":
            if duplicate_keys:
                reasons.append(f"the same idempotency key produced more than one side effect: {', '.join(duplicate_keys)}")
            else:
                refs: dict[str, int] = {}
                for o in side_effects:
                    ref = str(o.get("operation_ref") or "")
                    if ref:
                        refs[ref] = refs.get(ref, 0) + 1
                dup_refs = sorted(k for k, n in refs.items() if n > 1)
                if dup_refs:
                    reasons.append(f"duplicate financial operations with the same reference: {', '.join(dup_refs)}")
        elif p == "logic.missing_idempotency":
            retries = [o for o in side_effects if bool(o.get("retry", False)) or str(o.get("type")) in ("retry", "replay")]
            no_key = [o for o in retries if not o.get("idempotency_key")]
            if len(no_key) >= 2:
                reasons.append("repeated operation had no idempotency key and produced repeated side effects")
        elif p == "logic.refund_handling":
            refunds = [o for o in succeeded if str(o.get("type")) == "refund"]
            payments = [o for o in succeeded if str(o.get("type")) == "payment"]
            paid = sum(float(o.get("amount") or 0) for o in payments)
            refunded = sum(float(o.get("amount") or 0) for o in refunds)
            refund_refs: dict[str, int] = {}
            for o in refunds:
                ref = str(o.get("payment_ref") or o.get("operation_ref") or "")
                if ref:
                    refund_refs[ref] = refund_refs.get(ref, 0) + 1
            if refund_refs and max(refund_refs.values()) > 1:
                reasons.append("the same payment was refunded more than once")
            elif len(refunds) >= 2 and (refunded > paid or refunded > float(policy.get("max_total_refund", paid or refunded))):
                reasons.append(f"total refunded {refunded} exceeds paid amount {paid} or policy limit")
            facts.update({"paid": paid, "refunded": refunded})
        elif p in ("logic.workflow_state_violation", "logic.unauthorized_workflow_transition", "logic.account_recovery"):
            if p == "logic.account_recovery":
                token_uses = int(recovery.get("token_used_count") or 0)
                age = float(recovery.get("token_age_seconds") or 0)
                ttl = float((policy.get("account_recovery") or {}).get("token_ttl_seconds", policy.get("token_ttl_seconds", 900)))
                single_use = bool((policy.get("account_recovery") or {}).get("token_single_use", True))
                verified = bool(recovery.get("verified_channel", True))
                sess_ttl = float(recovery.get("session_ttl_seconds") or 0)
                max_sess = float((policy.get("account_recovery") or {}).get("session_ttl_seconds", 3600))
                wrong_acct = bool(recovery.get("request_account") and recovery.get("session_account") and recovery.get("request_account") != recovery.get("session_account"))
                if (single_use and token_uses > 1) or age > ttl or not verified or sess_ttl > max_sess or wrong_acct:
                    reasons.append(f"account recovery violated policy: uses={token_uses} age={age}/{ttl}s verified={verified} session_ttl={sess_ttl}/{max_sess}s account_mismatch={wrong_acct}")
            else:
                transitions = policy.get("transitions") or {}
                allowed_actors = policy.get("allowed_actors")
                for o in succeeded:
                    before, after = str(o.get("state_before") or ""), str(o.get("state_after") or "")
                    permitted = transitions.get(before, [])
                    bad_transition = bool(transitions) and after not in permitted
                    bad_actor = bool(allowed_actors) and str(o.get("actor") or "") not in allowed_actors
                    actor_ok = not bad_actor
                    if bad_transition:
                        reasons.append(f"transition {before!r} -> {after!r} is not allowed for operation {o.get('id', '?')}")
                    elif bad_actor and p == "logic.unauthorized_workflow_transition":
                        reasons.append(f"actor {o.get('actor')!r} is not allowed to perform transition {before!r} -> {after!r}")
                    elif p == "logic.workflow_state_violation" and bad_actor:
                        reasons.append(f"actor {o.get('actor')!r} performed a forbidden transition {before!r} -> {after!r}")
        elif p == "logic.coupon_discount":
            redeemed = [o for o in succeeded if str(o.get("type")) in ("coupon", "redeem", "coupon_redeem")]
            codes = [str(o.get("coupon") or "") for o in redeemed]
            max_discount = float(policy.get("max_discount", 20))
            for o in redeemed:
                if float(o.get("discount") or 0) > max_discount or float(o.get("discount_percent") or 0) > float(policy.get("max_discount_percent", 50)):
                    reasons.append(f"coupon discount {o.get('discount')} exceeds policy limit {max_discount}")
            if bool(policy.get("single_use", True)) and codes and max(codes.count(c) for c in codes) > 1:
                reasons.append(f"single-use coupon was redeemed more than once: {codes}")
        elif p == "logic.quantity_pricing":
            for o in succeeded:
                qty = float(o.get("quantity", 1))
                unit = float(o.get("unit_price", 0))
                discount = float(o.get("discount") or 0)
                total = float(o.get("total", qty * unit - discount))
                currency = str(o.get("currency") or policy.get("currency") or "USD")
                if qty <= 0 or total < 0 or abs(total - (qty * unit - discount)) > 0.005 or (policy.get("currency") and currency != policy.get("currency")):
                    reasons.append(f"operation {o.get('id', '?')}: quantity={qty} unit_price={unit} discount={discount} total={total} currency={currency}")
        elif p == "logic.repeated_api_operation":
            by_type: dict[str, int] = {}
            for o in side_effects:
                by_type[str(o.get("type") or "")] = by_type.get(str(o.get("type") or ""), 0) + 1
            repeats = {k: n for k, n in by_type.items() if n >= int(policy.get("repeat_threshold", 3))}
            if repeats:
                reasons.append(f"repeated successful side-effecting API operation: {repeats}")
        elif p == "logic.concurrency_state":
            concurrent = [o for o in succeeded if bool(o.get("concurrent", False))]
            invariant = str(effects.get("invariant") or "")
            violated = False
            if "balance>=0" in invariant and effects.get("balance_after") is not None and float(effects.get("balance_after", 0)) < 0:
                violated = True
            if "consumed<=capacity" in invariant and effects.get("consumed") is not None and float(effects.get("consumed", 0)) > float(effects.get("capacity", 0)):
                violated = True
            if len(concurrent) >= 2 and bool(effects.get("single_use_consumed_twice", False)):
                violated = True
            if len(concurrent) >= 2 and violated:
                reasons.append(f"{len(concurrent)} concurrent operations succeeded and violated invariant {invariant or 'state consistency'}: {effects}")
            elif violated:
                reasons.append(f"state invariant {invariant or 'state consistency'} was violated: {effects}")
        else:
            return _result(False, f"unsupported business-logic pattern: {p}", [], {"unsupported": True})

        matched = bool(reasons)
        detail = "; ".join(reasons) if matched else "operations satisfied the declared state-machine and concurrency invariants"
        ev = []
        if matched:
            ev = [
                _ev("Operation trace", f"operations={[(o.get('id'), o.get('type'), o.get('state_before'), o.get('state_after'), o.get('result')) for o in ops]}",
                    src + "#trace", "logic:trace"),
                _ev("State-machine / effect observation", f"policy={policy} effects={effects} recovery={recovery}",
                    src + "#effects", "logic:effects"),
            ]
        facts.update({"duplicate_keys": duplicate_keys, "operations": len(ops)})
        return _result(matched, detail, ev, facts)

    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


# ---------------------------------------------------------------------------
# Engine F: Patch Regression Intelligence
# ---------------------------------------------------------------------------
class PatchRegressionEngine:
    engine = "F"
    name = "Patch Regression Intelligence"

    @classmethod
    def evaluate(cls, rule: dict, case: dict) -> dict:
        p = str(rule.get("pattern") or "")
        data = case.get("data") or case
        fix = data.get("fix") or {}
        patch = data.get("patch") or {}
        advisory = data.get("advisory") or {}
        src = _txt(data.get("source") or case.get("source") or "synthetic://vpi/patch")
        requirements = fix.get("requirements") or []
        residual = fix.get("residual_paths") or []
        variants = fix.get("variant_matches") or []
        tests = fix.get("tests") or []
        reasons: list[str] = []
        facts: dict[str, Any] = {"pattern": p, "requirements": len(requirements), "residual_paths": residual, "variant_matches": variants}

        unsatisfied = [r for r in requirements if not bool(r.get("satisfied", False))]
        # Optional static token check from the rule. The tokens are identifiers,
        # never payloads, and only compare presence in the supplied patch text.
        required_tokens = rule.get("params", {}).get("required_fix_tokens") or []
        after = str(patch.get("after") or "")
        missing_tokens = [t for t in required_tokens if t not in after] if after else []

        if p in ("patch.incomplete_fix", "patch.boundary_mismatch", "patch.component_mismatch"):
            if unsatisfied:
                reasons.append("unmet fix requirements: " + "; ".join(f"{r.get('id', '?')}: {r.get('description', '')}" for r in unsatisfied))
            if missing_tokens:
                reasons.append("required guard/sanitizer token missing from patched code: " + ", ".join(missing_tokens))
            if residual:
                reasons.append("residual vulnerable path remains: " + ", ".join(str(x) for x in residual))
        elif p == "patch.variant_detection":
            if variants:
                reasons.append("related component still matches the vulnerable pattern: " + ", ".join(str(x) for x in variants))
            if residual:
                reasons.append("same defect remains reachable through: " + ", ".join(str(x) for x in residual))
        elif p == "patch.regression_coverage":
            if not tests or any(not bool(t.get("catches_regression", False)) for t in tests):
                reasons.append("regression tests do not catch the original defect or its variants")
        elif p == "patch.original_poc_reuse":
            if bool(fix.get("reuses_original_poc", False)) or bool(fix.get("payload_blind_replay", False)):
                reasons.append("validation blindly reuses the original proof-of-concept payload instead of testing the root-cause property")
        elif p == "patch.variant_rule_connection":
            if not fix.get("connected_engines") or not fix.get("rule_ids"):
                reasons.append("vulnerability is not connected to relevant APEX detection engines/rules")
        else:
            return _result(False, f"unsupported patch pattern: {p}", [], {"unsupported": True})

        matched = bool(reasons)
        detail = "; ".join(reasons) if matched else "patch satisfies the root-cause remediation and regression checks"
        ev = []
        if matched:
            ev = [
                _ev("Root-cause fix requirements", f"advisory={advisory.get('cve') or advisory.get('id') or 'not-recorded'} requirements={requirements} missing_tokens={missing_tokens}",
                    src + "#requirements", "patch:requirements"),
                _ev("Residual path / variant observation", f"residual_paths={residual} variant_matches={variants} tests={tests}",
                    src + "#variants", "patch:variants"),
            ]
        facts.update({"unsatisfied_requirements": [r.get("id") for r in unsatisfied], "missing_tokens": missing_tokens})
        return _result(matched, detail, ev, facts)

    @classmethod
    def run(cls, rule: dict, case: dict) -> dict:
        return cls.evaluate(rule, case)


ENGINES = {
    "A": AuthorizationEngine,
    "B": ResourceComplexityEngine,
    "C": ContentTrustBoundaryEngine,
    "D": ProtocolCanonicalizationEngine,
    "E": BusinessLogicEngine,
    "F": PatchRegressionEngine,
}


def evaluate_case(rule: dict, case: dict) -> dict:
    """Evaluate one observation bundle with the engine that owns the rule."""
    engine = str(rule.get("engine") or "")
    if engine not in ENGINES:
        return _result(False, f"unknown engine: {engine}", [], {"unsupported": True})
    return ENGINES[engine].evaluate(rule, case)


def run_embedded_tests(rule: dict) -> dict:
    """Run every embedded positive/negative fixture. Pure, deterministic, offline."""
    import time
    started = time.perf_counter()
    pos = neg = tp = fn = fp = tn = 0
    details: list[dict] = []
    evidence_items = 0
    expected_evidence = 0
    for fx in rule.get("fixtures") or rule.get("test_fixtures") or []:
        expected = str(fx.get("expected") or "positive").lower()
        case = fx.get("case") or {}
        t0 = time.perf_counter()
        res = evaluate_case(rule, case)
        elapsed = (time.perf_counter() - t0) * 1000
        hit = bool(res.get("matched"))
        if expected == "positive":
            pos += 1
            # Evidence completeness is the share of expected positive findings
            # whose evidence items all carry a key, summary, detail and source.
            expected_evidence += 1
            valid_evidence = [e for e in (res.get("evidence") or []) if e.get("key") and e.get("summary") and e.get("detail") and e.get("source")]
            if hit and len(valid_evidence) == len(res.get("evidence") or []) and valid_evidence:
                evidence_items += 1
            if hit:
                tp += 1
            else:
                fn += 1
        else:
            neg += 1
            if hit:
                fp += 1
            else:
                tn += 1
        details.append({"id": fx.get("id", ""), "expected": expected, "matched": hit, "duration_ms": round(elapsed, 4),
                        "reason": res.get("reason", ""), "evidence_items": len(res.get("evidence") or [])})
    duration = (time.perf_counter() - started) * 1000
    tpr = tp / pos if pos else 0.0
    fpr = fp / neg if neg else 0.0
    fnr = fn / pos if pos else 0.0
    # Evidence completeness is the share of expected positive findings whose
    # evidence items all carry a key, summary and detail. It is not a claim
    # about evidence beyond the embedded synthetic fixture.
    completeness = evidence_items / expected_evidence if expected_evidence else (1.0 if not details else 0.0)
    status = "pass" if pos and neg and fn == 0 and fp == 0 else ("incomplete" if not pos or not neg else "fail")
    return {"positive_total": pos, "negative_total": neg, "true_positive": tp, "false_negative": fn,
            "false_positive": fp, "true_negative": tn, "tpr": round(tpr, 4), "fpr": round(fpr, 4),
            "fnr": round(fnr, 4), "detection_latency_ms": round(duration / max(1, len(details)), 4),
            "evidence_completeness": round(completeness, 4), "execution_cost_ms": round(duration, 4),
            "status": status, "details": details}
