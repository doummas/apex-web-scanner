"""WordPress vulnerability research.

Builds on the existing WordPress PHP scanner (``apex.wordpress.phpscan``) and
correlates PHP functions, hooks, capability checks, nonce checks and request
handlers into structured hypotheses. It also adds checks that need WordPress
semantics rather than generic taint: multisite isolation and WooCommerce
object-level access control.

Every result is a research candidate. Static evidence never confirms a
vulnerability, and nonce presence is never treated as authorization.
"""
from __future__ import annotations
import hashlib
import re
from pathlib import Path

from ..wordpress import phpscan
from .hypotheses import CWE, CWE_NAME, IMPACT, OWASP, Hypothesis

RULE = "RES-WP-001"

RULE_CONTEXT = {
    "WP-PHP-SQLI": "sql", "WP-PHP-XSS": "html", "WP-PHP-INCL": "include",
    "WP-PHP-DESER": "deser", "WP-PHP-EXEC": "exec", "WP-PHP-UPLOAD": "file",
    "WP-PHP-CAP": "authz", "WP-PHP-NONCE": "csrf", "WP-PHP-REST": "authz",
    "WP-PHP-SECRET": "secret",
}
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}


def _hid(*parts: str) -> str:
    return "HYP-WP-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:12].upper()


def _hypothesis(*, component: str, file: str, line: int, function: str, context: str, title: str,
                detail: str, snippet: str, severity: str, entry: str = "", missing: list[str] | None = None,
                auth: list[str] | None = None, nonce: list[str] | None = None) -> Hypothesis:
    cwe = CWE.get(context, "CWE-693")
    if context == "include" and "file" in title.lower():
        cwe = "CWE-22"
    missing_verification = [
        "Confirm the handler is reachable in the installed WordPress configuration (hook registration, route permissions).",
        "Reproduce the behaviour against an authorized local WordPress build with a test account of the relevant role.",
        "Confirm the finding is not already covered by a known plugin/core advisory for this version.",
    ] + (missing or [])
    if auth:
        missing_verification.append("A capability check exists in the function; verify it runs before the vulnerable operation on every path.")
    if nonce and not auth:
        missing_verification.append("A nonce check exists but no capability check: a nonce proves intent, not permission.")
    return Hypothesis(
        id=_hid(file, function, title, str(line)), rule_id=RULE, title=title, language="php", component=component,
        file=file, line=line, function=function, context=context, sink=title,
        trust_boundary=entry or "WordPress component (entry point not correlated)",
        reachable=bool(entry), data_flow=[{"file": file, "line": line, "function": function, "kind": "sink", "detail": snippet}],
        unsafe_operation=title, missing_validation=[detail],
        potential_impact=IMPACT.get(context, "The weakness may allow an attacker to influence a security-sensitive operation."),
        evidence=[{"kind": "source_snippet", "summary": f"{file}:{line} in {function}()", "detail": snippet, "source": f"{file}:{line}"}],
        missing_verification=missing_verification, cwe=[cwe], owasp=[OWASP.get(context, "A04:2021-Insecure Design")],
        heuristic=False, auth_checks=auth or [], nonce_checks=nonce or [], severity=severity, confidence="low")


def _wp_extra_checks(path: str, raw: str, fa: phpscan.FileAnalysis, component: str) -> list[Hypothesis]:
    """Checks requiring WordPress semantics: multisite isolation and WooCommerce object access."""
    out: list[Hypothesis] = []
    lines = raw.splitlines()
    auth_names = ["current_user_can", "is_super_admin", "user_can"]
    for m in re.finditer(r"\bswitch_to_blog\s*\(", raw):
        line = raw.count("\n", 0, m.start()) + 1
        window = raw[max(0, m.start() - 800):m.start() + 800]
        if any(a in window for a in auth_names):
            continue
        out.append(_hypothesis(
            component=component, file=path, line=line, function="(file scope)", context="authz",
            title="Multisite blog switch without a visible capability check",
            detail="switch_to_blog() changes the site context; without a capability check the surrounding code may read or modify another site's data.",
            snippet=lines[line - 1].strip()[:200] if line <= len(lines) else "",
            severity="medium", missing=["Demonstrate cross-site data access with two synthetic sites and low-privilege users."]))
    if re.search(r"\bwc_get_order\s*\(|\bwc_get_orders\s*\(|->get_order\b", raw):
        for fn in fa.functions:
            body_m = re.search(rf"function\s+{re.escape(fn)}\s*\([^)]*\)\s*\{{", raw)
            if not body_m:
                continue
            body = raw[body_m.start():body_m.start() + 6000]
            if not re.search(r"\bwc_get_order\s*\(|->get_order\b", body):
                continue
            if re.search(r"current_user_can\s*\(\s*['\"](?:manage_woocommerce|edit_shop_order|read_shop_order)", body):
                continue
            if re.search(r"get_current_user_id\s*\(\s*\)\s*===?\s*\$order->get_user_id|get_customer_id\s*\(\s*\)\s*===?", body):
                continue
            line = raw.count("\n", 0, body_m.start()) + 1
            out.append(_hypothesis(
                component=component, file=path, line=line, function=fn, context="access_control",
                title="WooCommerce order accessed without a visible ownership or capability check",
                detail="Order data is fetched by an identifier without a capability check or ownership comparison in the same function; this is an IDOR hypothesis.",
                snippet=lines[line - 1].strip()[:200] if line <= len(lines) else "",
                severity="high", missing=["Use synthetic orders belonging to two different test customers and verify whether one can read the other's order."]))
    return out


def analyze_component(root: str | Path, component: str | None = None) -> tuple[list[Hypothesis], dict]:
    """Analyze an authorized WordPress plugin/theme/core tree. Returns hypotheses + correlation inventory."""
    root = Path(root)
    comp = component or root.name
    hypotheses: list[Hypothesis] = []
    inventory: dict = {"component": comp, "files": 0, "handlers": [], "unresolved_handlers": [], "capability_checks": 0,
                       "nonce_checks": 0, "rest_routes": [], "hooks": 0, "shortcodes": []}
    for fa in phpscan.analyze_path(root):
        inventory["files"] += 1
        inventory["unresolved_handlers"].extend(fa.unresolved_handlers)
        inventory["hooks"] += len(fa.hooks)
        inventory["shortcodes"].extend(fa.shortcodes)
        for h in fa.ajax:
            inventory["handlers"].append({"kind": "ajax", "hook": h["hook"], "handler": h["handler"], "public": h["public"], "file": fa.path})
        for r in fa.rest_routes:
            inventory["rest_routes"].append({**r, "file": fa.path})
        raw_file = root if root.is_file() else (root.parent / fa.path)
        try:
            raw = raw_file.read_text(errors="replace")
        except OSError:
            raw = ""
        # The shared PHP scanner reports paths relative to the scan root's
        # parent, while the semantic adapter reports paths relative to the root.
        # Normalize here so the same file has one identity for de-duplication.
        rel_path = fa.path
        if not root.is_file():
            prefix = root.name + "/"
            if rel_path.startswith(prefix):
                rel_path = rel_path[len(prefix):]
        entries: dict[str, str] = {}
        for h in fa.ajax:
            if h["handler"] in fa.functions:
                entries[h["handler"]] = f"AJAX action {h['hook']}" + (" (unauthenticated)" if h["public"] else "")
        for r in fa.rest_routes:
            cb = r.get("callback")
            if cb and cb in fa.functions:
                perm = r.get("permission_callback")
                suffix = "" if perm not in (None, "__return_true") else " (permission callback missing or __return_true)"
                entries[cb] = f"REST route {r['namespace']}{r['route']}{suffix}"
        for f in fa.findings:
            ctx = RULE_CONTEXT.get(f.rule_id, "authz")
            fn_entry = entries.get(f.function, "")
            hypotheses.append(_hypothesis(
                component=comp, file=rel_path, line=f.line, function=f.function, context=ctx,
                title=f"WordPress: {f.title}", detail=f.detail, snippet=f.snippet,
                severity=SEV.get(f.severity, "medium"), entry=fn_entry))
            if f.rule_id == "WP-PHP-CAP":
                inventory["capability_checks"] += 1
            if f.rule_id == "WP-PHP-NONCE":
                inventory["nonce_checks"] += 1
        hypotheses.extend(_wp_extra_checks(rel_path, raw, fa, comp))
    # de-duplicate by (file, line, title)
    seen, uniq = set(), []
    for h in hypotheses:
        k = (h.file, h.line, h.title)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(h)
    return uniq, inventory
