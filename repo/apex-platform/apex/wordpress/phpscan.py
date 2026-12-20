"""WordPress-aware PHP static analysis.

Design: lexical, function-scoped taint tracking. Variables become tainted when assigned from
request sources; WordPress sanitizers/escapers remove taint only for the contexts they protect
(e.g. esc_html cleans HTML output but NOT SQL; absint cleans everything). Handler resolution maps
wp_ajax_*/admin_post_*/REST/shortcode registrations to function bodies so authorization
(capability + nonce) logic is judged in context.

Honest limits: no inter-procedural or object-property taint, no include resolution, no type
inference. Every result is a hypothesis (POTENTIAL at most). Static analysis never CONFIRMS.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from pathlib import Path

CONTEXTS = {"sql", "html", "file", "exec", "deser", "include"}
SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['\"]HTTP_|\$_SERVER\s*\[\s*['\"](?:REQUEST_URI|QUERY_STRING|PHP_SELF)['\"]\s*\]|\$request\s*(?:->get_param|->get_params|\[)|\$atts\b|\$params\b|php://input")
VAR_RE = re.compile(r"\$([A-Za-z_]\w*)")

# sanitizer -> contexts it removes taint for
SANITIZERS: dict[str, set[str]] = {
    "absint": CONTEXTS, "intval": CONTEXTS, "floatval": CONTEXTS, "(int)": CONTEXTS, "(float)": CONTEXTS, "(bool)": CONTEXTS,
    "sanitize_key": CONTEXTS, "sanitize_title": {"sql", "html", "file"}, "sanitize_file_name": {"html", "file", "sql"}, "basename": {"file"},
    "sanitize_text_field": {"html"}, "sanitize_textarea_field": {"html"}, "sanitize_email": {"html"}, "esc_html": {"html"}, "esc_attr": {"html"},
    "esc_url": {"html"}, "esc_url_raw": {"html"}, "esc_textarea": {"html"}, "wp_kses": {"html"}, "wp_kses_post": {"html"}, "esc_js": {"html"},
    "esc_sql": {"sql"}, "htmlspecialchars": {"html"}, "wp_json_encode": {"html"}, "json_encode": {"html"}, "number_format": CONTEXTS,
}
SAN_ALT = "|".join(sorted((re.escape(k) for k in SANITIZERS if not k.startswith("(")), key=len, reverse=True))
SAN_CALL_RE = re.compile(rf"(?<![\w>])({SAN_ALT})\s*\(")
CAST_RE = re.compile(r"\(\s*(int|float|bool)\s*\)")
STATE_CHANGE_RE = re.compile(r"\$wpdb\s*->\s*(?:insert|update|delete|query|replace)\s*\(|\b(?:update_option|add_option|delete_option|update_user_meta|update_post_meta|delete_post_meta|wp_insert_post|wp_update_post|wp_delete_post|wp_delete_user|wp_update_user|wp_set_password|file_put_contents|unlink|move_uploaded_file|wp_mail|set_transient|delete_transient|wp_insert_user|update_term_meta)\s*\(")


@dataclass
class PhpFinding:
    rule_id: str
    file: str
    line: int
    function: str
    title: str
    detail: str
    snippet: str
    severity: str
    confidence: str = "low"


@dataclass
class FileAnalysis:
    path: str
    findings: list[PhpFinding] = field(default_factory=list)
    hooks: list[dict] = field(default_factory=list)
    shortcodes: list[str] = field(default_factory=list)
    ajax: list[dict] = field(default_factory=list)
    rest_routes: list[dict] = field(default_factory=list)
    admin_pages: list[str] = field(default_factory=list)
    post_types: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    unresolved_handlers: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)


def strip_comments(src: str) -> str:
    """Blank out comments while preserving line numbers and string contents."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "'\"":
            q = c
            j = i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1]); i = j + 1
        elif src.startswith("//", i) or (c == "#" and not src.startswith("#[", i)):
            j = src.find("\n", i)
            j = n if j < 0 else j
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        else:
            out.append(c); i += 1
    return "".join(out)


def _match_close(src: str, open_idx: int, o: str, c: str) -> int:
    depth, i, n = 0, open_idx, len(src)
    while i < n:
        ch = src[i]
        if ch in "'\"":
            q = ch; i += 1
            while i < n and src[i] != q:
                i += 2 if src[i] == "\\" else 1
        elif ch == o:
            depth += 1
        elif ch == c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


FUNC_RE = re.compile(r"\bfunction\s*&?\s*([A-Za-z_]\w*)?\s*\(")


def extract_functions(src: str) -> list[dict]:
    funcs = []
    for m in FUNC_RE.finditer(src):
        p_open = m.end() - 1
        p_close = _match_close(src, p_open, "(", ")")
        j = p_close + 1
        # skip "use (...)" and return types until '{' or ';'
        while j < len(src) and src[j] not in "{;":
            j += 1
        if j >= len(src) or src[j] == ";":
            continue
        end = _match_close(src, j, "{", "}")
        line = src.count("\n", 0, m.start()) + 1
        name = m.group(1) or f"<closure@{line}>"
        funcs.append({"name": name, "start": m.start(), "body_start": j + 1, "end": end, "line": line,
                      "params": re.findall(r"\$(\w+)", src[p_open:p_close]), "body": src[j + 1:end]})
    return funcs


def _split_statements(body: str, base_line: int):
    """Yield (line, statement) split at ';' / '{' / '}' outside parentheses, brackets and strings."""
    i, n, start, depth = 0, len(body), 0, 0

    def emit(end: int):
        seg = body[start:end]
        st = seg.strip()
        if st:
            lead = len(seg) - len(seg.lstrip())
            return base_line + body.count("\n", 0, start + lead), st
        return None

    while i < n:
        ch = body[i]
        if ch in "'\"":
            q = ch; i += 1
            while i < n and body[i] != q:
                i += 2 if body[i] == "\\" else 1
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in ";{}":
            r = emit(i)
            if r:
                yield r
            start = i + 1
        i += 1
    r = emit(n)
    if r:
        yield r


def _expr_taint(expr: str, tainted: dict[str, set[str]]) -> set[str]:
    """Contexts for which the expression is still attacker-influenced."""
    ctxs: set[str] = set()
    has_src = bool(SOURCE_RE.search(expr))
    used = [v for v in VAR_RE.findall(expr) if v in tainted]
    if not has_src and not used:
        return set()
    cur = set(CONTEXTS)
    if re.search(r"\bin_array\s*\(|\barray_key_exists\s*\(", expr):
        return set()   # allowlist validation pattern (documented heuristic)
    if not has_src:
        cur = set()
        for v in used:
            cur |= tainted[v]
    # sanitizer present anywhere in expression -> remove protected contexts (lexical approximation)
    for m in SAN_CALL_RE.finditer(expr):
        cur -= SANITIZERS[m.group(1)]
    if CAST_RE.search(expr):
        cur -= CONTEXTS
    if re.search(r"\$wpdb\s*->\s*prepare\s*\(", expr):
        cur.discard("sql")
    return cur


def _snippet(src_lines: list[str], line: int) -> str:
    return src_lines[line - 1].strip()[:160] if 0 < line <= len(src_lines) else ""


def analyze_source(path: str, raw: str) -> FileAnalysis:
    fa = FileAnalysis(path=path)
    src = strip_comments(raw)
    lines = raw.splitlines()
    funcs = extract_functions(src)
    fa.functions = [f["name"] for f in funcs]
    by_name = {f["name"]: f for f in funcs}

    def add(rule, fn, line, title, detail, sev, conf="low"):
        fa.findings.append(PhpFinding(rule, path, line, fn, title, detail, _snippet(lines, line), sev, conf))

    # --- hook registration --------------------------------------------
    handler_kind: dict[str, list[str]] = {}
    hook_re = re.compile(r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)(\w+)['\"]\s*,\s*(?:(?:array\s*\(|\[)\s*(?:\$this|__CLASS__|['\"]\w+['\"]|\w+::class)\s*,\s*)?['\"](\w+)['\"]")
    for m in hook_re.finditer(src):
        kind, action, fn = m.group(1), m.group(2), m.group(3)
        fa.ajax.append({"hook": kind + action, "handler": fn, "public": "nopriv" in kind})
        handler_kind.setdefault(fn, []).append(kind)
    for m in re.finditer(r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)(\w+)['\"]\s*,\s*function", src):
        fa.ajax.append({"hook": m.group(1) + m.group(2), "handler": "<closure>", "public": "nopriv" in m.group(1)})
        line = src.count("\n", 0, m.start()) + 1
        cl = next((f for f in funcs if f["name"].startswith("<closure@") and abs(f["line"] - line) <= 1), None)
        if cl:
            handler_kind.setdefault(cl["name"], []).append(m.group(1))
    for m in re.finditer(r"add_action\s*\(\s*['\"]([\w\-]+)['\"]", src):
        fa.hooks.append({"type": "action", "name": m.group(1)})
    for m in re.finditer(r"add_filter\s*\(\s*['\"]([\w\-]+)['\"]", src):
        fa.hooks.append({"type": "filter", "name": m.group(1)})
    sc_handlers: set[str] = set()
    for m in re.finditer(r"add_shortcode\s*\(\s*['\"]([\w\-]+)['\"]\s*,\s*(?:(?:array\s*\(|\[)[^,]+,\s*)?['\"](\w+)['\"]", src):
        fa.shortcodes.append(m.group(1)); sc_handlers.add(m.group(2))
    for m in re.finditer(r"add_(?:menu|submenu|options|management|theme)_page\s*\([^;]*?['\"]([\w\-.]+)['\"]\s*,\s*(?:['\"]\w+['\"]|\w+)\s*\)?", src):
        pass
    fa.admin_pages = re.findall(r"add_(?:menu|submenu|options)_page\s*\([^;]*?['\"]([\w\-]+)['\"]\s*,\s*(?:array|\[|['\"]\w+['\"])", src)[:20]
    fa.post_types = re.findall(r"register_post_type\s*\(\s*['\"]([\w\-]+)['\"]", src)
    fa.tables = re.findall(r"CREATE TABLE(?: IF NOT EXISTS)?\s+[`{$\w>\-.]*?(\w*)`?\s*\(", src)[:10]

    # --- REST routes ----------------------------------------------------
    for m in re.finditer(r"register_rest_route\s*\(", src):
        po = m.end() - 1
        pc = _match_close(src, po, "(", ")")
        block = src[po:pc + 1]
        line = src.count("\n", 0, m.start()) + 1
        ns = re.search(r"\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]", block)
        methods = re.findall(r"['\"]methods['\"]\s*=>\s*([^,\n]+)", block)
        perm = re.search(r"['\"]permission_callback['\"]\s*=>\s*(.+?)(?:,\s*['\"]|\s*\]|\s*\)\s*[,)]|$)", block, re.S)
        perm_txt = perm.group(1).strip().rstrip(",").strip() if perm else None
        mtxt = " ".join(methods).upper()
        state_changing = any(x in mtxt for x in ("POST", "PUT", "PATCH", "DELETE", "CREATABLE", "EDITABLE", "DELETABLE", "ALLMETHODS"))
        route = {"namespace": ns.group(1) if ns else "?", "route": ns.group(2) if ns else "?", "methods": mtxt or "GET", "permission_callback": perm_txt, "line": line}
        fa.rest_routes.append(route)
        if perm_txt is None:
            add("WP-PHP-REST", "register_rest_route", line, "REST route without permission_callback",
                "Since WP 5.5 a missing permission_callback leaves the route public; no authorization is enforced.", "high" if state_changing else "medium")
        elif re.match(r"['\"]?__return_true['\"]?", perm_txt):
            if state_changing:
                add("WP-PHP-REST", "register_rest_route", line, "State-changing REST route is public (__return_true)",
                    "permission_callback returns true for a write-capable route; verify this is intended and that the callback enforces its own checks.", "high")
            else:
                add("WP-PHP-REST", "register_rest_route", line, "Public read-only REST route", "Intentionally public (__return_true); confirm no sensitive data is returned.", "info")

    # --- per-function taint ------------------------------------------------
    scopes = [(f["name"], f["body"], f["body_start"], f["params"]) for f in funcs]
    scopes.append(("(file scope)", re.sub(r"function\b[^{;]*\{", "{", src), 0, []))
    for fname, body, bstart, params in scopes:
        if fname == "(file scope)" and not re.search(r"\$_(GET|POST|REQUEST|COOKIE)", body):
            continue
        is_sc = fname in sc_handlers
        tainted: dict[str, set[str]] = {}
        if is_sc:
            tainted["atts"] = set(CONTEXTS)
        base_line = src.count("\n", 0, bstart) + 1 if bstart else 1
        for line, st in _split_statements(body, base_line):
            if not st:
                continue
            ln = line
            # assignments
            am = re.match(r"^(?:\$(\w+)\s*(\.?=)\s*)(?!=)(.+)$", st, re.S)
            if am:
                var, rhs = am.group(1), am.group(3)
                t = _expr_taint(rhs, tainted)
                if am.group(2) == ".=":
                    t |= tainted.get(var, set())
                if t:
                    tainted[var] = t
                else:
                    tainted.pop(var, None) if am.group(2) == "=" else None
            # also  list/foreach not handled
            sink_stmt = st
            # SQL sinks
            for m in re.finditer(r"\$wpdb\s*->\s*(query|get_results|get_var|get_row|get_col)\s*\(", sink_stmt):
                po = m.end() - 1
                arg = sink_stmt[po:_match_close(sink_stmt, po, "(", ")") + 1]
                if "sql" in _expr_taint(arg, tainted):
                    add("WP-PHP-SQLI", fname, ln, "Request-derived data in SQL passed to $wpdb without prepare()",
                        "Tainted value reaches a query string without $wpdb->prepare()/numeric cast.", "high")
            # HTML sinks
            em = re.match(r"^(echo|print|printf|wp_die|_e)\b\s*\(?(.*)$", sink_stmt, re.S) or (re.match(r"^return\b(.*)$", sink_stmt, re.S) if is_sc else None)
            if em:
                expr = em.group(2) if em.lastindex and em.lastindex >= 2 else em.group(1)
                if "html" in _expr_taint(expr, tainted):
                    add("WP-PHP-XSS", fname, ln, "Request-derived data output without context-appropriate escaping",
                        "Tainted value reaches HTML output without esc_html/esc_attr/esc_url/wp_kses.", "medium")
            for m in re.finditer(r"<\?=\s*([^?]*?)\s*\?>", body):
                pass
            # include/require
            im = re.match(r"^(?:include|require)(?:_once)?\b\s*\(?(.*)$", sink_stmt, re.S)
            if im and "include" in _expr_taint(im.group(1), tainted):
                add("WP-PHP-INCL", fname, ln, "Dynamic file inclusion from request-derived value", "Path built from request data without an allowlist.", "high")
            for m in re.finditer(r"\b(file_put_contents|file_get_contents|readfile|unlink|fopen|copy|rename|mkdir)\s*\(", sink_stmt):
                po = m.end() - 1
                arg = sink_stmt[po:_match_close(sink_stmt, po, "(", ")") + 1]
                if "file" in _expr_taint(arg, tainted):
                    add("WP-PHP-INCL", fname, ln, f"Request-derived path used in {m.group(1)}()", "Possible path traversal / arbitrary file access.", "high" if m.group(1) in ("unlink", "file_put_contents", "rename") else "medium")
            for m in re.finditer(r"\bunserialize\s*\(", sink_stmt):
                po = m.end() - 1
                arg = sink_stmt[po:_match_close(sink_stmt, po, "(", ")") + 1]
                if _expr_taint(arg, tainted):
                    add("WP-PHP-DESER", fname, ln, "unserialize() on request-derived data", "PHP object injection risk if a gadget chain exists.", "high")
            for m in re.finditer(r"\b(system|exec|shell_exec|passthru|popen|proc_open|eval|assert|call_user_func|call_user_func_array|create_function)\s*\(", sink_stmt):
                po = m.end() - 1
                arg = sink_stmt[po:_match_close(sink_stmt, po, "(", ")") + 1]
                if _expr_taint(arg, tainted) & {"exec", "html", "sql"} and "exec" in _expr_taint(arg, tainted):
                    add("WP-PHP-EXEC", fname, ln, f"{m.group(1)}() receives request-derived data", "Possible command/code injection.", "critical")
            if re.search(r"\bmove_uploaded_file\s*\(", sink_stmt):
                if not re.search(r"wp_check_filetype|wp_handle_upload|wp_check_filetype_and_ext|mime_content_type|finfo_|in_array\s*\(\s*[^)]*ext", body):
                    add("WP-PHP-UPLOAD", fname, ln, "move_uploaded_file() without visible type validation",
                        "No file type/extension validation found in the same function.", "high")
        # authorization context for registered handlers
        kinds = handler_kind.get(fname, [])
        if kinds:
            body_nc = body
            has_cap = bool(re.search(r"current_user_can\s*\(|\bis_super_admin\s*\(|user_can\s*\(", body_nc))
            has_nonce = bool(re.search(r"check_ajax_referer\s*\(|wp_verify_nonce\s*\(|check_admin_referer\s*\(", body_nc))
            changes = bool(STATE_CHANGE_RE.search(body_nc))
            public = any("nopriv" in k for k in kinds)
            fl = next((f["line"] for f in funcs if f["name"] == fname), 1)
            if re.search(r"\bis_admin\s*\(\s*\)", body_nc) and not has_cap:
                add("WP-PHP-CAP", fname, fl, "is_admin() used where a capability check is expected",
                    "is_admin() only reports whether the admin UI is loaded (true for admin-ajax.php); it is not an authorization check.", "medium")
            if changes and not has_cap:
                add("WP-PHP-CAP", fname, fl, "State-changing " + ("unauthenticated " if public else "") + "handler without current_user_can()",
                    "Handler modifies data/options but no capability check was found in the function; any " + ("visitor" if public else "logged-in user") + " may reach it.",
                    "high" if public else "medium")
            if changes and not has_nonce:
                add("WP-PHP-NONCE", fname, fl, "State-changing handler without nonce verification",
                    "No check_ajax_referer/wp_verify_nonce found; CSRF possible if the endpoint relies on cookies. (Nonces are not authorization.)", "medium")
            if has_nonce and changes and not has_cap:
                add("WP-PHP-CAP", fname, fl, "Nonce present but no capability check (nonce is not authorization)",
                    "A nonce proves intent, not permission; any user who can obtain a nonce may pass.", "medium")
    # --- secrets (file level) ---------------------------------------------
    for m in re.finditer(r"""(?:define\s*\(\s*['"](\w*(?:PASSWORD|SECRET|API_?KEY|TOKEN)\w*)['"]\s*,\s*['"]([^'"]{8,})['"]|\$(\w*(?:password|secret|api_?key|token)\w*)\s*=\s*['"]([^'"]{8,})['"])""", src, re.I):
        val = m.group(2) or m.group(4)
        if re.search(r"here|example|changeme|your[-_ ]|xxx|\.\.\.|placeholder", val, re.I):
            continue
        line = src.count("\n", 0, m.start()) + 1
        add("WP-PHP-SECRET", "(file scope)", line, "Hardcoded credential-like value", "Value redacted. Move to environment/config outside web root.", "medium")
        fa.findings[-1].snippet = (m.group(1) or m.group(3)) + " = [REDACTED]"
    # unresolved handlers
    for h in fa.ajax:
        if h["handler"] not in by_name and h["handler"] != "<closure>":
            fa.unresolved_handlers.append(h["handler"])
    # dedupe identical findings
    seen, uniq = set(), []
    for f in fa.findings:
        k = (f.rule_id, f.line, f.title)
        if k not in seen:
            seen.add(k); uniq.append(f)
    fa.findings = uniq
    return fa


def analyze_path(root: str | Path) -> list[FileAnalysis]:
    root = Path(root)
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*.php") if "vendor" not in p.parts and "node_modules" not in p.parts)
    out = []
    for f in files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue
        out.append(analyze_source(str(f.relative_to(root.parent)) if not root.is_file() else f.name, raw))
    return out
