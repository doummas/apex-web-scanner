"""PHP adapter (WordPress-aware): builds the shared IR from PHP source.

Reuses the lexical primitives of ``apex.wordpress.phpscan`` (comment stripping,
function extraction, statement splitting, sanitizer table) and adds the pieces
needed for interprocedural analysis and WordPress trust-boundary correlation:
call sites, return values, handler registrations (AJAX, admin-post, REST,
shortcodes), capability and nonce checks.

Limits: no class hierarchy or object-property taint, no include resolution.
Results are hypotheses only.
"""
from __future__ import annotations
import re
from pathlib import Path

from .ir import AnalysisUnit, FunctionIR, SanitizerSpec, Step
from ...wordpress import phpscan

ALL_CTX = set(phpscan.CONTEXTS)
SANITIZERS = {name: SanitizerSpec(name, set(ctxs), "WordPress/PHP sanitizer") for name, ctxs in phpscan.SANITIZERS.items()}
# $wpdb->prepare() parameterises the query; treated as a SQL sanitizer for the
# value it wraps. It is not a sink: unparameterised interpolation remains a sink.
SANITIZERS["wpdb_prepare"] = SanitizerSpec("wpdb_prepare", {"sql"}, "$wpdb->prepare() parameterisation")

PHP_SOURCES = re.compile(
    r"\$_GET\b|\$_POST\b|\$_REQUEST\b|\$_COOKIE\b|\$_FILES\b|\$_SERVER\s*\[\s*['\"]HTTP_|"
    r"\$_SERVER\s*\[\s*['\"](?:REQUEST_URI|QUERY_STRING|PHP_SELF)['\"]\s*\]|\$request\s*->\s*(?:get_param|get_params|get_json_params|get_body_params|get_file_params)\s*\(|"
    r"\$request\s*\[|php://input|\$atts\b|\$attributes\b")
WP_BUILTINS = set("""absint intval floatval sanitize_key sanitize_title sanitize_text_field sanitize_textarea_field sanitize_email sanitize_file_name esc_html esc_attr esc_url esc_url_raw esc_textarea esc_js esc_sql wp_kses wp_kses_post wp_json_encode json_encode
current_user_can user_can is_super_admin check_ajax_referer wp_verify_nonce check_admin_referer wp_die _e __ _x printf sprintf echo print
isset empty in_array array_key_exists count strlen strtolower strtoupper trim str_replace preg_match preg_replace explode implode array_map array_filter
get_option update_option add_option delete_option get_user_meta update_user_meta get_post_meta update_post_meta wp_insert_post wp_update_post
add_action add_filter add_shortcode register_rest_route register_post_type wp_enqueue_script wp_enqueue_style
file_put_contents file_get_contents fopen fclose unlink move_uploaded_file wp_handle_upload wp_check_filetype
is_admin is_user_logged_in wp_redirect wp_safe_redirect header setcookie
wp_remote_get wp_remote_post wp_remote_request curl_init curl_exec
unserialize serialize maybe_unserialize
system exec shell_exec passthru popen proc_open eval assert create_function call_user_func call_user_func_array
include include_once require require_once
""".split())

AUTH_RE = re.compile(r"\b(current_user_can|user_can|is_super_admin)\s*\(")
NONCE_RE = re.compile(r"\b(check_ajax_referer|wp_verify_nonce|check_admin_referer)\s*\(")
SQL_SINK_RE = re.compile(r"\$wpdb\s*->\s*(query|get_results|get_var|get_row|get_col)\s*\(|\b(mysqli_query|mysql_query|pg_query)\s*\(|\$pdo\s*->\s*(query|exec)\s*\(")
FILE_SINK_RE = re.compile(r"\b(file_put_contents|file_get_contents|readfile|unlink|fopen|copy|rename|mkdir|move_uploaded_file|wp_handle_upload)\s*\(")
EXEC_SINK_RE = re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open|eval|assert|create_function)\s*\(")
DESER_RE = re.compile(r"\b(unserialize|maybe_unserialize)\s*\(")
SSRF_RE = re.compile(r"\b(wp_remote_get|wp_remote_post|wp_remote_request|curl_init|file_get_contents)\s*\(")
INCLUDE_RE = re.compile(r"\b(include|include_once|require|require_once)\b\s*\(?")
REDIRECT_RE = re.compile(r"\b(wp_redirect|wp_safe_redirect|header)\s*\(")


def _split_args(text: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [a for a in out if a]


def _call_after(stmt: str, pos: int) -> str:
    close = phpscan._match_close(stmt, pos, "(", ")")
    return stmt[pos:close + 1]


def _user_calls(stmt: str) -> list[tuple[str, list[str], int]]:
    calls = []
    for m in re.finditer(r"(?<![\w>:$])([A-Za-z_]\w*)\s*\(", stmt):
        name = m.group(1)
        if name in WP_BUILTINS or name in phpscan.SANITIZERS or name in {"array", "list", "isset", "unset", "new"}:
            continue
        args = _split_args(_call_after(stmt, m.end() - 1)[1:-1])
        calls.append((name, args, m.start()))
    for m in re.finditer(r"\$this\s*->\s*([A-Za-z_]\w*)\s*\(", stmt):
        args = _split_args(_call_after(stmt, m.end() - 1)[1:-1])
        calls.append((m.group(1), args, m.start()))
    return calls


def _sanitizers_in(expr: str) -> list[str]:
    return [m.group(1) for m in phpscan.SAN_CALL_RE.finditer(expr)]


def _steps_for_body(fn: FunctionIR, body: str, base_line: int) -> None:
    for line, st in phpscan._split_statements(body, base_line):
        stripped = st.strip()
        if not stripped:
            continue
        # assignments
        am = re.match(r"^\$([A-Za-z_]\w*)\s*(\.?=)\s*(.+)$", stripped, re.S)
        if am and not stripped.startswith("$wpdb->"):
            var, op, rhs = am.group(1), am.group(2), am.group(3)
            is_src = bool(PHP_SOURCES.search(rhs))
            fn.steps.append(Step(line=line, kind="assign", var=var, expr=rhs, sanitizers=_sanitizers_in(rhs),
                                 from_source=is_src, detail="request data" if is_src else ""))
        # sinks
        for m in SQL_SINK_RE.finditer(stripped):
            arg = _call_after(stripped, m.end() - 1)
            sani = _sanitizers_in(arg)
            if re.search(r"\$wpdb\s*->\s*prepare\s*\(", arg):
                sani.append("wpdb_prepare")
            fn.steps.append(Step(line=line, kind="sink", expr=arg, context="sql", sink=m.group(0).split("(")[0].strip(),
                                 sanitizers=sani, detail="database query constructed in PHP"))
        em = re.match(r"^(echo|print|printf|wp_die|_e)\b\s*\(?(.*)$", stripped, re.S)
        if em:
            fn.steps.append(Step(line=line, kind="sink", expr=em.group(2), context="html", sink=em.group(1),
                                 detail="HTML output"))
        for m in INCLUDE_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end()), context="include", sink=m.group(1)))
        for m in FILE_SINK_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end() - 1), context="file", sink=m.group(1)))
        for m in EXEC_SINK_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end() - 1), context="exec", sink=m.group(1)))
        for m in DESER_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end() - 1), context="deser", sink=m.group(1)))
        for m in SSRF_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end() - 1), context="ssrf", sink=m.group(1)))
        for m in REDIRECT_RE.finditer(stripped):
            fn.steps.append(Step(line=line, kind="sink", expr=_call_after(stripped, m.end() - 1), context="redirect", sink=m.group(1)))
        rm = re.match(r"^return\b(.*)$", stripped, re.S)
        if rm:
            fn.steps.append(Step(line=line, kind="return", expr=rm.group(1)))
            if re.search(r"['\"]<[a-z!/]", rm.group(1), re.I):
                fn.steps.append(Step(line=line, kind="sink", expr=rm.group(1), context="html", sink="return HTML",
                                     detail="HTML returned from handler"))
        # calls to user functions
        for name, args, _pos in _user_calls(stripped):
            if re.match(r"^return\b", stripped):
                continue
            fn.steps.append(Step(line=line, kind="call", callee=name, args=args))


def _rest_callbacks(src: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r"register_rest_route\s*\(", src):
        block = _call_after(src, m.end() - 1)
        cb = re.search(r"['\"]callback['\"]\s*=>\s*(?:(?:array|\[)\s*[^,]+,\s*)?['\"](\w+)['\"]", block)
        route = re.search(r"\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]", block)
        if cb:
            label = f"REST {route.group(1)}{route.group(2)}" if route else "REST route"
            out.setdefault(cb.group(1), label)
        cb2 = re.search(r"['\"]callback['\"]\s*=>\s*function", block)
        if cb2:
            line = src.count("\n", 0, m.start()) + 1
            out.setdefault(f"<closure@{line}>", "REST closure")
    return out


def _handler_map(src: str) -> dict[str, str]:
    out: dict[str, str] = {}
    hook_re = re.compile(r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)(\w+)['\"]\s*,\s*(?:(?:array\s*\(|\[)\s*(?:\$this|__CLASS__|['\"]\w+['\"]|\w+::class)\s*,\s*)?['\"](\w+)['\"]")
    for m in hook_re.finditer(src):
        out.setdefault(m.group(3), f"{m.group(1)}{m.group(2)}" + (" (unauthenticated)" if "nopriv" in m.group(1) else ""))
    for m in re.finditer(r"add_shortcode\s*\(\s*['\"]([\w\-]+)['\"]\s*,\s*(?:(?:array\s*\(|\[)[^,]+,\s*)?['\"](\w+)['\"]", src):
        out.setdefault(m.group(2), f"shortcode [{m.group(1)}]")
    out.update(_rest_callbacks(src))
    return out


def analyze_file(path: str, raw: str) -> tuple[FunctionIR, ...]:
    src = phpscan.strip_comments(raw)
    funcs = phpscan.extract_functions(src)
    handlers = _handler_map(src)
    out: list[FunctionIR] = []
    for f in funcs:
        fn = FunctionIR(name=f["name"], file=path, line=f["line"], language="php", params=f["params"],
                        entry=handlers.get(f["name"], ""), heuristic=False,
                        source_kind=handlers.get(f["name"], ""))
        body = f["body"]
        _steps_for_body(fn, body, f["line"])
        fn.auth_checks = sorted(set(f"call {m.group(1)}()" for m in AUTH_RE.finditer(body)))
        fn.nonce_checks = sorted(set(f"call {m.group(1)}()" for m in NONCE_RE.finditer(body)))
        out.append(fn)
    return tuple(out)


def analyze_tree(root: str | Path) -> AnalysisUnit:
    root = Path(root)
    files = [root] if root.is_file() and root.suffix == ".php" else (
        [p for p in root.rglob("*.php") if "vendor" not in p.parts and "node_modules" not in p.parts] if root.is_dir() else [])
    unit = AnalysisUnit(language="php", sanitizers=dict(SANITIZERS), heuristic=False)
    for f in files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue
        rel = f.name if root.is_file() else str(f.relative_to(root))
        unit.functions.extend(analyze_file(rel, raw))
    return unit
