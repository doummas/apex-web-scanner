"""JavaScript/TypeScript adapter using a lightweight brace-structured parser.

This is intentionally dependency-free. It recognises function declarations,
arrow functions, class methods and object methods, then extracts taint-relevant
statements. Parsing is approximate, so the adapter is marked heuristic: its
flows can never be promoted to a validated finding without dynamic proof.
"""
from __future__ import annotations
import re
from pathlib import Path

from .ir import AnalysisUnit, FunctionIR, SanitizerSpec, Step

ALL_CTX = {"sql", "html", "file", "exec", "deser", "ssrf", "redirect", "include", "ldap"}
SANITIZERS = {
    "parseInt": SanitizerSpec("parseInt", set(ALL_CTX), "numeric parse"),
    "parseFloat": SanitizerSpec("parseFloat", set(ALL_CTX), "numeric parse"),
    "Number": SanitizerSpec("Number", set(ALL_CTX), "numeric cast"),
    "encodeURIComponent": SanitizerSpec("encodeURIComponent", {"html", "redirect"}, "URL component encoding"),
    "DOMPurify.sanitize": SanitizerSpec("DOMPurify.sanitize", {"html"}, "HTML sanitizer"),
    "sanitizeHtml": SanitizerSpec("sanitizeHtml", {"html"}, "HTML sanitizer"),
    "escapeHtml": SanitizerSpec("escapeHtml", {"html"}, "HTML escaping"),
    "path.basename": SanitizerSpec("path.basename", {"file"}, "strips path components"),
    "basename": SanitizerSpec("basename", {"file"}, "strips path components"),
    "db.escape": SanitizerSpec("db.escape", {"sql"}, "SQL escaping"),
    "mysql.escape": SanitizerSpec("mysql.escape", {"sql"}, "SQL escaping"),
}

SOURCES = re.compile(
    r"\breq(?:uest)?\.(?:query|body|params|headers|cookies|url|path)\b|\bevent\.data\b|\blocation\.(?:search|hash|href)\b|"
    r"\bdocument\.(?:URL|referrer)\b|\bprocess\.argv\b|\bctx\.request\b|\bwindow\.name\b|\bthis\.props\.match\.params\b")

SANITIZER_CALL = re.compile(r"(?<![\w.])(?:" + "|".join(re.escape(k) for k in sorted(SANITIZERS, key=len, reverse=True)) + r")\s*\(")

BUILTINS = set("""if for while switch catch function return typeof new delete void await async yield console require module exports
parseInt parseFloat Number String Boolean Array Object JSON Math Date RegExp Promise Map Set Symbol Error Buffer
encodeURIComponent decodeURIComponent encodeURI decodeURI setTimeout setInterval clearTimeout clearInterval
isNaN isFinite alert confirm prompt fetch axios super this window document process global
""".split())

SINK_PATTERNS = [
    (re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\("), "html"),
    (re.compile(r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['\"`]|setInterval\s*\(\s*['\"`]"), "exec"),
    (re.compile(r"(?:child_process\.)?(?:exec|execSync|execFile|spawn|spawnSync)\s*\("), "exec"),
    (re.compile(r"\b(?:db|database|connection|pool|client|knex|sequelize)\.(?:query|execute|raw)\s*\(|\.prepare\s*\("), "sql"),
    (re.compile(r"\b(?:fs\.)?(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream|createWriteStream)\s*\("), "file"),
    (re.compile(r"\b(?:res|response)\.redirect\s*\(|\blocation\.assign\s*\(|\blocation\.replace\s*\("), "redirect"),
    (re.compile(r"\b(?:fetch|axios\.(?:get|post|put|delete)|http\.get|https\.get|request)\s*\("), "ssrf"),
    (re.compile(r"\b(?:vm\.runInNewContext|vm\.runInThisContext|serialize-javascript)\s*\("), "exec"),
    (re.compile(r"\b(?:require|import)\s*\(\s*[^'\"]"), "include"),
]
AUTH_RE = re.compile(r"\b(requireAuth|isAuthenticated|checkPermission|hasPermission|authorize|ensureLoggedIn|authMiddleware|verifyToken)\b")
ROUTE_RE = re.compile(r"\b(?:app|router|server)\.(get|post|put|patch|delete|all|use)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*(?:[A-Za-z_$][\w$]*\s*,\s*)*([A-Za-z_$][\w$]*)")
INLINE_ARROW_ROUTE_RE = re.compile(
    r"\b(?:app|router|server)\.(get|post|put|patch|delete|all)\s*\(\s*(['\"`])([^'\"`]+)\2\s*,"
    r"\s*(?:[A-Za-z_$][\w$.]*\s*,\s*)*(?:async\s*)?\(([^)]*)\)\s*=>\s*\{")
INLINE_FUNCTION_ROUTE_RE = re.compile(
    r"\b(?:app|router|server)\.(get|post|put|patch|delete|all)\s*\(\s*(['\"`])([^'\"`]+)\2\s*,"
    r"\s*(?:[A-Za-z_$][\w$.]*\s*,\s*)*(?:async\s+)?function\s*(?:[A-Za-z_$][\w$]*\s*)?\(([^)]*)\)\s*\{")


def strip_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i); i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2); j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        elif src[i] in "'\"`":
            q, j = src[i], i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1]); i = j + 1
        else:
            out.append(src[i]); i += 1
    return "".join(out)


def _match_close(src: str, open_idx: int, o: str, c: str) -> int:
    depth, i, n = 0, open_idx, len(src)
    while i < n:
        ch = src[i]
        if ch in "'\"`":
            q, i = ch, i + 1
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


def _split_args(text: str) -> list[str]:
    out, cur, depth = [], [], 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [a for a in out if a]


def _functions(src: str) -> list[dict]:
    funcs: list[dict] = []
    pats = [
        re.compile(r"\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)"),
        re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"),
        re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?([A-Za-z_$][\w$]*)\s*=>"),
        re.compile(r"(?m)^\s*(?:static\s+|async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"),
    ]
    seen: set[tuple[int, str]] = set()
    for pat in pats:
        for m in pat.finditer(src):
            name = m.group(1)
            if name in BUILTINS or name in {"constructor"}:
                continue
            if name in {"if", "for", "while", "switch", "catch", "with"}:
                continue
            brace = src.find("{", m.end())
            if brace < 0:
                continue
            # arrow functions can have an expression body; skip those without braces nearby
            if "=>" in m.group(0) and brace > src.find(";", m.end()) >= 0:
                continue
            if (brace, name) in seen:
                continue
            end = _match_close(src, brace, "{", "}")
            params = re.findall(r"[A-Za-z_$][\w$]*", m.group(2)) if m.lastindex and m.lastindex >= 2 and m.group(2) else []
            seen.add((brace, name))
            funcs.append({"name": name, "start": m.start(), "line": src.count("\n", 0, m.start()) + 1,
                          "body": src[brace + 1:end], "body_start": brace + 1, "params": params})
    funcs.sort(key=lambda f: f["start"])
    return funcs


def _entry_map(src: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in ROUTE_RE.finditer(src):
        out.setdefault(m.group(3), f"HTTP {m.group(1).upper()} {m.group(2)}")
    return out


def _inline_callbacks(src: str) -> list[dict]:
    """Extract route callbacks written inline, e.g. app.get('/x', (req, res) => {...})."""
    out: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for pat in (INLINE_ARROW_ROUTE_RE, INLINE_FUNCTION_ROUTE_RE):
        for m in pat.finditer(src):
            brace = m.end() - 1
            key = (m.start(), brace)
            if key in seen or src[brace] != "{":
                continue
            seen.add(key)
            end = _match_close(src, brace, "{", "}")
            params = re.findall(r"[A-Za-z_$][\w$]*", m.group(4) or "")
            out.append({
                "name": f"{m.group(1).upper()} {m.group(3)}",
                "start": m.start(),
                "line": src.count("\n", 0, m.start()) + 1,
                "body": src[brace + 1:end],
                "body_start": brace + 1,
                "params": params,
                "entry": f"HTTP {m.group(1).upper()} {m.group(3)}",
            })
    return out


def _sanitizers_in(expr: str) -> list[str]:
    return [m.group(0).split("(")[0].strip() for m in SANITIZER_CALL.finditer(expr)]


def _steps(fn: FunctionIR, body: str, base_line: int) -> None:
    # statement splitting: ; at depth 0 and closing braces
    i, n, start, depth = 0, len(body), 0, 0

    def emit(end: int):
        seg = body[start:end]
        st = seg.strip()
        if not st:
            return None
        lead = len(seg) - len(seg.lstrip())
        return base_line + body.count("\n", 0, start + lead), st

    while i < n:
        ch = body[i]
        if ch in "'\"`":
            q, i = ch, i + 1
            while i < n and body[i] != q:
                i += 2 if body[i] == "\\" else 1
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in ";":
            r = emit(i)
            if r:
                yield_step(fn, *r)
            start = i + 1
        i += 1
    r = emit(n)
    if r:
        yield_step(fn, *r)


def _sink_expr(st: str, m: re.Match, ctx: str) -> str:
    """The expression that carries dangerous data for a sink call.

    SQL sinks inspect the query text (first argument) only, so bound parameters
    passed separately are not mistaken for query construction.
    """
    if ctx != "sql":
        return st
    open_idx = st.find("(", m.end() - 1)
    if open_idx < 0:
        return st
    close = _match_close(st, open_idx, "(", ")")
    args = _split_args(st[open_idx + 1:close])
    return args[0] if args else st


def yield_step(fn: FunctionIR, line: int, st: str) -> None:
    st = st.strip()
    if not st or st.startswith(("import ", "export default", "console.")):
        return
    am = re.match(r"^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(\+?=)\s*(.+)$", st, re.S)
    if am and not re.match(r"^[=!<>]", am.group(3)):
        var, rhs = am.group(1), am.group(3)
        fn.steps.append(Step(line=line, kind="assign", var=var, expr=rhs, sanitizers=_sanitizers_in(rhs),
                             from_source=bool(SOURCES.search(rhs)), detail="request data" if SOURCES.search(rhs) else ""))
    for pat, ctx in SINK_PATTERNS:
        m = pat.search(st)
        if m:
            fn.steps.append(Step(line=line, kind="sink", expr=_sink_expr(st, m, ctx), context=ctx, sink=pat.pattern[:40],
                                 detail="security-sensitive JavaScript API"))
    if re.search(r"\b(?:res|response|reply)\.(?:send|write|end)\s*\(", st) and re.search(r"<[a-z!/]", st, re.I):
        fn.steps.append(Step(line=line, kind="sink", expr=st, context="html", sink="response.send HTML",
                             detail="HTML response body"))
    rm = re.match(r"^return\b(.*)$", st, re.S)
    if rm:
        fn.steps.append(Step(line=line, kind="return", expr=rm.group(1)))
        if re.search(r"['\"`]\s*<[a-z!/]", rm.group(1), re.I):
            fn.steps.append(Step(line=line, kind="sink", expr=rm.group(1), context="html", sink="return HTML"))
    for m in re.finditer(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*\(", st):
        name = m.group(1)
        if name in BUILTINS or name in SANITIZERS or name in {"function"}:
            continue
        close = _match_close(st, m.end() - 1, "(", ")")
        args = _split_args(st[m.end():close])
        fn.steps.append(Step(line=line, kind="call", callee=name, args=args))


def analyze_file(path: str, raw: str) -> tuple[FunctionIR, ...]:
    src = strip_comments(raw)
    entries = _entry_map(src)
    out: list[FunctionIR] = []
    for f in sorted(_functions(src) + _inline_callbacks(src), key=lambda item: item["start"]):
        entry = f.get("entry", "") or entries.get(f["name"], "")
        params = f["params"]
        if not entry and len(params) >= 2 and params[0] in ("req", "request"):
            entry = "Express-style request handler"
        fn = FunctionIR(name=f["name"], file=path, line=f["line"], language="javascript", params=params,
                        entry=entry, heuristic=True, source_kind=entry)
        body = f["body"]
        for p in params:
            if p in ("req", "request", "event", "payload"):
                fn.steps.append(Step(line=f["line"], kind="assign", var=p, expr=p, from_source=True,
                                     detail=f"{p} parameter is request-controlled"))
        _steps(fn, body, f["line"])
        fn.auth_checks = sorted(set(f"middleware/call {m.group(1)}" for m in AUTH_RE.finditer(body)))
        out.append(fn)
    return tuple(out)


def analyze_tree(root: str | Path) -> AnalysisUnit:
    root = Path(root)
    exts = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    files = [root] if root.is_file() and root.suffix in exts else (
        [p for p in root.rglob("*") if p.suffix in exts and not ({"node_modules", "dist", "build", ".git"} & set(p.parts))] if root.is_dir() else [])
    unit = AnalysisUnit(language="javascript", sanitizers=dict(SANITIZERS), heuristic=True)
    for f in files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue
        rel = f.name if root.is_file() else str(f.relative_to(root))
        unit.functions.extend(analyze_file(rel, raw))
    return unit
