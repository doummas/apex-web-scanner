"""Brace-language adapters: Java, Go, Rust, C and C++.

Each language has its own source/sink/sanitizer tables and entry-point rules.
They share only a brace-matching helper. Parsing is approximate (single pass,
statement order), so every unit is marked heuristic and its flows can never be
promoted to a validated finding without dynamic reproduction.
"""
from __future__ import annotations
import re
from pathlib import Path

from .ir import ALL_CONTEXTS, AnalysisUnit, FunctionIR, SanitizerSpec, Step


def _match_close(src: str, open_idx: int, o: str, c: str) -> int:
    depth, i, n = 0, open_idx, len(src)
    while i < n:
        ch = src[i]
        if ch in "'\"":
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


def _strip_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i); i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2); j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        elif src[i] in "'\"":
            q, j = src[i], i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1]); i = j + 1
        else:
            out.append(src[i]); i += 1
    return "".join(out)


def _split_args(text: str) -> list[str]:
    out, cur, depth = [], [], 0
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [a for a in out if a]


def _statements(body: str, base_line: int):
    i, n, start, depth = 0, len(body), 0, 0
    while i < n:
        ch = body[i]
        if ch in "'\"":
            q, i = ch, i + 1
            while i < n and body[i] != q:
                i += 2 if body[i] == "\\" else 1
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and ch == ";":
            seg = body[start:i]
            st = seg.strip()
            if st:
                lead = len(seg) - len(seg.lstrip())
                yield base_line + body.count("\n", 0, start + lead), st
            start = i + 1
        i += 1
    seg = body[start:]
    if seg.strip():
        yield base_line + body.count("\n", 0, start), seg.strip()


class LanguageProfile:
    language = ""
    extensions: tuple[str, ...] = ()
    builtins: set[str] = set()
    auth_re: re.Pattern = re.compile(r"(?!)")
    sources: re.Pattern = re.compile(r"(?!)")

    def functions(self, src: str) -> list[dict]:
        raise NotImplementedError

    def sanitizers(self) -> dict[str, SanitizerSpec]:
        return {}

    def sink_for(self, stmt: str) -> list[tuple[str, str, str]]:
        """Return [(context, sink, expr)]."""
        return []

    def param_name(self, raw: str) -> str:
        toks = [t for t in re.split(r"[\s:*&\[\]]+", raw) if t]
        return toks[-1] if toks else ""


def _generic_functions(src: str, pattern: re.Pattern, bad: set[str], params_group: int = 1) -> list[dict]:
    out, seen = [], set()
    for m in pattern.finditer(src):
        name = m.group(1)
        if name in bad or name in {"if", "for", "while", "switch", "catch"}:
            continue
        brace = src.find("{", m.end())
        if brace < 0:
            continue
        # do not cross a statement boundary looking for a body
        if ";" in src[m.end():brace] and "{" not in src[m.end():brace]:
            continue
        if (brace, name) in seen:
            continue
        seen.add((brace, name))
        end = _match_close(src, brace, "{", "}")
        out.append({"name": name, "params_raw": m.group(params_group) if m.lastindex and m.lastindex >= params_group else "",
                    "line": src.count("\n", 0, m.start()) + 1, "body": src[brace + 1:end], "start": m.start()})
    return out


JAVA_SAN = {
    "Integer.parseInt": SanitizerSpec("Integer.parseInt", set(ALL_CONTEXTS)),
    "Long.parseLong": SanitizerSpec("Long.parseLong", set(ALL_CONTEXTS)),
    "Double.parseDouble": SanitizerSpec("Double.parseDouble", set(ALL_CONTEXTS)),
    "StringEscapeUtils.escapeHtml4": SanitizerSpec("StringEscapeUtils.escapeHtml4", {"html"}),
    "ESAPI.encoder().encodeForHTML": SanitizerSpec("ESAPI.encoder().encodeForHTML", {"html"}),
    "FilenameUtils.getName": SanitizerSpec("FilenameUtils.getName", {"file"}),
    "Paths.get": SanitizerSpec("Paths.get", {"file"}),
}
JAVA_SOURCES = re.compile(r"\bgetParameter\s*\(|\bgetHeader\s*\(|\bgetQueryString\s*\(|\bgetInputStream\s*\(|\bgetCookies\s*\(|@RequestParam|@PathVariable|@RequestBody")
JAVA_SINKS = [
    (re.compile(r"\.execute(?:Query|Update|Batch)?\s*\("), "sql", "JDBC statement"),
    (re.compile(r"\.getWriter\s*\(\s*\)\s*\.\s*(?:write|print|println)\s*\(|\bout\.println\s*\("), "html", "servlet output"),
    (re.compile(r"Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\("), "exec", "process execution"),
    (re.compile(r"new\s+ObjectInputStream\s*\(|\.readObject\s*\("), "deser", "Java deserialization"),
    (re.compile(r"new\s+File(?:InputStream|OutputStream)?\s*\(|Files\.(?:read|write|delete|copy|move)\w*\s*\(|new\s+FileReader\s*\(|new\s+FileWriter\s*\("), "file", "file access"),
    (re.compile(r"\.sendRedirect\s*\("), "redirect", "redirect"),
    (re.compile(r"\.openConnection\s*\("), "ssrf", "outbound URL"),
    (re.compile(r"\.search\s*\(.*(?:filter|base)", re.S), "ldap", "LDAP search"),
    (re.compile(r"(?:DocumentBuilderFactory|XMLInputFactory).*?\bparse\s*\(", re.S), "xxe", "XML parser"),
]


class JavaProfile(LanguageProfile):
    language = "java"
    extensions = (".java",)
    builtins = set("if for while switch catch return new class public private protected static final void try".split())
    auth_re = re.compile(r"@(?:PreAuthorize|Secured|RolesAllowed|RequiresPermissions)|isAuthenticated\s*\(|hasRole\s*\(|checkPermission\s*\(")
    sources = JAVA_SOURCES

    def functions(self, src):
        pat = re.compile(r"(?m)^\s*(?:public|private|protected|static|final|synchronized|abstract|\s)*[\w<>\[\],.?@\s]+?\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws\s+[\w,.\s]+)?\{")
        out = _generic_functions(src, pat, self.builtins)
        for f in out:
            pre = src[max(0, f["start"] - 400):f["start"]]
            ann = re.findall(r"@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|Path)\s*\(([^)]*)\)", pre)
            if ann:
                f["entry"] = f"HTTP {ann[-1][0]} {ann[-1][1][:40]}"
        return out

    def sanitizers(self):
        return dict(JAVA_SAN)

    def sink_for(self, stmt):
        out = []
        for pat, ctx, label in JAVA_SINKS:
            if pat.search(stmt):
                out.append((ctx, label, stmt))
        return out


GO_SAN = {
    "strconv.Atoi": SanitizerSpec("strconv.Atoi", set(ALL_CONTEXTS)),
    "strconv.ParseInt": SanitizerSpec("strconv.ParseInt", set(ALL_CONTEXTS)),
    "filepath.Base": SanitizerSpec("filepath.Base", {"file"}),
    "html.EscapeString": SanitizerSpec("html.EscapeString", {"html"}),
    "template.HTMLEscapeString": SanitizerSpec("template.HTMLEscapeString", {"html"}),
    "url.QueryEscape": SanitizerSpec("url.QueryEscape", {"redirect"}),
}
GO_SOURCES = re.compile(r"\.URL\.Query\s*\(\s*\)\s*\.Get|\.FormValue\s*\(|\.PostFormValue\s*\(|\bc\.(?:Query|Param|PostForm|Bind)\b|os\.Args|flag\.Arg\s*\(|\.Header\.Get\s*\(")
GO_SINKS = [
    (re.compile(r"\b(?:db|tx|conn)\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\("), "sql", "database/sql"),
    (re.compile(r"\b(?:w|rw|writer)\.Write\s*\(|\bfmt\.Fprintf\s*\(\s*(?:w|rw)\b|\btemplate\.HTML\s*\("), "html", "HTTP response body"),
    (re.compile(r"\bexec\.Command(?:Context)?\s*\(|\bos\.StartProcess\s*\("), "exec", "process execution"),
    (re.compile(r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|Create)\s*\(|\bioutil\.(?:ReadFile|WriteFile)\s*\("), "file", "file access"),
    (re.compile(r"\bhttp\.(?:Get|Post|NewRequest)\s*\(|\bclient\.(?:Get|Do)\s*\("), "ssrf", "outbound HTTP"),
    (re.compile(r"\bgob\.NewDecoder\s*\(|\byaml\.Unmarshal\s*\("), "deser", "deserialization"),
    (re.compile(r"\bhttp\.Redirect\s*\("), "redirect", "redirect"),
]


class GoProfile(LanguageProfile):
    language = "go"
    extensions = (".go",)
    builtins = set("if for while switch catch return func go defer select range".split())
    auth_re = re.compile(r"\b(?:RequireAuth|IsAuthenticated|CheckPermission|Authorize|RequireRole)\s*\(")
    sources = GO_SOURCES

    def functions(self, src):
        pat = re.compile(r"(?m)^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)[^{]*\{")
        out = _generic_functions(src, pat, self.builtins)
        for f in out:
            if "http.ResponseWriter" in f["params_raw"] or "*http.Request" in f["params_raw"]:
                f["entry"] = "HTTP handler (net/http)"
            elif f["name"] == "main":
                f["entry"] = "main() entry point"
        return out

    def sanitizers(self):
        return dict(GO_SAN)

    def sink_for(self, stmt):
        return [(ctx, label, stmt) for pat, ctx, label in GO_SINKS if pat.search(stmt)]


RUST_SAN = {
    "parse": SanitizerSpec("parse", set(ALL_CONTEXTS)),
    "Path::file_name": SanitizerSpec("Path::file_name", {"file"}),
    "encode_html": SanitizerSpec("encode_html", {"html"}),
}
RUST_SOURCES = re.compile(r"web::(?:Query|Json|Path|Form)\s*<|\bQuery\s*<|\bJson\s*<|\bPath\s*<|\bForm\s*<|std::env::args|\.query_string\s*\(|\.body\s*\(")
RUST_SINKS = [
    (re.compile(r"\bsqlx::query(?:_as)?\s*\(|\bdiesel::sql_query\s*\(|\.execute\s*\(\s*&?format!"), "sql", "SQL query"),
    (re.compile(r"\bHtml\s*\(\s*format!|\bwrite!\s*\(\s*(?:response|res|body)"), "html", "HTML response"),
    (re.compile(r"\bCommand::new\s*\(|\bstd::process::Command\b"), "exec", "process execution"),
    (re.compile(r"\bfs::(?:read|read_to_string|write|remove_file|copy|rename)\s*\(|\bFile::(?:open|create)\s*\("), "file", "file access"),
    (re.compile(r"\breqwest::(?:get|post)\s*\(|\bhyper::Client\b"), "ssrf", "outbound HTTP"),
    (re.compile(r"\bbincode::deserialize\s*\(|\bserde_json::from_str\s*\("), "deser", "deserialization"),
    (re.compile(r"\bRedirect::(?:to|permanent|temporary)\s*\("), "redirect", "redirect"),
]


class RustProfile(LanguageProfile):
    language = "rust"
    extensions = (".rs",)
    builtins = set("if for while loop match return fn impl struct enum trait mod use".split())
    auth_re = re.compile(r"\b(?:require_auth|is_authenticated|check_permission|authorize|require_role)\s*\(")
    sources = RUST_SOURCES

    def functions(self, src):
        pat = re.compile(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)[^{]*\{")
        out = _generic_functions(src, pat, self.builtins)
        for f in out:
            if re.search(r"Query<|Json<|Path<|Form<", f["params_raw"]) or f["name"] == "main":
                f["entry"] = "web handler" if f["name"] != "main" else "main() entry point"
        return out

    def sanitizers(self):
        return dict(RUST_SAN)

    def sink_for(self, stmt):
        return [(ctx, label, stmt) for pat, ctx, label in RUST_SINKS if pat.search(stmt)]


C_SAN = {
    "atoi": SanitizerSpec("atoi", set(ALL_CONTEXTS)),
    "strtol": SanitizerSpec("strtol", set(ALL_CONTEXTS)),
    "strtoul": SanitizerSpec("strtoul", set(ALL_CONTEXTS)),
    "snprintf": SanitizerSpec("snprintf", {"memory"}),
    "strncpy": SanitizerSpec("strncpy", {"memory"}),
    "basename": SanitizerSpec("basename", {"file"}),
    "realpath": SanitizerSpec("realpath", {"file"}),
}
C_SOURCES = re.compile(r"\bargv\s*\[|\bgetenv\s*\(|\brecv\s*\(|\bfgets\s*\(|\bread\s*\(|\bscanf\s*\(|\bgetline\s*\(")
C_SINKS = [
    (re.compile(r"\b(?:system|popen|execl|execlp|execv|execvp)\s*\("), "exec", "command execution"),
    (re.compile(r"\b(?:strcpy|strcat|sprintf|gets|memcpy|memmove)\s*\("), "memory", "unsafe string/memory copy"),
    (re.compile(r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)"), "memory", "uncontrolled format string"),
    (re.compile(r"\bfopen\s*\(|\bopen\s*\("), "file", "file access"),
    (re.compile(r"\bsqlite3_exec\s*\(|\bmysql_query\s*\("), "sql", "SQL execution"),
]


class CProfile(LanguageProfile):
    language = "c"
    extensions = (".c", ".h")
    builtins = set("if for while switch return sizeof else do".split())
    auth_re = re.compile(r"\b(?:check_permission|authorize|require_auth)\s*\(")
    sources = C_SOURCES

    def functions(self, src):
        pat = re.compile(r"(?m)^[\w\s\*]+?\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{")
        out = _generic_functions(src, pat, self.builtins)
        for f in out:
            if f["name"] == "main":
                f["entry"] = "main() entry point"
        return out

    def sanitizers(self):
        return dict(C_SAN)

    def sink_for(self, stmt):
        return [(ctx, label, stmt) for pat, ctx, label in C_SINKS if pat.search(stmt)]


class CppProfile(CProfile):
    language = "cpp"
    extensions = (".cc", ".cpp", ".cxx", ".hpp", ".hh")

    def functions(self, src):
        pat = re.compile(r"(?m)^[\w\s\*&:<>]+?\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?\{")
        out = _generic_functions(src, pat, self.builtins)
        for f in out:
            if f["name"] == "main":
                f["entry"] = "main() entry point"
        return out

    def sink_for(self, stmt):
        out = super().sink_for(stmt)
        for pat, ctx, label in [
            (re.compile(r"\bstd::system\s*\("), "exec", "command execution"),
            (re.compile(r"(?:std::)?(?:ifstream|ofstream|fstream)\s*\(|\bstd::filesystem::"), "file", "file access"),
        ]:
            if pat.search(stmt):
                out.append((ctx, label, stmt))
        return out


PROFILES = {p.language: p for p in (JavaProfile(), GoProfile(), RustProfile(), CProfile(), CppProfile())}


def _analyze_with(profile: LanguageProfile, path: str, raw: str) -> tuple[FunctionIR, ...]:
    src = _strip_comments(raw)
    out = []
    for f in profile.functions(src):
        params = [profile.param_name(p) for p in _split_args(f["params_raw"])]
        params = [p for p in params if p and p not in {"void"}]
        fn = FunctionIR(name=f["name"], file=path, line=f["line"], language=profile.language, params=params,
                        entry=f.get("entry", ""), heuristic=True, source_kind=f.get("entry", ""))
        body = f["body"]
        for p in params:
            if p in ("argv", "envp", "input", "data", "payload"):
                fn.steps.append(Step(line=f["line"], kind="assign", var=p, expr=p, from_source=True,
                                     detail=f"{p} is an untrusted input"))
        for line, st in _statements(body, f["line"]):
            am = re.match(r"^(?:let\s+(?:mut\s+)?)?(?:var\s+|const\s+)?(?:[\w:<>\[\]&*]+\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=(?!=)\s*(.+)$", st, re.S)
            if am:
                var, rhs = am.group(1), am.group(2)
                sans = [name for name in profile.sanitizers() if re.search(rf"(?<![\w>]){re.escape(name)}\s*\(", rhs)]
                fn.steps.append(Step(line=line, kind="assign", var=var, expr=rhs, sanitizers=sans,
                                     from_source=bool(profile.sources.search(rhs)),
                                     detail="request/argv data" if profile.sources.search(rhs) else ""))
            for ctx, label, expr in profile.sink_for(st):
                fn.steps.append(Step(line=line, kind="sink", expr=expr, context=ctx, sink=label,
                                     detail=f"{profile.language} security-sensitive operation"))
            rm = re.match(r"^return\b(.*)$", st, re.S)
            if rm:
                fn.steps.append(Step(line=line, kind="return", expr=rm.group(1)))
            for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", st):
                name = m.group(1)
                if name in profile.builtins or name in profile.sanitizers() or name in {"if", "for", "while", "switch", "catch", "return", "sizeof"}:
                    continue
                close = _match_close(st, m.end() - 1, "(", ")")
                fn.steps.append(Step(line=line, kind="call", callee=name,
                                     args=_split_args(st[m.end():close])))
        fn.auth_checks = sorted(set(f"check {m.group(0)[:60]}" for m in profile.auth_re.finditer(body)))
        out.append(fn)
    return tuple(out)


def analyze_tree(root: str | Path, language: str) -> AnalysisUnit:
    profile = PROFILES[language]
    root = Path(root)
    files = [root] if root.is_file() else (
        [p for p in root.rglob("*") if p.suffix in profile.extensions and not ({".git", "node_modules", "target", "build", "vendor"} & set(p.parts))] if root.is_dir() else [])
    unit = AnalysisUnit(language=language, sanitizers=profile.sanitizers(), heuristic=True)
    for f in files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue
        rel = f.name if root.is_file() else str(f.relative_to(root))
        unit.functions.extend(_analyze_with(profile, rel, raw))
    return unit
