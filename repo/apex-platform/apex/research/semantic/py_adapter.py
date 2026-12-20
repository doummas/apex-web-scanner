"""Python language adapter: AST-based semantic extraction.

Produces FunctionIR with explicit request sources, security-sensitive sinks,
sanitizer annotations, authentication decorators and route trust boundaries.
"""
from __future__ import annotations
import ast
from pathlib import Path

from .ir import ALL_CONTEXTS, AnalysisUnit, FunctionIR, SanitizerSpec, Step

ALL_CTX = set(ALL_CONTEXTS)

SANITIZERS = {
    "int": SanitizerSpec("int", set(ALL_CTX), "numeric cast removes all string contexts"),
    "float": SanitizerSpec("float", set(ALL_CTX), "numeric cast"),
    "bool": SanitizerSpec("bool", set(ALL_CTX), "boolean cast"),
    "html.escape": SanitizerSpec("html.escape", {"html"}, "HTML escaping"),
    "escape": SanitizerSpec("escape", {"html"}, "markupsafe escape (html)"),
    "markupsafe.escape": SanitizerSpec("markupsafe.escape", {"html"}, "HTML escaping"),
    "shlex.quote": SanitizerSpec("shlex.quote", {"exec"}, "shell quoting"),
    "os.path.basename": SanitizerSpec("os.path.basename", {"file"}, "strips directory components"),
    "secure_filename": SanitizerSpec("secure_filename", {"file"}, "werkzeug filename sanitizer"),
    "quote": SanitizerSpec("quote", {"html"}, "URL/HTML quoting helper"),
}

SOURCE_CALLS = (
    "request.args.get", "request.args", "request.form.get", "request.form", "request.values",
    "request.json", "request.get_json", "request.data", "request.cookies.get", "request.headers.get",
    "request.GET.get", "request.POST.get", "request.GET", "request.POST", "request.body",
    "request.query_params.get", "input", "sys.argv", "flask.request",
)
SOURCE_ATTRS = {"args", "form", "json", "data", "GET", "POST", "body", "query_params", "files", "headers", "cookies"}

SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
SQL_CALLS = {"sqlalchemy.text", "text"}
HTML_CALLS = {"render_template_string", "Markup", "markupsafe.Markup", "HttpResponse", "make_response", "HTMLResponse"}
HTML_METHODS = {"write", "writelines"}
EXEC_CALLS = {"eval", "exec", "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "asyncio.create_subprocess_shell"}
DESER_CALLS = {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "yaml.load", "shelve.open"}
SSRF_CALLS = {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "httpx.get", "httpx.post", "httpx.AsyncClient.get", "urllib.request.urlopen", "urlopen", "aiohttp.ClientSession.get"}
FILE_CALLS = {"open", "os.remove", "os.unlink", "os.rename", "shutil.copy", "shutil.copyfile", "shutil.move", "send_file"}
REDIRECT_CALLS = {"redirect", "HttpResponseRedirect"}
AUTH_DECORATORS = ("login_required", "permission_required", "requires_auth", "jwt_required", "auth.login_required", "verified_user_required", "admin_required")
ROUTE_MARKERS = ("route", "get", "post", "put", "patch", "delete", "api_route", "websocket")


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _src(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _lit(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant)


def _is_source_call(node: ast.Call, names: set[str]) -> bool:
    n = _name(node.func)
    if n in names:
        return True
    if n.startswith("request.") or n.startswith("flask.request."):
        parts = n.split(".")
        if len(parts) >= 2 and parts[1] in SOURCE_ATTRS:
            return True
    return False


def _is_source_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and _is_source_call(node, set(SOURCE_CALLS)):
        return True
    if isinstance(node, ast.Subscript):
        return _name(node.value) in {"request.args", "request.form", "request.GET", "request.POST", "request.json", "request.data", "request.headers", "request.cookies", "request.query_params"}
    if isinstance(node, ast.Attribute):
        n = _name(node)
        parts = n.split(".")
        return parts[0] == "request" and len(parts) > 1 and parts[1] in SOURCE_ATTRS
    if isinstance(node, ast.Call):
        n = _name(node.func)
        return n in {"input", "sys.argv"}
    return False


def _contains_source(node: ast.AST) -> bool:
    return any(_is_source_expr(n) for n in ast.walk(node))


def _sanitizers_in(node: ast.AST) -> list[str]:
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            nm = _name(n.func)
            for key in (nm, nm.split(".")[-1]):
                if key in SANITIZERS and key not in out:
                    out.append(key)
                    break
        if isinstance(n, ast.Name) and n.id in ("int", "float", "bool") and n.id not in out:
            out.append(n.id)
    return out


def _has_shell_true(node: ast.Call) -> bool:
    return any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)


def _sink_expr(call: ast.Call, ctx: str) -> str:
    """Expression that carries the dangerous data for a sink call.

    For SQL calls the query text is the first argument; parameters passed
    separately are bound by the driver and must not be treated as query text.
    """
    if ctx == "sql" and call.args:
        return _src(call.args[0])
    return _src(call)


def _calls_in(node: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)]


def _subprocess_executes_command(call: ast.Call) -> bool:
    """True when a subprocess call can execute an attacker-influenced command.

    A list-form call with a fixed program (for example ``["ls", value]``) passes
    the value as an argument, not as a command. Shell execution and indirect
    command strings remain sinks. This avoids reporting ordinary argument
    passing as command injection.
    """
    if _has_shell_true(call):
        return True
    if not call.args:
        return False
    first = call.args[0]
    if isinstance(first, ast.List):
        words = [e.value for e in first.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        shells = {"sh", "bash", "zsh", "dash", "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash"}
        return any(w in shells for w in words) and "-c" in words
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return False
    return True


def _classify_call(call: ast.Call, stmt_text: str) -> tuple[str, str] | None:
    """Return (context, sink_label) if the call is security-sensitive."""
    n = _name(call.func)
    short = n.split(".")[-1]
    if short in SQL_METHODS:
        return "sql", n
    if n in HTML_CALLS or short in {"Markup"}:
        return "html", n
    if short in HTML_METHODS and n.startswith("response"):
        return "html", n
    if n in EXEC_CALLS or (short in {"run", "call", "Popen", "check_output"} and "subprocess" in n):
        if "subprocess" in n and not _subprocess_executes_command(call):
            return None
        return "exec", n
    if n in DESER_CALLS or short in {"loads", "load"} and n.split(".")[0] in {"pickle", "yaml", "marshal", "cPickle"}:
        if n == "yaml.safe_load":
            return None
        return "deser", n
    if n in SSRF_CALLS:
        return "ssrf", n
    if n in REDIRECT_CALLS:
        return "redirect", n
    if n in FILE_CALLS:
        return "file", n
    if n in {"importlib.import_module", "runpy.run_path"}:
        return "include", n
    return None


def _stmt_steps(stmt: ast.stmt, fn: FunctionIR) -> None:
    line = getattr(stmt, "lineno", fn.line)
    # assignment: taint-relevant source or call
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        value = getattr(stmt, "value", None)
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        if value is None:
            return
        names = []
        for t in targets:
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, ast.Attribute):
                names.append(_name(t))
        if not names:
            return
        expr = _src(value)
        call = value if isinstance(value, ast.Call) else None
        san = _sanitizers_in(value)
        is_src = _is_source_expr(value) or _contains_source(value)
        for nm in names:
            fn.steps.append(Step(line=line, kind="assign", var=nm, expr=expr, sanitizers=san, from_source=is_src,
                                 detail=f"request data via {expr[:100]}",
                                 callee=_name(call.func) if call else "", args=[_src(a) for a in call.args] if call else []))
        return
    # augmented assignment (concatenation keeps taint)
    if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
        fn.steps.append(Step(line=line, kind="assign", var=stmt.target.id, expr=f"{stmt.target.id} + {_src(stmt.value)}",
                             sanitizers=_sanitizers_in(stmt.value)))
        return
    if isinstance(stmt, ast.Return) and stmt.value is not None:
        fn.steps.append(Step(line=line, kind="return", expr=_src(stmt.value)))
        # returning HTML built from tainted data is an output sink
        text = _src(stmt.value)
        if ("<" in text and ">" in text) or "<!" in text:
            fn.steps.append(Step(line=line, kind="sink", expr=text, context="html", sink="return HTML", detail="HTML returned without template auto-escaping"))
        # calls in a return expression still carry data (e.g. return helper(tainted))
        for call in _calls_in(stmt.value):
            cls = _classify_call(call, text)
            if cls:
                ctx, sink = cls
                fn.steps.append(Step(line=getattr(call, "lineno", line), kind="sink", expr=_sink_expr(call, ctx),
                                     context=ctx, sink=sink, detail="security-sensitive call in return expression"))
            elif isinstance(call.func, ast.Name):
                fn.steps.append(Step(line=getattr(call, "lineno", line), kind="call", callee=call.func.id,
                                     args=[_src(a) for a in call.args]))
        return
    # expression statements and anything containing calls / sources
    calls = _calls_in(stmt)
    for call in calls:
        cls = _classify_call(call, _src(stmt))
        if cls:
            ctx, sink = cls
            if ctx == "deser" and _name(call.func) == "yaml.load":
                if any(k.arg == "Loader" and "Safe" in _src(k.value) for k in call.keywords):
                    continue
            if ctx == "exec" and _name(call.func).startswith("subprocess") and not _has_shell_true(call):
                # list-form subprocess without a shell is still command execution if argv[0] is attacker-controlled
                pass
            fn.steps.append(Step(line=getattr(call, "lineno", line), kind="sink", expr=_sink_expr(call, ctx),
                                 context=ctx, sink=sink, detail="security-sensitive call"))
        elif _is_source_call(call, set(SOURCE_CALLS)):
            pass
        elif isinstance(call.func, ast.Name):
            fn.steps.append(Step(line=getattr(call, "lineno", line), kind="call", callee=call.func.id,
                                 args=[_src(a) for a in call.args]))
    # taint through conditions/subscripts used in calls is covered above; record source reads
    for node in ast.walk(stmt):
        if _is_source_expr(node) and not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            fn.steps.append(Step(line=getattr(node, "lineno", line), kind="note", detail="request data read in expression"))


def _collect_auth(fn: ast.AST) -> list[str]:
    checks: list[str] = []
    for dec in getattr(fn, "decorator_list", []):
        text = _src(dec)
        name = _name(dec.func) if isinstance(dec, ast.Call) else _name(dec)
        if any(m in name for m in AUTH_DECORATORS) or any(m in text for m in AUTH_DECORATORS):
            checks.append(f"decorator {text}")
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            n = _name(node.func)
            if any(m in n for m in ("current_user.is_authenticated", "is_authenticated", "check_permission", "has_perm", "authorize", "login_required", "require_auth")):
                checks.append(f"call {n}")
    return checks


def _entry_for(fn: ast.AST) -> str:
    for dec in getattr(fn, "decorator_list", []):
        text = _src(dec)
        if any(m in text for m in ROUTE_MARKERS):
            return f"HTTP route/handler via @{text}"
    args = getattr(fn, "args", None)
    if args is not None and getattr(args, "args", None):
        first = args.args[0].arg
        if first in ("request", "req"):
            return f"web handler taking {first} parameter"
    name = getattr(fn, "name", "")
    if name in ("main", "__main__"):
        return "CLI/main entry point"
    return ""


def analyze_file(path: str, src: str) -> tuple[list[FunctionIR], str | None]:
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [], f"{path}: {e.msg} line {e.lineno}"
    out: list[FunctionIR] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [a.arg for a in node.args.args] + [a.arg for a in getattr(node.args, "kwonlyargs", [])]
        fn = FunctionIR(name=node.name, file=path, line=node.lineno, language="python", params=params,
                        entry=_entry_for(node), auth_checks=_collect_auth(node), heuristic=False)
        # request-typed parameters are trust boundaries themselves
        for p in params:
            if p in ("request", "req", "event", "payload"):
                fn.steps.append(Step(line=node.lineno, kind="source", var=p,
                                     detail=f"{p} parameter is request-controlled"))
        for stmt in node.body:
            _stmt_steps(stmt, fn)
        # parameters passed to dangerous calls through comprehensions are covered by walk
        out.append(fn)
    return out, None


def analyze_tree(root: str | Path) -> AnalysisUnit:
    root = Path(root)
    files = [root] if root.is_file() and root.suffix == ".py" else (
        [p for p in root.rglob("*.py") if not ({".venv", "venv", "node_modules", ".git", "__pycache__", "site-packages"} & set(p.parts))]
        if root.is_dir() else [])
    unit = AnalysisUnit(language="python", sanitizers=dict(SANITIZERS), heuristic=False)
    for f in files:
        try:
            src = f.read_text(errors="replace")
        except OSError:
            continue
        rel = f.name if root.is_file() else str(f.relative_to(root))
        fns, err = analyze_file(rel, src)
        if err:
            unit.parse_errors.append(err)
        unit.functions.extend(fns)
    return unit
