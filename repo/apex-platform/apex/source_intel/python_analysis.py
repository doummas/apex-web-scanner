"""Python AST inventory, call extraction and evidence-backed defect rules.

The visitor records syntax facts, not guesses.  Defect rules fire only on an
explicit AST shape.  Every result remains a static observation until a human or
an isolated reproduction verifies it.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .inventory import FileRecord

_AUTH_WORDS = re.compile(r"(?i)(admin|is_staff|superuser|permission|permissions|authoriz|authenticat|role|owner|access)")


@dataclass
class PyFacts:
    imports: list[str] = field(default_factory=list)
    symbols: list[dict] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)
    defects: list[dict] = field(default_factory=list)
    parse_status: str = "parsed"
    parse_error: str = ""


def _name(node: ast.AST | None) -> str:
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


def _snippet(lines: list[str], line: int, col: int = 0) -> str:
    if 1 <= line <= len(lines):
        text = lines[line - 1].strip()
        return text[:240]
    return ""


def _is_test_path(path: str) -> bool:
    low = path.lower()
    return "/test" in low or low.startswith("test") or "/tests/" in low or low.endswith("_test.py")


class _V(ast.NodeVisitor):
    def __init__(self, path: str, src: str) -> None:
        self.path = path
        self.lines = src.splitlines()
        self.facts = PyFacts()
        self.scope: list[str] = []
        self.symbol_at: dict[int, str] = {}

    @property
    def scope_name(self) -> str:
        return ".".join(self.scope) if self.scope else "<module>"

    def _symbol(self, node: ast.AST, kind: str, name: str, **extra) -> dict:
        qual = ".".join([*self.scope, name]) if self.scope else name
        sid = f"{self.path}::{qual}"
        sym = {"id": sid, "name": name, "qualified_name": qual, "kind": kind,
               "file": self.path, "line": getattr(node, "lineno", 0),
               "end_line": getattr(node, "end_lineno", getattr(node, "lineno", 0)),
               "column": getattr(node, "col_offset", 0) + 1,
               "end_column": getattr(node, "end_col_offset", 0) + 1,
               "scope": self.scope_name, **extra}
        self.facts.symbols.append(sym)
        self.symbol_at[id(node)] = sid
        return sym

    def _defect(self, rule_id: str, node: ast.AST, title: str, detail: str,
                severity: str, category: str, cwe: list[str], root_key: str) -> None:
        line = getattr(node, "lineno", 0)
        fn = self.scope[-1] if self.scope else "<module>"
        self.facts.defects.append({
            "rule_id": rule_id, "title": title, "detail": detail,
            "file": self.path, "line": line,
            "column": getattr(node, "col_offset", 0) + 1,
            "function": fn, "qualified_function": self.scope_name,
            "snippet": _snippet(self.lines, line),
            "severity": severity, "category": category, "cwe": cwe,
            "root_cause_key": root_key,
            "parser": "python-ast",
        })

    def visit_Import(self, node: ast.Import) -> None:
        self.facts.imports.extend(a.name for a in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            self.facts.imports.append(node.module)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._symbol(node, "class", node.name, bases=[_name(b) for b in node.bases])
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        args = [a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]]
        if node.args.vararg:
            args.append("*" + node.args.vararg.arg)
        if node.args.kwarg:
            args.append("**" + node.args.kwarg.arg)
        kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
        if self.scope:
            kind = "method" if kind == "function" else "async_method"
        self._symbol(node, kind, node.name, params=args,
                     decorators=[_name(d) if not isinstance(d, ast.Call) else _name(d.func) for d in node.decorator_list])
        # Mutable defaults are evaluated once at definition time.  Enter the
        # function scope first so the observation names the real function.
        self.scope.append(node.name)
        for default in node.args.defaults:
            mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                isinstance(default, ast.Call) and _name(default.func) in ("list", "dict", "set"))
            if mutable:
                self._defect("SRC-BUG-001", default, "Mutable default argument",
                             f"Default value for {node.name}() is created once when the module is imported.",
                             "low", "correctness", ["CWE-665"],
                             f"SRC-BUG-001|{self.path}|{self.scope_name}|{getattr(default, 'lineno', 0)}")
        self._check_block(node.body)
        for stmt in node.body:
            self.visit(stmt)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = _name(node.func)
        if callee:
            self.facts.calls.append({
                "caller": self.symbol_at.get(id(node)) or self.scope_name,
                "caller_qualified": self.scope_name,
                "callee": callee,
                "callee_tail": callee.rsplit(".", 1)[-1],
                "file": self.path, "line": getattr(node, "lineno", 0),
                "column": getattr(node, "col_offset", 0) + 1,
                "resolved": False,
            })
        if callee in ("tempfile.mktemp", "mktemp"):
            self._defect("SRC-SEC-003", node, "Insecure temporary file name",
                         f"{callee}() returns a predictable name without creating the file, allowing a race before use.",
                         "medium", "security", ["CWE-377"],
                         f"SRC-SEC-003|{self.path}|{self.scope_name}|{getattr(node, 'lineno', 0)}")
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        text = _name(node.test)
        if text and _AUTH_WORDS.search(text) and not _is_test_path(self.path):
            self._defect("SRC-SEC-002", node, "Security decision enforced with assert",
                         f"assert {text} disappears when Python runs with optimisation (-O); it must not be the only access control.",
                         "medium", "security", ["CWE-617"],
                         f"SRC-SEC-002|{self.path}|{self.scope_name}|{getattr(node, 'lineno', 0)}")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        broad = node.type is None or (_name(node.type) in ("Exception", "BaseException"))
        swallowed = bool(node.body) and all(
            isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
            for s in node.body)
        if broad and swallowed:
            self._defect("SRC-BUG-003", node, "Exception swallowed without action",
                         "A broad exception handler discards the error and continues, hiding failures and potentially leaving state inconsistent.",
                         "low", "correctness", ["CWE-390"],
                         f"SRC-BUG-003|{self.path}|{self.scope_name}|{getattr(node, 'lineno', 0)}")
        self.generic_visit(node)

    def _check_block(self, stmts: list[ast.stmt]) -> None:
        for i, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                nxt = stmts[i + 1]
                self._defect("SRC-BUG-002", nxt, "Unreachable statement",
                             f"Statement after {type(stmt).__name__.lower()} in the same block cannot execute.",
                             "low", "correctness", ["CWE-561"],
                             f"SRC-BUG-002|{self.path}|{self.scope_name}|{getattr(nxt, 'lineno', 0)}")
                break

    def generic_visit(self, node: ast.AST) -> None:
        for field_name in ("body", "orelse", "finalbody"):
            block = getattr(node, field_name, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                self._check_block(block)
        super().generic_visit(node)


def parse_python(path: str, src: str) -> PyFacts:
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return PyFacts(parse_status="error", parse_error=f"{path}:{exc.lineno or 0}: {exc.msg}")
    v = _V(path, src)
    v.visit(tree)
    v.facts.imports = sorted(set(v.facts.imports))
    return v.facts


def enrich_python(record: FileRecord, root: Path) -> None:
    if record.language != "Python":
        record.parse_status = "approx" if record.language in ("PHP", "JavaScript", "TypeScript") else "inventory"
        return
    try:
        src = (root / record.path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        record.parse_status = "error"
        record.parse_error = f"{record.path}: read failed: {exc}"
        return
    facts = parse_python(record.path, src)
    record.imports = facts.imports
    record.symbols = facts.symbols
    record.calls = facts.calls
    record.defects = facts.defects
    record.parse_status = facts.parse_status
    record.parse_error = facts.parse_error
    # Calls are associated with the enclosing symbol where the visitor knew it.
    for call in record.calls:
        if call.get("caller") and call["caller"] != "<module>":
            call["caller"] = f"{record.path}::{call['caller']}" if "::" not in call["caller"] else call["caller"]
