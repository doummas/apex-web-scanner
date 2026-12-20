"""Python static analysis using the ast module. Findings are hypotheses (static_only)."""
from __future__ import annotations
import ast, re
from dataclasses import dataclass
from pathlib import Path

SECRET_NAME = re.compile(r"(password|passwd|secret|api_?key|token|private_key)", re.I)
PLACEHOLDER = re.compile(r"^(|changeme|password|example|xxx+|\*+|none|null|todo|your[-_ ].*|<.*>|\$\{.*\}|%\(.*\)s)$", re.I)


@dataclass
class SrcFinding:
    rule_id: str
    file: str
    line: int
    title: str
    snippet: str
    severity: str
    function: str = ""


class _V(ast.NodeVisitor):
    def __init__(self, path: str, lines: list[str]) -> None:
        self.path, self.lines, self.out = path, lines, []
        self.funcs: list[str] = []

    def add(self, rid, node, title, sev):
        ln = getattr(node, "lineno", 1)
        self.out.append(SrcFinding(rid, self.path, ln, title, self.lines[ln - 1].strip()[:140] if ln <= len(self.lines) else "", sev,
                                   self.funcs[-1] if self.funcs else ""))

    @staticmethod
    def _name(n) -> str:
        if isinstance(n, ast.Attribute):
            return f"{_V._name(n.value)}.{n.attr}"
        if isinstance(n, ast.Name):
            return n.id
        return ""

    @staticmethod
    def _dynamic(n) -> bool:
        return not isinstance(n, ast.Constant)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.funcs.append(node.name)
        self.generic_visit(node)
        self.funcs.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.funcs.append(node.name)
        self.generic_visit(node)
        self.funcs.pop()

    def visit_Call(self, node: ast.Call):
        name = self._name(node.func)
        if name in ("eval", "exec") and node.args and self._dynamic(node.args[0]):
            self.add("SRC-PY-001", node, f"{name}() on non-literal input", "high")
        if name.startswith("subprocess.") or name in ("os.system", "os.popen"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add("SRC-PY-002", node, "subprocess call with shell=True", "high" if node.args and self._dynamic(node.args[0]) else "medium")
            if name in ("os.system", "os.popen") and node.args and self._dynamic(node.args[0]):
                self.add("SRC-PY-002", node, f"{name}() with non-literal command", "high")
        if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "shelve.open"):
            self.add("SRC-PY-003", node, f"{name}() deserialization", "high")
        if name == "yaml.load" and not any(kw.arg == "Loader" and "Safe" in self._name(kw.value) for kw in node.keywords):
            self.add("SRC-PY-003", node, "yaml.load without SafeLoader", "high")
        if name in ("hashlib.md5", "hashlib.sha1"):
            self.add("SRC-PY-004", node, f"{name} (weak hash); acceptable only for non-security checksums", "low")
        for kw in node.keywords:
            if kw.arg in ("verify",) and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self.add("SRC-PY-005", node, "TLS certificate verification disabled (verify=False)", "medium")
        if name.endswith(".execute") and node.args:
            a = node.args[0]
            if isinstance(a, ast.JoinedStr) or (isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Add, ast.Mod))) or (isinstance(a, ast.Call) and self._name(a.func).endswith(".format")):
                self.add("SRC-PY-006", node, "SQL statement built with string formatting", "high")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        for t in node.targets:
            nm = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
            if nm and SECRET_NAME.search(nm) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 8 and not PLACEHOLDER.match(node.value.value):
                self.add("SRC-PY-007", node, f"Hardcoded value assigned to '{nm}'", "medium")
                self.out[-1].snippet = f"{nm} = [REDACTED]"
        self.generic_visit(node)


def analyze_python(path: str, src: str) -> list[SrcFinding]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    v = _V(path, src.splitlines())
    v.visit(tree)
    return v.out


def analyze_dir(root: str | Path) -> list[SrcFinding]:
    root = Path(root)
    files = [root] if root.is_file() else [p for p in root.rglob("*.py") if ".venv" not in p.parts and "node_modules" not in p.parts]
    out: list[SrcFinding] = []
    for f in files:
        out += analyze_python(str(f), f.read_text(errors="replace"))
    return out
