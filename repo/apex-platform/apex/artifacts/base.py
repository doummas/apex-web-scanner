"""Shared plumbing for offline artifact reviewers.

A reviewer is `fn(paths: list[Path]) -> list[Issue]`. It reads only files the operator pointed at, never writes,
never opens network connections and never executes anything it reads. Secret-looking values are not copied
into issues (see `mask`).
"""
from __future__ import annotations
import configparser, io, json, re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

MAX_FILE = 5_000_000


@dataclass
class Issue:
    rule: str                       # short sub-rule id, e.g. "ssh-root-login"
    title: str
    severity: str                   # critical|high|medium|low|info
    detail: str
    file: str = ""
    line: int = 0
    snippet: str = ""
    state: str = "CONFIRMED"        # CONFIRMED (explicit setting) | POTENTIAL (heuristic) | INFORMATIONAL

    @property
    def component(self) -> str:
        return f"{self.rule}@{self.file}:{self.line}" if self.line else f"{self.rule}@{self.file}"


Reviewer = Callable[..., list[Issue]]   # fn(paths, opts=None)
REVIEWERS: dict[str, Reviewer] = {}


def reviewer(test_id: str):
    def deco(fn: Reviewer) -> Reviewer:
        REVIEWERS[test_id] = fn
        return fn
    return deco


def iter_files(paths: Iterable[Path], suffixes: tuple[str, ...] | None = None, names: tuple[str, ...] | None = None, limit: int = 2000):
    n = 0
    for p in paths:
        p = Path(p)
        cands = [p] if p.is_file() else sorted(q for q in p.rglob("*") if q.is_file()) if p.exists() else []
        for q in cands:
            if any(part in (".git", "node_modules", "__pycache__") for part in q.parts):
                continue
            if suffixes and not q.name.lower().endswith(suffixes) and not (names and q.name.lower() in names):
                if not (names and q.name.lower() in names):
                    continue
            try:
                if q.stat().st_size > MAX_FILE:
                    continue
            except OSError:
                continue
            n += 1
            if n > limit:
                return
            yield q


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def lines(p: Path) -> list[str]:
    return read(p).splitlines()


def mask(v: str) -> str:
    return "[REDACTED]" if v else ""


def load_data(p: Path):
    """Load JSON or YAML (multi-document YAML returns a list)."""
    import yaml
    txt = read(p)
    if p.suffix.lower() == ".json":
        return json.loads(txt)
    docs = [d for d in yaml.safe_load_all(txt) if d is not None]
    return docs[0] if len(docs) == 1 else docs


def kv_lines(p: Path, sep: str = r"[\s=]+", comment: str = "#;") -> list[tuple[int, str, str]]:
    """Parse 'key value' / 'key = value' lines -> (lineno, lowercase key, value). Comments and blanks skipped."""
    out = []
    for i, raw in enumerate(lines(p), 1):
        s = raw.strip()
        if not s or s[0] in comment:
            continue
        m = re.split(sep, s, maxsplit=1)
        if len(m) == 2:
            out.append((i, m[0].lower(), m[1].strip().strip('"').strip("'")))
        elif len(m) == 1:
            out.append((i, m[0].lower(), ""))
    return out


def ini(p: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(allow_no_value=True, strict=False, interpolation=None)
    cp.optionxform = str  # type: ignore[assignment,method-assign]
    txt = read(p)
    if not re.search(r"^\s*\[", txt, re.M):
        txt = "[root]\n" + txt
    cp.read_file(io.StringIO(txt))
    return cp


def find_line(p: Path, pattern: str) -> tuple[int, str]:
    rx = re.compile(pattern)
    for i, raw in enumerate(lines(p), 1):
        if rx.search(raw):
            return i, raw.strip()[:200]
    return 0, ""


def truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on", "enabled", "y")


def falsy(v) -> bool:
    return str(v).strip().lower() in ("0", "false", "no", "off", "disabled", "n", "none")


def walk(o, path=""):
    """Yield (path, key, value) for every leaf and container in nested dict/list data."""
    if isinstance(o, dict):
        for k, v in o.items():
            yield f"{path}/{k}", k, v
            yield from walk(v, f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, f"{path}[{i}]")


def strip_comments(src: str, line_comments: tuple[str, ...] = ("//",), block: bool = True) -> str:
    """Replace comments with blanks keeping line numbers stable (used by static pattern reviewers)."""
    if block:
        src = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), src, flags=re.S)
    out = []
    for ln in src.splitlines():
        for c in line_comments:
            if c == "#":
                ln = re.sub(r"(^|\s)#.*$", r"\1", ln)
            else:
                i = ln.find(c)
                if i >= 0 and not re.search(r"[\"'`][^\"'`]*" + re.escape(c), ln[:i + len(c)]):
                    ln = ln[:i]
        out.append(ln)
    return "\n".join(out)
