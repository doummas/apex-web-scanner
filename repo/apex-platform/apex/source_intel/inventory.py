"""Deterministic source inventory, language and framework identification.

Only facts read from the supplied tree are recorded.  A language is marked as
deeply parsed only when APEX has a real parser for it; everything else says
"inventory only" rather than implying validated semantic support.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target",
    "vendor", ".idea", ".vscode", "site-packages", ".tox", "coverage",
}
LANGUAGES = {
    ".py": "Python", ".pyi": "Python", ".php": "PHP", ".js": "JavaScript",
    ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin",
    ".kts": "Kotlin", ".go": "Go", ".rb": "Ruby", ".rs": "Rust", ".cs": "C#",
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++",
    ".swift": "Swift", ".scala": "Scala", ".sh": "Shell", ".bash": "Shell",
    ".sql": "SQL", ".vue": "Vue", ".svelte": "Svelte", ".html": "HTML",
    ".htm": "HTML", ".css": "CSS", ".scss": "CSS", ".less": "CSS",
    ".yml": "YAML", ".yaml": "YAML", ".json": "JSON", ".xml": "XML",
    ".tf": "Terraform", ".tfvars": "Terraform", ".md": "Markdown",
}
DEEP_PARSERS = {"Python": "Python AST (validated)", "PHP": "PHP semantic adapter (lexical; limited)",
                "JavaScript": "JavaScript semantic adapter (lexical; limited)",
                "TypeScript": "JavaScript semantic adapter (lexical; limited)"}
MANIFESTS = {"requirements.txt", "package.json", "package-lock.json", "composer.json",
             "composer.lock", "pyproject.toml", "Pipfile", "go.mod", "pom.xml",
             "build.gradle", "Gemfile", "Cargo.toml"}
MAX_FILE_BYTES = 2_000_000


@dataclass
class FileRecord:
    path: str
    language: str
    size: int
    lines: int
    sha256: str
    parse_status: str = "inventory"       # parsed | approximate | inventory | error
    parse_error: str = ""
    imports: list[str] = field(default_factory=list)
    symbols: list[dict] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)
    defects: list[dict] = field(default_factory=list)
    reused: bool = False
    affected: bool = True
    metadata: dict = field(default_factory=dict)

    def public(self) -> dict:
        d = asdict(self)
        d.pop("defects", None)
        return d


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _safe_files(root: Path, max_files: int) -> tuple[list[Path], list[dict]]:
    out: list[Path] = []
    skipped: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                skipped.append({"path": _rel(p, root), "reason": "symbolic link not followed"})
                continue
            try:
                size = p.stat().st_size
            except OSError as exc:
                skipped.append({"path": _rel(p, root), "reason": f"stat failed: {exc}"})
                continue
            if size > MAX_FILE_BYTES:
                skipped.append({"path": _rel(p, root), "reason": f"larger than {MAX_FILE_BYTES} bytes"})
                continue
            if p.suffix.lower() not in LANGUAGES and fn not in MANIFESTS:
                continue
            out.append(p)
            if len(out) >= max_files:
                skipped.append({"path": "", "reason": f"file limit {max_files} reached; inventory is incomplete"})
                return out, skipped
    return out, skipped


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _imports_from_python(text: str) -> list[str]:
    import ast
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.append(node.module)
    return sorted(set(out))


def detect_frameworks(records: list[FileRecord], root: Path) -> list[dict]:
    evidence: dict[str, list[str]] = {}

    def add(name: str, why: str) -> None:
        evidence.setdefault(name, []).append(why)

    for r in records:
        low = r.path.lower()
        if r.language == "Python":
            for mod in r.imports:
                top = mod.split(".", 1)[0]
                mapping = {"flask": "Flask", "django": "Django", "fastapi": "FastAPI",
                           "starlette": "Starlette", "sqlalchemy": "SQLAlchemy",
                           "celery": "Celery", "pytest": "pytest"}
                if top in mapping:
                    add(mapping[top], f"import {mod} in {r.path}")
        if r.language in ("JavaScript", "TypeScript"):
            if low.endswith("package.json"):
                try:
                    pkg = json.loads(_read(root / r.path))
                    names = set((pkg.get("dependencies") or {})) | set((pkg.get("devDependencies") or {}))
                    for n, label in (("express", "Express"), ("react", "React"), ("next", "Next.js"),
                                     ("vue", "Vue"), ("@angular/core", "Angular"), ("svelte", "Svelte"),
                                     ("axios", "Axios")):
                        if n in names:
                            add(label, f"{n} declared in {r.path}")
                except (ValueError, OSError):
                    pass
        if r.language == "PHP":
            text_low = ""
            try:
                text_low = _read(root / r.path)[:20000].lower()
            except OSError:
                pass
            if "wp-config.php" in low or "wp-content/" in low or "wp-includes/" in low:
                add("WordPress", f"WordPress layout or configuration at {r.path}")
            if "laravel" in text_low or "/artisan" in low:
                add("Laravel", f"Laravel marker in {r.path}")
            if "symfony" in text_low:
                add("Symfony", f"Symfony marker in {r.path}")
        if low in ("manage.py",) or low.endswith("/manage.py"):
            add("Django", f"Django management entry point {r.path}")
        if low.startswith("next.config.") or low.startswith("nuxt.config."):
            add("Next.js" if low.startswith("next") else "Nuxt", f"configuration file {r.path}")
    out = []
    for name, why in sorted(evidence.items()):
        out.append({"name": name, "confidence": "observed", "evidence": sorted(set(why))[:8],
                    "basis": "import or manifest content read from the supplied tree"})
    return out


def detect_dependencies(records: list[FileRecord], root: Path) -> list[dict]:
    from ..domains.sca import collect
    out: list[dict] = []
    seen: set[tuple] = set()
    try:
        for eco, name, version, file in collect(root):
            rel = _rel(Path(file), root)
            key = (eco, name, version, rel)
            if key in seen:
                continue
            seen.add(key)
            out.append({"ecosystem": eco, "name": name, "version": version,
                        "file": rel, "resolution": "locked manifest",
                        "vulnerability_status": "not queried"})
    except (OSError, ValueError):
        pass
    # Declared, non-locked dependencies are still useful inventory, but are
    # clearly marked so they are never mistaken for resolved versions.
    for r in records:
        if r.path.endswith("package.json"):
            try:
                pkg = json.loads(_read(root / r.path))
            except (ValueError, OSError):
                continue
            for section in ("dependencies", "devDependencies"):
                for name, version in sorted((pkg.get(section) or {}).items()):
                    key = ("npm", name, str(version), r.path)
                    if any(x[0] == "npm" and x[1] == name for x in seen):
                        continue
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"ecosystem": "npm", "name": name, "version": str(version),
                                "file": r.path, "resolution": "declared range",
                                "vulnerability_status": "not queried"})
    return sorted(out, key=lambda x: (x["ecosystem"], x["name"], x["file"]))[:5000]


def inventory(root: str | Path, *, max_files: int = 5000,
              previous: dict[str, dict] | None = None) -> dict:
    root = Path(root).resolve()
    if not root.exists():
        raise FileNotFoundError(str(root))
    files = [root] if root.is_file() else None
    skipped: list[dict] = []
    if files is None:
        files, skipped = _safe_files(root, max_files)
    records: list[FileRecord] = []
    prev = previous or {}
    for p in files:
        try:
            raw = p.read_bytes()
        except OSError as exc:
            skipped.append({"path": _rel(p, root), "reason": f"read failed: {exc}"})
            continue
        text = raw.decode("utf-8", errors="replace")
        rec = FileRecord(path=_rel(p, root), language=LANGUAGES.get(p.suffix.lower(), "Other"),
                         size=len(raw), lines=text.count("\n") + (1 if text else 0),
                         sha256=hashlib.sha256(raw).hexdigest(), metadata={"manifest": p.name in MANIFESTS})
        old = prev.get(rec.path)
        if old and old.get("sha256") == rec.sha256 and isinstance(old.get("metadata"), dict):
            meta = old["metadata"]
            rec.parse_status = str(meta.get("parse_status") or "inventory")
            rec.parse_error = str(meta.get("parse_error") or "")
            rec.imports = list(meta.get("imports") or [])
            rec.symbols = list(meta.get("symbols") or [])
            rec.calls = list(meta.get("calls") or [])
            rec.defects = list(meta.get("defects") or [])
            rec.reused = True
            rec.affected = False
        elif rec.language == "Python":
            rec.imports = _imports_from_python(text)
        records.append(rec)
    languages: dict[str, dict] = {}
    for r in records:
        d = languages.setdefault(r.language, {"language": r.language, "files": 0, "lines": 0,
                                              "files_parsed": 0, "files_reused": 0,
                                              "deep_analysis": DEEP_PARSERS.get(r.language, "inventory only"),
                                              "parser_validated": r.language == "Python"})
        d["files"] += 1
        d["lines"] += r.lines
        if r.parse_status in ("parsed", "approximate"):
            d["files_parsed"] += 1
        if r.reused:
            d["files_reused"] += 1
    changed = [r.path for r in records if not r.reused]
    deleted = sorted(set(prev) - {r.path for r in records})
    return {"root": str(root), "files": records, "skipped": skipped,
            "languages": sorted(languages.values(), key=lambda x: (-x["files"], x["language"])),
            "frameworks": detect_frameworks(records, root),
            "dependencies": detect_dependencies(records, root),
            "changed_files": changed, "deleted_files": deleted,
            "complete": not any(x.get("reason", "").startswith("file limit") for x in skipped)}


def mark_dependents(records: list[FileRecord]) -> list[str]:
    """Mark changed files and local importers as requiring re-analysis.

    This is a bounded local dependency approximation: Python module imports are
    matched by module tail.  It is used for incremental file analysis only; the
    cross-file taint engine still evaluates the complete unit.
    """
    by_module: dict[str, str] = {}
    for r in records:
        if r.language == "Python":
            mod = r.path[:-3].replace("/", ".").removesuffix(".__init__")
            by_module[mod] = r.path
    reverse: dict[str, set[str]] = {}
    for r in records:
        for mod in r.imports:
            target = by_module.get(mod) or by_module.get(mod.rsplit(".", 1)[-1])
            if target and target != r.path:
                reverse.setdefault(target, set()).add(r.path)
    queue = [r.path for r in records if not r.reused]
    affected = set(queue)
    while queue:
        cur = queue.pop()
        for dep in reverse.get(cur, ()):
            if dep not in affected:
                affected.add(dep)
                queue.append(dep)
    for r in records:
        if r.path in affected:
            r.affected = True
            r.reused = False
    return sorted(affected)
