"""Adapter registry and language detection.

APEX ships adapters for Python, PHP, JavaScript/TypeScript, Java, Go, Rust and
C/C++. Third parties can add a language by registering a callable that accepts a
path and returns an AnalysisUnit.
"""
from __future__ import annotations
from pathlib import Path
from typing import Callable

from .ir import AnalysisUnit
from . import brace_adapter, js_adapter, php_adapter, py_adapter

Adapter = Callable[[str | Path], AnalysisUnit]

EXTENSIONS = {
    ".py": "python",
    ".php": "php",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
}

_ADAPTERS: dict[str, Adapter] = {
    "python": py_adapter.analyze_tree,
    "php": php_adapter.analyze_tree,
    "javascript": js_adapter.analyze_tree,
}


def register_adapter(language: str, adapter: Adapter) -> None:
    _ADAPTERS[language] = adapter


def supported_languages() -> list[str]:
    return sorted(set(_ADAPTERS) | set(brace_adapter.PROFILES))


def adapter_for(language: str) -> Adapter:
    if language in _ADAPTERS:
        return _ADAPTERS[language]
    if language in brace_adapter.PROFILES:
        return lambda path: brace_adapter.analyze_tree(path, language)
    raise ValueError(f"no semantic adapter for language {language!r}; supported: {supported_languages()}")


def detect_languages(root: str | Path) -> dict[str, int]:
    """Map language -> number of source files, bounded to avoid huge trees."""
    root = Path(root)
    out: dict[str, int] = {}
    files = [root] if root.is_file() else root.rglob("*")
    n = 0
    for p in files:
        if n > 20000:
            break
        if p.is_file() and p.suffix in EXTENSIONS and not ({".git", "node_modules", "vendor", "target", "build", "dist", ".venv", "venv"} & set(p.parts)):
            lang = EXTENSIONS[p.suffix]
            out[lang] = out.get(lang, 0) + 1
            n += 1
    return out


def analyze_path(root: str | Path, languages: list[str] | None = None) -> list[AnalysisUnit]:
    """Analyze a file or directory, one unit per language present."""
    root = Path(root)
    if root.is_file():
        lang = EXTENSIONS.get(root.suffix)
        if not lang:
            return []
        return [adapter_for(lang)(root)]
    detected = detect_languages(root)
    chosen = [l for l in detected if not languages or l in languages]
    return [adapter_for(l)(root) for l in sorted(chosen, key=lambda x: (-detected[x], x))]
