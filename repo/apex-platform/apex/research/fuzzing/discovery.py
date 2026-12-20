"""Fuzz-target discovery, corpus seeding and harness scaffolding."""
from __future__ import annotations
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

HARNESS_HINTS = ("fuzz_", "_fuzz.", "fuzzer", "fuzz_target", "Fuzz.java", "Fuzzer.java")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


@dataclass
class DiscoveredTarget:
    path: str
    adapter: str
    language: str
    reason: str
    has_corpus: bool = False

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _looks_like_harness(p: Path) -> tuple[bool, str]:
    try:
        head = p.read_text(errors="replace")[:8000]
    except OSError:
        return False, ""
    import re
    head = re.sub(r'"""(?:.|\n)*?"""|\'\'\'(?:.|\n)*?\'\'\'', "", head)
    if p.suffix == ".py" and re.search(r"^\s*import atheris|^\s*from atheris", head, re.M) and "atheris.Setup(" in head:
        return True, "atheris harness"
    if re.search(r"int\s+LLVMFuzzerTestOneInput\s*\(", head):
        return True, "libFuzzer entrypoint"
    if p.suffix == ".java" and re.search(r"fuzzerTestOneInput\s*\(", head):
        return True, "jazzer harness"
    if p.suffix in (".js", ".ts") and ("fuzz" in p.name.lower() and "jazzer" in head.lower()):
        return True, "jazzer.js harness"
    return False, ""


def discover_targets(root: str, *, max_files: int = 5000) -> list[DiscoveredTarget]:
    from .adapters import detect_adapter
    base = Path(root)
    out: list[DiscoveredTarget] = []
    if not base.exists():
        return out
    count = 0
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            count += 1
            if count > max_files:
                return out
            p = Path(dirpath) / fn
            named = any(h in fn for h in HARNESS_HINTS) or "fuzz" in str(p.parent).lower()
            if not named:
                continue
            ok, why = _looks_like_harness(p)
            if not ok:
                continue
            corpus = p.parent / "corpus"
            out.append(DiscoveredTarget(str(p), detect_adapter(str(p)), _lang(p), why, corpus.is_dir()))
    return out


def _lang(p: Path) -> str:
    return {".py": "python", ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".java": "java",
            ".js": "javascript", ".ts": "javascript", ".go": "go", ".rs": "rust"}.get(p.suffix, "unknown")


def seed_corpus(corpus_dir: str, samples: list[bytes], *, max_bytes: int = 4096) -> list[str]:
    d = Path(corpus_dir)
    d.mkdir(parents=True, exist_ok=True)
    written = []
    for s in samples:
        if not s:
            continue
        data = s[:max_bytes]
        name = hashlib.sha256(data).hexdigest()[:16]
        p = d / name
        if not p.exists():
            p.write_bytes(data)
            written.append(str(p))
    return written


def scaffold_harness(target_file: str, function: str, *, language: str = "python", out: str = "",
                     overwrite: bool = False) -> str:
    """Write a minimal, real harness template. Refuses to overwrite by default."""
    lang = language.lower()
    stem = Path(target_file).stem
    if not out:
        suffix = {"python": ".py", "c": ".c", "cpp": ".cc", "java": ".java"}.get(lang, ".py")
        out = str(Path(target_file).parent / f"fuzz_{stem}{suffix}")
    p = Path(out)
    if p.exists() and not overwrite:
        raise FileExistsError(f"{p} already exists")
    mod = stem.replace("-", "_")
    if lang == "python":
        body = f'''"""Atheris harness scaffold for {target_file}:{function}. Review before use."""
import sys

import atheris

with atheris.instrument_imports():
    import {mod}  # noqa: F401  target module


def TestOneInput(data: bytes) -> None:
    try:
        {mod}.{function}(data)
    except (ValueError, TypeError):
        # Malformed input is expected; only genuine crashes are interesting.
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
'''
    elif lang in ("c", "cpp"):
        body = f'''/* libFuzzer harness scaffold for {target_file}:{function}. Review before use. */
#include <stddef.h>
#include <stdint.h>

extern int {function}(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
    {function}(data, size);
    return 0;
}}
'''
    elif lang == "java":
        cls = function.split(".")[0] if "." in function else "Target"
        body = f'''// Jazzer harness scaffold for {target_file}:{function}. Review before use.
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class Fuzz{cls} {{
    public static void fuzzerTestOneInput(FuzzedDataProvider data) {{
        byte[] input = data.consumeRemainingAsBytes();
        {function}(input);
    }}
}}
'''
    else:
        raise ValueError(f"unsupported harness language {language!r}")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return str(p)
