"""Concrete fuzzer adapters.

Each adapter knows one framework's command line and output format. Adapters
never invent results: if the binary/framework is not installed, ``available()``
is false and the orchestrator records that honestly instead of simulating a run.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
from pathlib import Path

from .base import CrashArtifact, FuzzResult, FuzzRunConfig, ProcResult


def _sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _discover(cfg: FuzzRunConfig, roots: list[Path]) -> list[CrashArtifact]:
    out: list[CrashArtifact] = []
    seen: set[str] = set()
    patterns = ("crash-", "oom-", "timeout-", "leak-", "id:")
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            name = p.name
            in_crashes_dir = "crashes" in p.parts
            if not (in_crashes_dir or name.startswith(patterns)):
                continue
            if name in ("README.txt",):
                continue
            if p.stat().st_size > 8 * 1024 * 1024:
                continue
            try:
                sha = _sha_file(p)
            except OSError:
                continue
            if sha in seen:
                continue
            seen.add(sha)
            kind = "timeout" if name.startswith("timeout-") else "oom" if name.startswith("oom-") else "crash"
            try:
                data = p.read_bytes()[:64]
                preview = data.hex()
            except OSError:
                preview = ""
            out.append(CrashArtifact(path=str(p), sha256=sha, size=p.stat().st_size, input_preview=preview, kind=kind))
    return out


def _stats(text: str) -> dict:
    s: dict = {}
    for key, pat in {
        "coverage": r"cov:\s*(\d+)", "features": r"ft:\s*(\d+)", "exec_per_sec": r"exec/s:\s*(\d+)",
        "runs": r"Done\s+(\d+)\s+runs", "new_units": r"NEW\s+units:\s*(\d+)", "total_units": r"corpus:\s*(\d+)",
    }.items():
        m = re.search(pat, text)
        if m:
            s[key] = int(m.group(1))
    return s


def _crash_stack(stderr: str) -> str:
    lines = stderr.splitlines()
    keep = [l for l in lines if re.search(r"Sanitizer|ERROR:|SUMMARY:|#[0-9]+\s|panic|signal|Segmentation|assert", l)]
    return "\n".join(keep[-40:])[:6000]


class _Base:
    name = ""
    language = ""

    def available(self) -> bool:
        return True

    def _result(self, res: ProcResult, cfg: FuzzRunConfig, roots: list[Path]) -> FuzzResult:
        crashes = _discover(cfg, roots)
        stack = _crash_stack(res.stderr)
        for c in crashes:
            c.stack = stack
        return FuzzResult(adapter=self.name, available=True, command=res.command, exit_code=res.exit_code,
                          timed_out=res.timed_out, duration=res.duration, stats=_stats(res.stdout + "\n" + res.stderr),
                          crashes=crashes, stdout_tail=res.stdout[-4000:], stderr_tail=res.stderr[-4000:],
                          error="" if res.exit_code in (0, 1, -9, 77) or res.timed_out else f"exit code {res.exit_code}")


class LibFuzzerAdapter(_Base):
    name = "libFuzzer"
    language = "native"

    def available(self) -> bool:
        return True

    def build(self, cfg: FuzzRunConfig) -> list[str]:
        target = Path(cfg.target.path)
        if target.suffix.lower() in (".php", ".py", ".js", ".ts", ".java", ".go", ".rs", ".c", ".cc", ".cpp"):
            raise ValueError("libFuzzer needs a compiled, executable harness binary, not source code")
        if not os.access(target, os.X_OK):
            raise ValueError(f"target is not executable: {target}; compile the harness first")
        art = cfg.artifact_prefix or str(Path(cfg.workdir) / "artifacts")
        Path(art).mkdir(parents=True, exist_ok=True)
        cmd = [cfg.target.path, f"-max_total_time={cfg.max_seconds}", f"-rss_limit_mb={cfg.memory_mb}",
               f"-artifact_prefix={art}/"]
        if cfg.target.seed:
            cmd.append(f"-seed={cfg.target.seed}")
        cmd.extend(cfg.target.args)
        cmd.extend(cfg.extra_args)
        if cfg.target.corpus_dir:
            cmd.append(cfg.target.corpus_dir)
        return cmd

    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult:
        art = Path(cfg.artifact_prefix or str(Path(cfg.workdir) / "artifacts"))
        return self._result(res, cfg, [art])


class AFLPlusPlusAdapter(_Base):
    name = "AFL++"
    language = "native"

    def available(self) -> bool:
        return shutil.which("afl-fuzz") is not None

    def build(self, cfg: FuzzRunConfig) -> list[str]:
        afl = shutil.which("afl-fuzz") or "afl-fuzz"
        corpus = cfg.target.corpus_dir or str(Path(cfg.workdir) / "corpus")
        Path(corpus).mkdir(parents=True, exist_ok=True)
        out = Path(cfg.workdir) / "afl-out"
        out.mkdir(parents=True, exist_ok=True)
        cmd = [afl, "-i", corpus, "-o", str(out), "-V", str(cfg.max_seconds), "-m", str(cfg.memory_mb),
               "--", cfg.target.path, *cfg.target.args]
        if "@@" not in cfg.target.args:
            cmd.append("@@")
        cmd.extend(cfg.extra_args)
        return cmd

    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult:
        out = Path(cfg.workdir) / "afl-out"
        stats: dict = {}
        f = next(out.glob("*/fuzzer_stats"), None) if out.exists() else None
        if f:
            for line in f.read_text(errors="replace").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip() in ("execs_done", "execs_per_sec", "paths_total", "unique_crashes", "bitmap_cvg", "last_update"):
                        stats[k.strip()] = v.strip()
        r = self._result(res, cfg, [out])
        r.stats.update(stats)
        return r


class AtherisAdapter(_Base):
    name = "Atheris"
    language = "python"

    def available(self) -> bool:
        return importlib.util.find_spec("atheris") is not None

    def build(self, cfg: FuzzRunConfig) -> list[str]:
        corpus = cfg.target.corpus_dir or str(Path(cfg.workdir) / "corpus")
        Path(corpus).mkdir(parents=True, exist_ok=True)
        art = cfg.artifact_prefix or str(Path(cfg.workdir) / "artifacts")
        Path(art).mkdir(parents=True, exist_ok=True)
        return [sys.executable, cfg.target.path, f"-max_total_time={cfg.max_seconds}",
                f"-artifact_prefix={art}/", *cfg.target.args, *cfg.extra_args, corpus]

    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult:
        art = Path(cfg.artifact_prefix or str(Path(cfg.workdir) / "artifacts"))
        return self._result(res, cfg, [art, Path(cfg.workdir)])


class JazzerAdapter(_Base):
    name = "Jazzer"
    language = "java"

    def available(self) -> bool:
        return shutil.which("jazzer") is not None

    def build(self, cfg: FuzzRunConfig) -> list[str]:
        exe = shutil.which("jazzer") or "jazzer"
        corpus = cfg.target.corpus_dir or str(Path(cfg.workdir) / "corpus")
        Path(corpus).mkdir(parents=True, exist_ok=True)
        cmd = [exe, f"--cp={cfg.target.path}"]
        if cfg.target.args:
            cmd.extend(cfg.target.args)
        else:
            raise ValueError("Jazzer needs --target_class in target args")
        cmd.extend([f"--max_total_time={cfg.max_seconds}", f"-rss_limit_mb={cfg.memory_mb}", *cfg.extra_args, corpus])
        return cmd

    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult:
        return self._result(res, cfg, [Path(cfg.workdir)])


class JazzerJsAdapter(_Base):
    name = "Jazzer.js"
    language = "javascript"

    def available(self) -> bool:
        return shutil.which("jazzerjs") is not None or shutil.which("jazzer.js") is not None

    def build(self, cfg: FuzzRunConfig) -> list[str]:
        exe = shutil.which("jazzerjs") or shutil.which("jazzer.js") or "jazzerjs"
        corpus = cfg.target.corpus_dir or str(Path(cfg.workdir) / "corpus")
        Path(corpus).mkdir(parents=True, exist_ok=True)
        return [exe, f"--fuzz_target={cfg.target.path}", f"--max_total_time={cfg.max_seconds}",
                *cfg.target.args, *cfg.extra_args, corpus]

    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult:
        return self._result(res, cfg, [Path(cfg.workdir)])


ADAPTERS = {a.name: a for a in (AFLPlusPlusAdapter(), LibFuzzerAdapter(), AtherisAdapter(), JazzerAdapter(), JazzerJsAdapter())}


def detect_adapter(path: str) -> str:
    p = Path(path)
    if p.suffix == ".py":
        try:
            t = p.read_text(errors="replace")
        except OSError:
            return "Atheris"
        return "Atheris" if "atheris" in t else "Atheris"
    if p.suffix == ".java" or p.suffix == ".jar":
        return "Jazzer"
    if p.suffix in (".js", ".ts"):
        return "Jazzer.js"
    return "libFuzzer"


def adapter(name: str):
    if name not in ADAPTERS:
        raise ValueError(f"unknown fuzzer adapter {name!r}; choose from {sorted(ADAPTERS)}")
    return ADAPTERS[name]
