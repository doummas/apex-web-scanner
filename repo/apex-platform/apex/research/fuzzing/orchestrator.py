"""Fuzzing orchestrator: validate, run in isolation, triage, minimize, regress."""
from __future__ import annotations
import hashlib
import json
import sys
from pathlib import Path

from .base import FuzzResult, FuzzRunConfig, FuzzSafetyError, run_isolated
from . import crash as crashmod
from .adapters import adapter, detect_adapter

MAX_MINIMIZE_CANDIDATES = 5


def _reproduce_command(adapter_name: str, target: str, input_path: str) -> list[str] | None:
    if adapter_name == "Atheris":
        return [sys.executable, target, input_path]
    if adapter_name == "libFuzzer":
        return [target, input_path, "-runs=1"]
    if adapter_name == "Jazzer":
        return None
    return None


def _reproducer(cfg: FuzzRunConfig, adapter_name: str, workdir: Path):
    def still_fails(data: bytes) -> bool:
        tmp = workdir / f"candidate-{hashlib.sha256(data).hexdigest()[:12]}"
        tmp.write_bytes(data)
        try:
            cmd = _reproduce_command(adapter_name, cfg.target.path, str(tmp))
            if not cmd:
                return False
            res = run_isolated(cmd, cwd=str(workdir / "repro"), timeout=30, cpu_seconds=30,
                               memory_mb=cfg.memory_mb, allow_network=False)
            return res.exit_code < 0 or "ERROR:" in res.stderr or "Sanitizer" in res.stderr
        finally:
            tmp.unlink(missing_ok=True)
    return still_fails


def run_fuzz(cfg: FuzzRunConfig, *, minimize: bool = True, generate_regressions: bool = False,
             regression_dir: str = "") -> FuzzResult:
    """Execute one authorized, local fuzzing run.

    Refuses remote targets, enforces time and memory bounds, and reports a
    missing fuzzer as unavailable rather than fabricating output.
    """
    cfg.validate()
    name = cfg.target.adapter or detect_adapter(cfg.target.path)
    eng = adapter(name)
    if not eng.available():
        return FuzzResult(adapter=eng.name, available=False,
                          error=f"{eng.name} is not installed in this environment; no run was performed")
    workdir = Path(cfg.workdir or (Path(cfg.target.path).parent / ".apex-fuzz")).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    cfg.workdir = str(workdir)
    try:
        cmd = eng.build(cfg)
    except Exception as e:
        return FuzzResult(adapter=eng.name, available=True, error=f"cannot build command: {e}")
    timeout = cfg.max_seconds + cfg.timeout_grace
    res = run_isolated(cmd, cwd=str(workdir), timeout=timeout, cpu_seconds=cfg.cpu_seconds,
                       memory_mb=cfg.memory_mb, allow_network=cfg.allow_network)
    out = eng.parse(res, cfg)

    triaged = crashmod.dedupe([c.__dict__ for c in out.crashes])
    for item in triaged:
        item.pop("triage", None)
    out.metadata["crashes_total"] = len(out.crashes)
    out.metadata["crashes_deduped"] = len(triaged)
    out.metadata["minimized"] = 0
    out.metadata["regressions"] = []

    if minimize and triaged and eng.name in ("Atheris", "libFuzzer"):
        still = _reproducer(cfg, eng.name, workdir)
        mdir = workdir / "minimized"
        mdir.mkdir(exist_ok=True)
        for item in triaged[:MAX_MINIMIZE_CANDIDATES]:
            src = Path(item["path"])
            if not src.exists() or src.stat().st_size > 1024 * 1024:
                continue
            try:
                data = src.read_bytes()
                small, rounds = crashmod.minimize_bytes(data, still, max_rounds=40)
            except Exception:
                continue
            if len(small) < len(data):
                dest = mdir / f"{item['sha256'][:16]}-min"
                dest.write_bytes(small)
                item["minimized_path"] = str(dest)
                item["minimized_size"] = len(small)
                out.metadata["minimized"] += 1

    if generate_regressions and triaged and regression_dir:
        for i, item in enumerate(triaged[:MAX_MINIMIZE_CANDIDATES]):
            try:
                src = item.get("minimized_path") or item["path"]
                content = crashmod.regression_test(name=f"{Path(cfg.target.path).stem}_{item['sha256'][:8]}",
                                                   target=cfg.target.path, input_path=str(Path(src).resolve()),
                                                   adapter=eng.name)
                dest = Path(regression_dir) / f"test_fuzz_{Path(cfg.target.path).stem}_{item['sha256'][:8]}.py"
                crashmod.write_regression(str(dest), content, overwrite=True)
                out.metadata["regressions"].append(str(dest))
            except Exception as e:
                out.metadata.setdefault("regression_errors", []).append(str(e))

    report = {
        "target": cfg.target.path, "adapter": eng.name, "available": out.available,
        "command": out.command, "exit_code": out.exit_code, "duration": out.duration,
        "stats": out.stats, "crashes": triaged, "metadata": out.metadata,
        "safety": {"local_only": True, "max_seconds": cfg.max_seconds, "memory_mb": cfg.memory_mb,
                   "isolated_process_group": True, "network_namespace": not cfg.allow_network},
        "note": "Crashes are reliability signals, not confirmed vulnerabilities.",
    }
    (workdir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    out.metadata["report_path"] = str(workdir / "report.json")
    return out


def fuzz_plan(root: str) -> dict:
    """Discovery-only view used by the API and dashboard; never claims a run."""
    from .discovery import discover_targets
    from .adapters import ADAPTERS
    targets = discover_targets(root)
    return {
        "root": root,
        "targets": [t.to_dict() for t in targets],
        "adapters": [{"name": a.name, "language": a.language, "available": a.available()} for a in ADAPTERS.values()],
        "note": "Discovery only. No fuzzing has been executed for these targets.",
    }
