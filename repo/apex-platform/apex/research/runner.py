"""Research runner: semantic analysis + WordPress research -> candidates -> findings.

This is the bridge between the research engines and the rest of APEX. It emits
ordinary ``Finding`` objects in the shared findings store with the research
states, so research is visible everywhere without a second database.
"""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..core.findings import Finding
from .hypotheses import build_hypothesis
from .models import ResearchCandidate, candidate_finding, classify
from .semantic.adapters import analyze_path, detect_languages
from .semantic.engine import analyze_unit


@dataclass
class ResearchRun:
    paths: list[str]
    languages: dict[str, int] = field(default_factory=dict)
    flows: int = 0
    hypotheses: int = 0
    reachable: int = 0
    heuristic_flows: int = 0
    candidates: list[ResearchCandidate] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    wordpress: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0
    flow_details: list = field(default_factory=list)

    def summary(self) -> dict:
        by_outcome: dict[str, int] = {}
        for c in self.candidates:
            by_outcome[c.outcome.value] = by_outcome.get(c.outcome.value, 0) + 1
        return {
            "paths": self.paths, "languages": self.languages, "flows": self.flows,
            "hypotheses": self.hypotheses, "reachable": self.reachable,
            "heuristic_flows": self.heuristic_flows, "candidates": len(self.candidates),
            "by_outcome": by_outcome, "wordpress": self.wordpress, "errors": self.errors,
            "duration": round(self.duration, 2),
            "note": "Research candidates are hypotheses and reproduced candidates, never confirmed vulnerabilities.",
        }


def run_research(paths: list[str], *, component: str = "", advisories: list[dict] | None = None,
                 version: str | None = None, wordpress: bool = True, languages: list[str] | None = None) -> ResearchRun:
    """Analyze authorized local source paths. Never touches a remote target."""
    started = time.time()
    run = ResearchRun(paths=list(paths))
    seen_hyp: set[str] = set()
    for path in paths:
        root = Path(path)
        if not root.exists():
            run.errors.append(f"source path does not exist: {path}")
            continue
        if str(root).startswith(("http://", "https://")):
            run.errors.append(f"refusing remote research target: {path}")
            continue
        try:
            langs = detect_languages(root)
        except OSError as e:
            run.errors.append(f"{path}: {e}")
            continue
        for k, v in langs.items():
            run.languages[k] = run.languages.get(k, 0) + v
        try:
            units = analyze_path(root, languages)
        except Exception as e:  # analysis must never take the whole scan down
            run.errors.append(f"semantic analysis failed for {path}: {type(e).__name__}: {e}")
            units = []
        for unit in units:
            try:
                flows = analyze_unit(unit)
            except Exception as e:
                run.errors.append(f"{unit.language} analysis failed under {path}: {type(e).__name__}: {e}")
                continue
            run.flows += len(flows)
            run.flow_details.extend(flows)
            for flow in flows:
                if flow.reachable:
                    run.reachable += 1
                if flow.heuristic:
                    run.heuristic_flows += 1
                try:
                    h = build_hypothesis(flow, root, component=component or root.name, language=unit.language)
                except Exception as e:
                    run.errors.append(f"hypothesis build failed at {flow.file}:{flow.line}: {e}")
                    continue
                if h.id in seen_hyp:
                    continue
                seen_hyp.add(h.id)
                run.candidates.append(classify(h, advisories, version))
    if wordpress:
        for path in paths:
            root = Path(path)
            if not root.exists() or not (root.is_dir() or root.suffix == ".php"):
                continue
            try:
                from .wp_research import analyze_component
                hyps, inventory = analyze_component(root, component or root.name)
            except Exception as e:
                run.errors.append(f"WordPress research failed for {path}: {type(e).__name__}: {e}")
                continue
            run.wordpress[path] = inventory
            for h in hyps:
                if h.id in seen_hyp:
                    continue
                seen_hyp.add(h.id)
                run.candidates.append(classify(h, advisories, version))
    # Prefer the WordPress-specific hypothesis when it describes the same
    # file/line/CWE as a generic semantic flow; keep one finding per issue.
    def _key(c):
        # Use the full normalized path: basenames collide across directories and
        # could merge candidates that describe different files.
        file_key = Path(c.hypothesis.file).resolve(strict=False).as_posix()
        return (file_key, c.hypothesis.line, tuple(sorted(c.hypothesis.cwe)))

    wp_keys = {_key(c) for c in run.candidates if c.hypothesis.rule_id == "RES-WP-001"}
    if wp_keys:
        run.candidates = [c for c in run.candidates if c.hypothesis.rule_id == "RES-WP-001"
                          or _key(c) not in wp_keys]
    for cand in run.candidates:
        try:
            run.findings.append(candidate_finding(cand))
        except Exception as e:
            run.errors.append(f"candidate rendering failed for {cand.id}: {e}")
    run.hypotheses = len(run.candidates)
    run.duration = time.time() - started
    return run


def report_research(ctx, paths: list[str] | None = None, **kwargs) -> ResearchRun:
    """Run research inside a scan and emit findings through the shared context."""
    paths = paths if paths is not None else list(ctx.options.get("source_paths", []))
    adv = kwargs.pop("advisories", None)
    if adv is None:
        adv = ctx.options.get("research_advisories")
    version = kwargs.pop("version", None) or ctx.options.get("component_version")
    if not paths:
        for tid in ("RES-SEM-001", "RES-WP-001"):
            ctx.mark(tid, "skipped", "no source_paths supplied")
        return ResearchRun(paths=[])
    run = run_research(paths, advisories=adv, version=version, **kwargs)
    emit_research_run(ctx, run)
    return run


def emit_research_run(ctx, run: ResearchRun) -> ResearchRun:
    """Emit an already-computed research run through the shared APEX context."""
    counts: dict[str, int] = {}
    for f in run.findings:
        stored = ctx.report(f)
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        ctx.graph.upsert("source_file", f.asset, source="research", research_outcome=f.tags[-1] if f.tags else "")
    ctx.mark("RES-SEM-001", "executed", f"{run.flows} source-to-sink flows", counts.get("RES-SEM-001", 0))
    ctx.mark("RES-WP-001", "executed", f"{len(run.wordpress)} WordPress component(s)", counts.get("RES-WP-001", 0))
    ctx.shared.setdefault("research", []).append(run.summary())
    ctx.shared.setdefault("research_candidates", []).extend(c.to_dict() for c in run.candidates)
    return run
