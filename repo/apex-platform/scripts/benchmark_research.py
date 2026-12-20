"""Repeatable benchmark for the research engine on the local laboratory fixtures.

Usage: python scripts/benchmark_research.py [--json]

The fixtures are tiny hand-written pairs. Results demonstrate pipeline behaviour
and regression stability, not real-world precision or recall.
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
FIXTURES = ROOT / "apex" / "lab" / "fixtures"


def bench(path: Path, repeats: int = 3) -> dict:
    from apex.research.runner import run_research

    times, last = [], None
    for _ in range(repeats):
        start = time.perf_counter()
        last = run_research([str(path)], advisories=[])
        times.append(time.perf_counter() - start)
    assert last is not None
    return {
        "fixture": str(path.relative_to(ROOT)),
        "languages": last.languages,
        "flows": last.flows,
        "candidates": len(last.candidates),
        "reachable": last.reachable,
        "heuristic_flows": last.heuristic_flows,
        "errors": len(last.errors),
        "seconds_median": round(statistics.median(times), 4),
        "seconds_min": round(min(times), 4),
        "repeats": repeats,
    }


def main() -> None:
    from apex import __version__
    from apex.core.registry import REGISTRY
    from apex.research.fuzzing.adapters import ADAPTERS
    import apex.catalogue  # noqa: F401  (populate registry)

    apex.catalogue.load()
    rows = [
        bench(FIXTURES / "research" / "vuln"),
        bench(FIXTURES / "research" / "clean"),
        bench(FIXTURES / "php" / "vuln"),
        bench(FIXTURES / "php" / "clean"),
    ]
    research_rules = sorted(t.id for t in REGISTRY.tests.values() if t.domain == "research")
    out = {
        "version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": __import__("sys").version.split()[0],
        "fixtures": rows,
        "fuzz_adapters": {name: a.available() for name, a in ADAPTERS.items()},
        "research_rules": research_rules,
        "note": "Local hand-written fixtures; not real-world accuracy. Candidates are hypotheses, never confirmed vulnerabilities.",
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
