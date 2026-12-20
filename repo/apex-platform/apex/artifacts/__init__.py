"""Artifact reviewers: read-only analysis of files the operator supplies (exports, manifests, configs, source).
Importing this package registers every reviewer in base.REVIEWERS."""
from __future__ import annotations
from pathlib import Path
from . import sysconf, platform, code   # noqa: F401  (registration side effects)
from .base import REVIEWERS, Issue
from .platform import NA

SEV = {"critical", "high", "medium", "low", "info"}


def run_reviewer(test_id: str, paths: list[str | Path], opts: dict | None = None) -> tuple[str, list[Issue]]:
    """Returns (status, issues). status is 'executed' or 'not_applicable'."""
    fn = REVIEWERS[test_id]
    issues = fn([Path(p) for p in paths], opts or {})
    if any(i.rule == NA for i in issues):
        return "not_applicable", [i for i in issues if i.rule != NA]
    return "executed", issues


def notes(issues: list[Issue]) -> str:
    return "; ".join(i.title for i in issues if i.rule == NA)[:300]


def available() -> list[str]:
    return sorted(REVIEWERS)
