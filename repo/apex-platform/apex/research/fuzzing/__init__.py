"""Isolated fuzzing orchestration for authorized local targets."""
from .base import FuzzSafetyError, FuzzRunConfig, FuzzResult, FuzzTarget, run_isolated
from .adapters import ADAPTERS, adapter, detect_adapter
from .crash import dedupe, minimize_bytes, regression_test, triage
from .discovery import discover_targets, scaffold_harness, seed_corpus
from .orchestrator import fuzz_plan, run_fuzz

__all__ = [
    "FuzzSafetyError", "FuzzRunConfig", "FuzzResult", "FuzzTarget", "run_isolated",
    "ADAPTERS", "adapter", "detect_adapter", "dedupe", "minimize_bytes", "regression_test",
    "triage", "discover_targets", "scaffold_harness", "seed_corpus", "fuzz_plan", "run_fuzz",
]
