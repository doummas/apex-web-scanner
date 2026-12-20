"""Static map from execution modules to the registry rules their code references.

Built by parsing the implementing source files for registered rule-ID string
literals.  It is a static approximation (a rule referenced by a module's code),
used for dry-run planning without executing anything.  A rule may be reachable
from several modules (e.g. shared helper files); the planner treats the rule as
runnable when any of its candidate modules is selected.
"""
from __future__ import annotations

import ast
from functools import lru_cache
from pathlib import Path

from ..core.registry import REGISTRY

ROOT = Path(__file__).resolve().parent.parent

MODULE_FILES: dict[str, list[str]] = {
    "dns": ["recon/dns_intel.py"],
    "http": ["web/checks.py"],
    "tls": ["recon/tls_intel.py"],
    "ports": ["recon/ports.py"],
    "crawl": ["web/crawler.py"],
    "browser": ["web/browser.py"],
    "web_checks": ["web/checks.py"],
    "js": ["web/js.py"],
    "api": ["web/api.py"],
    "wordpress": ["wordpress/engine.py", "wordpress/phpscan.py"],
    "web_active": ["web/active.py"],
    "api_authz": ["web/api_authz.py"],
    "services": ["recon/services.py"],
    "source": ["sast/python_ast.py", "sast/secrets.py", "source_intel/python_analysis.py", "domains/iac.py", "domains/sca.py"],
    "research": ["research/hypotheses.py", "research/wp_research.py", "research/runner.py"],
    "edge_research": ["edgecases/engine.py"],
    "nuclei": ["nuclei_adapter.py"],
    "appmap": [],
    "artifacts": [],
}
# scanner.py holds several modules; attribute by function.
SCANNER_FUNCTIONS = {"m_dns": "dns", "m_tls": "tls", "source_module": "source"}


@lru_cache(maxsize=None)
def _ids_in_file(rel: str) -> frozenset[str]:
    p = ROOT / rel
    if not p.is_file():
        return frozenset()
    ids = set(REGISTRY.tests)
    tree = ast.parse(p.read_text())
    return frozenset(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in ids)


@lru_cache(maxsize=None)
def module_rules() -> dict[str, frozenset[str]]:
    from .. import artifacts as art
    ids = set(REGISTRY.tests)
    out: dict[str, set[str]] = {m: set() for m in MODULE_FILES}
    for m, files in MODULE_FILES.items():
        for f in files:
            out[m] |= _ids_in_file(f)
    tree = ast.parse((ROOT / "scanner.py").read_text())
    for fn in tree.body:
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name in SCANNER_FUNCTIONS:
            out[SCANNER_FUNCTIONS[fn.name]] |= {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and n.value in ids}
    out["artifacts"] |= {t for t in art.REVIEWERS if t in ids}
    return {m: frozenset(v) for m, v in out.items()}


@lru_cache(maxsize=None)
def rule_modules() -> dict[str, tuple[str, ...]]:
    inv: dict[str, list[str]] = {}
    for m, rs in module_rules().items():
        for r in rs:
            inv.setdefault(r, []).append(m)
    return {r: tuple(sorted(ms)) for r, ms in inv.items()}
