"""Validated scan and crawl budgets.

Profiles provide defaults; every value can be overridden by the operator.  The
resolver rejects values outside safe bounds instead of silently clamping them,
so a scan record always reflects the configuration that was actually used.
"""
from __future__ import annotations

from copy import deepcopy

# Values are deliberately expressed as explicit technical limits.  A larger
# profile buys more coverage through more pages, depth, endpoint capacity and
# time, not through artificial delays or uncontrolled request growth.
PROFILE_CRAWL: dict[str, dict] = {
    "quick": {"max_pages": 20, "max_depth": 3, "max_endpoints": 200, "max_forms": 50,
              "max_scripts": 100, "max_resources": 300, "max_browser_states": 5,
              "max_api_operations": 100, "max_requests": 300, "request_timeout": 20,
              "max_response_size": 524_288, "crawl_budget_seconds": 180, "crawl_concurrency": 4},
    "standard": {"max_pages": 150, "max_depth": 6, "max_endpoints": 1000, "max_forms": 250,
                 "max_scripts": 300, "max_resources": 1000, "max_browser_states": 20,
                 "max_api_operations": 500, "max_requests": 1000, "request_timeout": 20,
                 "max_response_size": 1_048_576, "crawl_budget_seconds": 600, "crawl_concurrency": 4},
    "deep": {"max_pages": 300, "max_depth": 10, "max_endpoints": 2000, "max_forms": 500,
             "max_scripts": 500, "max_resources": 2000, "max_browser_states": 50,
             "max_api_operations": 1000, "max_requests": 1800, "request_timeout": 25,
             "max_response_size": 2_097_152, "crawl_budget_seconds": 1200, "crawl_concurrency": 6},
    "comprehensive": {"max_pages": 500, "max_depth": 12, "max_endpoints": 4000, "max_forms": 1000,
                      "max_scripts": 1000, "max_resources": 4000, "max_browser_states": 100,
                      "max_api_operations": 2000, "max_requests": 1900, "request_timeout": 30,
                      "max_response_size": 3_145_728, "crawl_budget_seconds": 2400, "crawl_concurrency": 8},
}
# Legacy profile names keep their established module sets but share validated
# crawl defaults.  They are aliases, not separate scanners.
PROFILE_CRAWL["web"] = dict(PROFILE_CRAWL["standard"])
PROFILE_CRAWL["wordpress"] = dict(PROFILE_CRAWL["standard"])
PROFILE_CRAWL["active"] = dict(PROFILE_CRAWL["deep"])
PROFILE_CRAWL["full"] = dict(PROFILE_CRAWL["comprehensive"])
PROFILE_CRAWL["nuclei"] = dict(PROFILE_CRAWL["quick"])

CRAWL_LIMITS: dict[str, tuple[int, int]] = {
    "max_pages": (1, 10_000),
    "max_depth": (0, 50),
    "max_endpoints": (1, 50_000),
    "max_forms": (1, 10_000),
    "max_scripts": (1, 10_000),
    "max_resources": (1, 50_000),
    "max_browser_states": (0, 500),
    "max_api_operations": (1, 20_000),
    "max_requests": (1, 20_000),
    "crawl_concurrency": (1, 8),
    "max_sitemaps": (1, 200),
    "max_response_size": (1_024, 20_971_520),
}
FLOAT_LIMITS: dict[str, tuple[float, float]] = {
    "request_timeout": (1.0, 120.0),
    "crawl_budget_seconds": (1.0, 7_200.0),
}

PROFILE_MAX_PAGES = {name: cfg["max_pages"] for name, cfg in PROFILE_CRAWL.items()}


def _as_int(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be in [{lo}, {hi}]")
    return value


def _as_float(name: str, value: object, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if not lo <= float(value) <= hi:
        raise ValueError(f"{name} must be in [{lo}, {hi}]")
    return float(value)


def resolve_options(profile: str, options: dict | None) -> dict:
    """Apply profile defaults, validate limits and preserve operator overrides."""
    out = deepcopy(dict(options or {}))
    defaults = PROFILE_CRAWL.get(profile)
    if defaults:
        for k, v in defaults.items():
            out.setdefault(k, v)
    for name, (lo, hi) in CRAWL_LIMITS.items():
        if name in out:
            out[name] = _as_int(name, out[name], lo, hi)
    for name, (lo, hi) in FLOAT_LIMITS.items():
        if name in out:
            out[name] = _as_float(name, out[name], lo, hi)
    if "sitemap_paths" in out:
        paths = out["sitemap_paths"]
        if not isinstance(paths, list) or any(not isinstance(p, str) or not p.startswith("/") for p in paths):
            raise ValueError("sitemap_paths must be a list of absolute URL paths")
        out["sitemap_paths"] = paths[:50]
    return out


def crawl_kwargs(options: dict) -> dict:
    """Extract only crawler-relevant validated options."""
    keys = ("max_depth", "max_endpoints", "max_forms", "max_scripts", "max_resources",
            "max_requests", "crawl_budget_seconds", "crawl_concurrency", "request_timeout",
            "sitemap_paths", "max_sitemaps")
    return {k: options[k] for k in keys if k in options}
