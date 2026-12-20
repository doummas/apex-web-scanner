"""Benchmark bounded deep discovery against the synthetic deep laboratory.

Usage: python scripts/benchmark_deep_scan.py [--json]

The same target and scope are used for every profile.  Results report observed
pages, endpoints, requests, limit reasons and resource use together, because a
duration comparison without coverage and depth is meaningless.  No artificial
delays are added; the laboratory scope's rate limit is reported with the result.
"""
from __future__ import annotations

import asyncio
import json
import resource
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PROFILES = ("quick", "standard", "deep", "comprehensive")


def _snapshot(profile: str, repeats: int = 3) -> dict:
    from apex.core.client import ScopedClient
    from apex.core.context import ScanContext
    from apex.core.scope import AuthorizationProfile, Mode, Scope
    from apex.lab.apps import LabServer
    from apex.scanconfig import crawl_kwargs, resolve_options
    from apex.web.crawler import crawl

    scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.LAB_ONLY, max_rps=50,
                  max_concurrency=8,
                  authorization=AuthorizationProfile(authorized_by="benchmark",
                                                      reference="synthetic deep lab",
                                                      confirmed=True))
    server = LabServer("deep").start()
    samples: list[dict] = []
    try:
        for _ in range(repeats):
            opts = resolve_options(profile, {})
            cpu0 = time.process_time()
            rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            t0 = time.perf_counter()

            async def go():
                client = ScopedClient(scope, timeout=5)
                ctx = ScanContext("bench", server.url, scope, client)
                try:
                    result = await crawl(ctx, server.url, max_pages=opts["max_pages"],
                                         **crawl_kwargs(opts))
                    return ctx, result
                finally:
                    await client.aclose()

            ctx, result = asyncio.run(go())
            elapsed = time.perf_counter() - t0
            cpu = time.process_time() - cpu0
            rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            states = ctx.shared["crawl"]["pages_by_state"]
            observed = states.get("observed", 0)
            requests = result["requests"]
            samples.append({
                "seconds": elapsed,
                "cpu_seconds": cpu,
                "peak_rss_mb": round(rss_after / 1024, 1),
                "rss_growth_mb": round(max(0, rss_after - rss_before) / 1024, 1),
                "pages_observed": observed,
                "pages_discovered": result["discovered"],
                "endpoints": result["endpoints"],
                "requests": requests,
                "failed": result["failed"],
                "limit_reason": result["limit_reason"],
                "sitemaps_read": ctx.shared["crawl"]["sitemaps_read"],
                "sitemap_pages_omitted": ctx.shared["crawl"].get("sitemap_pages_omitted", 0),
                "pages_per_request": round(observed / requests, 3) if requests else None,
                "endpoints_per_request": round(result["endpoints"] / requests, 3) if requests else None,
                "states": states,
            })
    finally:
        server.stop()
    first = samples[0]
    return {
        "profile": profile,
        "configured_max_pages": resolve_options(profile, {})["max_pages"],
        "configured_max_depth": resolve_options(profile, {})["max_depth"],
        "configured_max_requests": resolve_options(profile, {})["max_requests"],
        "repeats": repeats,
        "seconds_median": round(statistics.median(s["seconds"] for s in samples), 3),
        "cpu_seconds_median": round(statistics.median(s["cpu_seconds"] for s in samples), 3),
        "peak_rss_mb": max(s["peak_rss_mb"] for s in samples),
        "rss_growth_mb": max(s["rss_growth_mb"] for s in samples),
        "pages_observed": first["pages_observed"],
        "pages_discovered": first["pages_discovered"],
        "endpoints": first["endpoints"],
        "requests": first["requests"],
        "failed": first["failed"],
        "limit_reason": first["limit_reason"],
        "sitemaps_read": first["sitemaps_read"],
        "sitemap_pages_omitted": first["sitemap_pages_omitted"],
        "pages_per_request": first["pages_per_request"],
        "endpoints_per_request": first["endpoints_per_request"],
        "states": first["states"],
    }


def main() -> None:
    from apex import __version__
    from apex.web import browser

    rows = [_snapshot(p) for p in PROFILES]
    out = {
        "version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version.split()[0],
        "target": "synthetic deep laboratory (127.0.0.1, LabServer kind=deep)",
        "scope": {"mode": "LAB_ONLY", "max_rps": 50, "max_concurrency": 8},
        "profiles": rows,
        "browser": browser.availability(),
        "notes": [
            "Durations include the configured 50 requests/second scope rate limit; they are not a capacity claim.",
            "Pages and endpoints are recorded observations, not an estimate of total application size.",
            "Requests are counted by the crawler; request and time budgets are explicit and reported.",
            "The fixtures were written alongside the implementation, so these are regression measurements, not real-world accuracy.",
            "Browser execution is reported separately and is not claimed unless a real engine launched and was validated.",
        ],
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
