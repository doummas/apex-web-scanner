"""Browser discovery as a native APEX module.

The module is honest about capability.  It reports the browser engine as
unavailable unless Playwright is importable and a Chromium instance can actually
be launched.  No browser observations are fabricated when either check fails.

All browser traffic is restricted with a route interceptor: document navigations
and subresources are checked against the existing scope object before execution,
and the request budget is acquired from the same ResourceBudget used by the HTTP
client.  Browser traffic therefore consumes one shared, auditable per-target
budget rather than a separate counter.  The HTTP crawler remains the primary
discovery engine; browser results add DOM state and network-observed endpoints
only when a real engine produced them.
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..core.context import ScanContext


def availability() -> dict:
    """Report whether the optional browser runtime can be imported.

    Launch validation happens in :func:`run`; import success alone is not
    reported as a working browser.
    """
    try:
        import playwright  # noqa: F401
    except Exception as e:
        return {"engine": "playwright", "available": False, "validated": False,
                "reason": f"Playwright Python package is not installed ({type(e).__name__})",
                "observation_status": "unavailable"}
    return {"engine": "playwright", "available": True, "validated": False,
            "reason": "Playwright is importable; Chromium launch has not been validated yet",
            "observation_status": "not_yet_validated"}


def _dom_links(ctx: ScanContext, base: str, links: list[str]) -> list[str]:
    from urllib.parse import urljoin
    out = []
    for href in links:
        try:
            u = urljoin(base, href)
        except ValueError:
            continue
        if urlsplit(u).scheme in ("http", "https"):
            out.append(u)
    return sorted(set(out))


async def run(ctx: ScanContext) -> dict:
    cap = availability()
    ctx.shared["browser_observations"] = []
    ctx.shared["browser_states"] = []
    ctx.shared["browser_availability"] = cap
    if not cap.get("available"):
        return {"available": False, "reason": cap["reason"], "states": 0, "endpoints": 0}
    try:
        from playwright.async_api import async_playwright
    except Exception as e:
        cap.update(available=False, reason=f"Playwright async API unavailable ({type(e).__name__})")
        return {"available": False, "reason": cap["reason"], "states": 0, "endpoints": 0}

    timeout = float(ctx.options.get("request_timeout", 20))
    max_states = int(ctx.options.get("max_browser_states", 20))
    max_body = int(ctx.options.get("max_response_size", 1_048_576))
    state_file = ctx.options.get("browser_state_file")
    storage_state = None
    if state_file:
        p = Path(str(state_file))
        if not p.is_file():
            cap.update(available=False, reason="operator-supplied browser state file was not found")
            return {"available": False, "reason": cap["reason"], "states": 0, "endpoints": 0}
        storage_state = str(p)

    pages = [u for u, p in sorted((ctx.shared.get("pages") or {}).items())
             if p.get("state") == "observed" and "html" in str(p.get("type") or "").lower()]
    pages = pages[:max_states]
    blocked: list[dict] = []
    if ctx.budget is None:
        from ..core.budget import ResourceBudget
        ctx.budget = ResourceBudget(ctx.scope.max_requests_per_target)
    network: dict[str, list[dict]] = {u: [] for u in pages}
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            context = await browser.new_context(storage_state=storage_state) if storage_state else await browser.new_context()
            page = await context.new_page()
            current = {"url": None}

            async def route_handler(route):
                req = route.request
                u = req.url
                if urlsplit(u).scheme not in ("http", "https"):
                    await route.continue_()
                    return
                try:
                    ctx.scope.check_url(u)
                except Exception as e:
                    blocked.append({"url": u, "reason": f"out of scope: {type(e).__name__}",
                                    "resource_type": req.resource_type, "observed_at": time.time()})
                    await route.abort()
                    return
                try:
                    ctx.budget.acquire(u, "browser")
                except Exception as e:
                    blocked.append({"url": u, "reason": f"shared request budget: {type(e).__name__}",
                                    "resource_type": req.resource_type, "observed_at": time.time()})
                    await route.abort()
                    return
                if current["url"]:
                    network.setdefault(current["url"], []).append({
                        "url": u, "method": req.method, "resource_type": req.resource_type,
                        "observed_at": time.time(), "scope": "authorized"})
                await route.continue_()

            await page.route("**/*", route_handler)
            for target in pages:
                current["url"] = target
                state = {"url": target, "state": "failed", "final_url": None, "title": None,
                         "links": [], "forms": [], "error": None, "observed_at": time.time(),
                         "engine": "playwright-chromium", "navigation_status": None}
                try:
                    resp = await page.goto(target, wait_until="load", timeout=timeout * 1000)
                    state["navigation_status"] = resp.status if resp else None
                    state["final_url"] = page.url
                    state["title"] = (await page.title())[:300]
                    state["links"] = _dom_links(ctx, page.url, await page.eval_on_selector_all(
                        "a[href]", "els => els.map(e => e.getAttribute('href'))"))
                    state["forms"] = await page.eval_on_selector_all(
                        "form",
                        """els => els.map(f => ({action: f.getAttribute('action') || '',
                        method: (f.getAttribute('method') || 'get').toUpperCase(),
                        fields: Array.from(f.querySelectorAll('input,textarea,select,button')).map(i => ({name: i.getAttribute('name'), type: (i.getAttribute('type') || i.tagName).toLowerCase()}))}))""")
                    # Read a bounded DOM snapshot for inventory only; no page text
                    # is treated as a vulnerability finding.
                    state["dom_html_length"] = len(await page.content())
                    state["state"] = "observed"
                    ctx.shared["browser_observations"].append(state)
                    ctx.shared["browser_states"].append(state)
                    for link in state["links"]:
                        if urlsplit(link).netloc == urlsplit(ctx.target).netloc:
                            cu = link.split("#", 1)[0]
                            ctx.shared.setdefault("discovered_pages", {}).setdefault(
                                cu, {"source": "browser-dom", "from": target, "at": time.time(),
                                     "depth": 1, "state": "not_visited"})
                    for f in state["forms"]:
                        action = urljoin(page.url, f.get("action") or target)
                        if urlsplit(action).netloc == urlsplit(ctx.target).netloc:
                            ctx.shared.setdefault("endpoints", []).append({
                                "url": action, "method": f.get("method") or "GET",
                                "params": [x.get("name") for x in f.get("fields") or [] if x.get("name")],
                                "parameters": [{"name": x.get("name"), "location": "form"} for x in f.get("fields") or [] if x.get("name")],
                                "kind": "form", "status": None, "discovery_source": "browser-dom",
                                "provenance": "observed", "parent_page": target,
                                "component": "browser-form", "auth_required": None,
                                "assessment_state": "not_assessed", "observed_at": time.time()})
                except Exception as e:
                    state["error"] = f"{type(e).__name__}: {e}"
                    ctx.shared["browser_states"].append(state)
            await context.close()
            await browser.close()
        cap.update(available=True, validated=True, observation_status="observed",
                   reason="Chromium launched and DOM/network observations were recorded")
    except Exception as e:
        cap.update(available=False, validated=False, observation_status="unavailable",
                   reason=f"Chromium launch failed: {type(e).__name__}: {e}")
        ctx.shared["browser_observations"] = []
        ctx.shared["browser_states"] = []
        return {"available": False, "reason": cap["reason"], "states": 0, "endpoints": 0}

    # Merge browser network observations into the shared endpoint inventory with
    # explicit provenance.  They are runtime-observed, not inferred from strings.
    added = 0
    cap_ep = int(ctx.options.get("max_endpoints", 2000))
    existing = {(e.get("method"), e.get("url")) for e in ctx.shared.get("endpoints") or []}
    for source, reqs in network.items():
        for req in reqs:
            key = (req["method"], req["url"])
            if key in existing or len(ctx.shared.get("endpoints") or []) >= cap_ep:
                continue
            existing.add(key)
            ctx.shared["endpoints"].append({
                "url": req["url"], "method": req["method"], "kind": "api" if req["resource_type"] in ("xhr", "fetch") else "resource",
                "params": [k for k, _ in parse_qsl(urlsplit(req["url"]).query)],
                "parameters": [{"name": k, "location": "query"} for k, _ in parse_qsl(urlsplit(req["url"]).query)],
                "status": None, "discovery_source": "browser-network", "provenance": "observed",
                "parent_page": source, "component": "browser-network", "auth_required": None,
                "assessment_state": "not_assessed", "observed_at": req["observed_at"],
                "content_type": None, "resource_type": req["resource_type"]})
            added += 1
    ctx.shared["browser_blocked_requests"] = blocked
    ctx.shared["browser_availability"] = cap
    ctx.shared["browser_budget"] = ctx.budget.snapshot()
    return {"available": True, "states": len(ctx.shared["browser_states"]), "endpoints": added,
            "blocked_requests": len(blocked),
            "shared_budget_total": ctx.budget.total}
