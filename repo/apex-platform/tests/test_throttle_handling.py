import asyncio
import time
import httpx
import pytest

from apex.core.scope import Scope, OutOfScope, AuthorizationProfile, Mode
from apex.core.client import ScopedClient, TargetThrottled, parse_retry_after
from apex.core.budget import ResourceBudget
from apex.core.context import ScanContext
from apex.web import active, checks


def scope(**kw):
    base = dict(allow_cidrs=["127.0.0.0/8"], mode=3,
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def make_client(handler, **kw):
    c = ScopedClient(scope(), transport=httpx.MockTransport(handler), **kw)
    c.max_throttle_wait = 0.05
    return c


def test_parse_retry_after_seconds_date_and_invalid():
    assert parse_retry_after("3") == 3.0
    assert parse_retry_after("0") == 0.0
    assert parse_retry_after("-5") == 0.0
    assert parse_retry_after("not-a-value") is None
    assert parse_retry_after(None) is None
    from email.utils import formatdate
    future = formatdate(time.time() + 30, usegmt=True)
    val = parse_retry_after(future)
    assert val is not None and 20 <= val <= 31


def test_get_429_is_retried_and_retry_consumes_budget():
    calls = []

    def handler(req):
        calls.append(req.url)
        return httpx.Response(429, headers={"Retry-After": "0"}) if len(calls) == 1 else httpx.Response(200, text="ok")

    c = make_client(handler)
    r = asyncio.run(c.get("http://127.0.0.1/a"))
    assert r.status == 200
    assert len(calls) == 2
    assert c.budget.total == 2          # each retry acquired budget


def test_get_503_is_retried_until_success():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(503)
        return httpx.Response(200, text="ok")

    c = make_client(handler)
    r = asyncio.run(c.get("http://127.0.0.1/a"))
    assert r.status == 200
    assert len(calls) == 3


def test_429_response_is_marked_throttled_with_retry_after():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(429, headers={"Retry-After": "7"})

    c = make_client(handler)
    r = asyncio.run(c.get("http://127.0.0.1/a"))       # GET retries 4 times in total
    assert len(calls) == 4
    assert r.status == 429
    assert r.throttled is True
    assert r.retry_after == 7.0


def test_post_is_not_retried_on_429_or_503():
    calls = []

    def handler(req):
        calls.append(req.method)
        return httpx.Response(429)

    c = make_client(handler)
    r = asyncio.run(c.request("POST", "http://127.0.0.1/a", content="x=1"))
    assert r.status == 429 and r.throttled is True
    assert calls == ["POST"]


def test_circuit_breaker_opens_after_consecutive_throttles():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503)

    c = make_client(handler)
    c.throttle_threshold = 2
    with pytest.raises(TargetThrottled):
        asyncio.run(c.get("http://127.0.0.1/a"))
    assert len(calls) == 2               # stops as soon as the circuit opens
    with pytest.raises(TargetThrottled):
        asyncio.run(c.get("http://127.0.0.1/a"))
    assert len(calls) == 2               # no request was sent while the circuit was open


def test_throttle_streak_resets_after_success():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(503, headers={"Retry-After": "0"})
        return httpx.Response(200, text="ok")

    c = make_client(handler)
    c.throttle_threshold = 4
    r = asyncio.run(c.get("http://127.0.0.1/a"))
    assert r.status == 200
    assert c._throttle_streak == {}
    # The circuit is not open because the retry succeeded.
    assert asyncio.run(c.get("http://127.0.0.1/a")).status == 200


def lab_ctx(handler, *, threshold: int = 1):
    sc = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.LAB_ONLY, max_rps=50, max_concurrency=4,
               authorization=AuthorizationProfile(authorized_by="pytest", confirmed=True))
    client = ScopedClient(sc, transport=httpx.MockTransport(handler))
    client.max_throttle_wait = 0.0
    client.throttle_threshold = threshold
    ctx = ScanContext(scan_id="throttle", target="http://127.0.0.1/", scope=sc, client=client)
    return ctx, client


def test_context_observes_throttled_responses_and_circuit_open():
    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        try:
            with pytest.raises(TargetThrottled):
                await client.get("http://127.0.0.1/a")
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    assert ctx.throttle_events >= 1
    assert ctx.shared["target_throttled"] is True
    assert ctx.shared["throttle_notes"]


def test_zero_finding_executed_run_becomes_inconclusive_after_throttle():
    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        try:
            ctx.note_throttle("probe met 429")
            ctx.mark("X-THROTTLED", "executed", "", 0)
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    run = ctx.runs[-1]
    assert run.status == "inconclusive" and run.outcome == "INCONCLUSIVE", run
    assert "zero-finding" in run.detail


def test_throttle_does_not_demote_a_run_with_findings():
    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        try:
            ctx.note_throttle("probe met 429")
            ctx.mark("X-FOUND", "executed", "", 2)
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    run = ctx.runs[-1]
    assert run.status == "executed" and run.outcome == "POTENTIAL", run


def test_throttle_accounting_is_isolated_between_concurrent_tasks():
    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        async def throttled():
            ctx.note_throttle("429")
            ctx.mark("X-A", "executed", "", 0)
        async def clean():
            ctx.mark("X-B", "executed", "", 0)
        try:
            await asyncio.gather(throttled(), clean())
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    by_id = {r.test_id: r for r in ctx.runs}
    assert by_id["X-A"].status == "inconclusive"
    assert by_id["X-B"].status == "executed" and by_id["X-B"].outcome == "NEGATIVE"


def test_general_web_check_marks_inconclusive_when_probe_is_throttled():
    ep = [{"url": "http://127.0.0.1/item?id=1", "method": "GET", "params": ["id"]}]

    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        try:
            await ctx.guarded("WEB-XSS-001", checks.check_reflection, ctx, ep)
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    run = next(r for r in ctx.runs if r.test_id == "WEB-XSS-001")
    assert run.status == "inconclusive" and run.outcome == "INCONCLUSIVE", run
    assert run.findings == 0


def test_active_check_that_swallows_errors_is_inconclusive_when_throttled():
    async def go():
        ctx, client = lab_ctx(lambda req: httpx.Response(429))
        ctx.shared["endpoints"] = [{"url": "http://127.0.0.1/item?id=1", "method": "GET",
                                    "params": ["id"], "kind": "page"}]
        try:
            await ctx.guarded("WEB-SSTI-001", active.check_ssti, ctx)
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    run = next(r for r in ctx.runs if r.test_id == "WEB-SSTI-001")
    assert run.status == "inconclusive" and run.outcome == "INCONCLUSIVE", run


def test_clean_probe_without_throttle_stays_executed_negative():
    ep = [{"url": "http://127.0.0.1/item?id=1", "method": "GET", "params": ["id"]}]

    def handler(req):
        return httpx.Response(200, text="<html>no reflection here</html>", headers={"Content-Type": "text/html"})

    async def go():
        ctx, client = lab_ctx(handler)
        try:
            await ctx.guarded("WEB-XSS-001", checks.check_reflection, ctx, ep)
        finally:
            await client.aclose()
        return ctx

    ctx = asyncio.run(go())
    run = next(r for r in ctx.runs if r.test_id == "WEB-XSS-001")
    assert run.status == "executed" and run.outcome == "NEGATIVE" and run.findings == 0, run


def test_budget_exhaustion_during_retry_raises_scope_error():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(429, headers={"Retry-After": "0"})

    c = ScopedClient(scope(max_requests_per_target=2),
                     transport=httpx.MockTransport(handler), budget=ResourceBudget(2))
    c.max_throttle_wait = 0.05
    with pytest.raises(OutOfScope):
        asyncio.run(c.get("http://127.0.0.1/a"))
    assert len(calls) == 2
