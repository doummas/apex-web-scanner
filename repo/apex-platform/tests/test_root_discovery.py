import asyncio, httpx, pytest
from types import SimpleNamespace
from apex.core.scope import Scope, AuthorizationProfile
from apex.core.client import ScopedClient
from apex.scanner import _ensure_root


def mk_scope(**kw):
    base = dict(allow_domains=["example.com"],
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def test_ensure_root_recovers_from_transient_error_then_succeeds():
    state = {"n": 0}

    def h(req):
        state["n"] += 1
        if state["n"] < 2:
            raise httpx.ConnectError("transient")
        return httpx.Response(200, text="ok")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=httpx.MockTransport(h))
        ctx = SimpleNamespace(shared={}, client=c, target="https://example.com/")
        r = await _ensure_root(ctx)
        assert r.text == "ok"
        assert state["n"] == 2
        assert "root" in ctx.shared
        await c.aclose()

    asyncio.run(go())


def test_ensure_root_records_error_when_all_attempts_fail():
    def h(req):
        raise httpx.ConnectError("no route")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=httpx.MockTransport(h))
        ctx = SimpleNamespace(shared={}, client=c, target="https://example.com/")
        with pytest.raises(httpx.ConnectError):
            await _ensure_root(ctx, attempts=1)
        assert "root_error" in ctx.shared
        assert "ConnectError" in ctx.shared["root_error"]
        await c.aclose()

    asyncio.run(go())
