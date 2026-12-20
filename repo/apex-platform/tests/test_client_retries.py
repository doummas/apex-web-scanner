import asyncio, httpx, pytest
from apex.core.scope import Scope, AuthorizationProfile
from apex.core.client import ScopedClient


def mk_scope(**kw):
    base = dict(allow_domains=["example.com"],
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def transport(handler):
    return httpx.MockTransport(handler)


def test_get_retries_transient_errors_and_succeeds():
    state = {"n": 0}

    def h(req):
        state["n"] += 1
        if state["n"] < 3:
            raise httpx.ReadTimeout("transient")
        return httpx.Response(200, text="ok")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        r = await c.get("https://example.com/")
        assert r.status == 200
        assert r.text == "ok"
        assert state["n"] == 3
        await c.aclose()

    asyncio.run(go())


def test_post_is_not_retried():
    state = {"n": 0}

    def h(req):
        state["n"] += 1
        raise httpx.ConnectError("transient")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        with pytest.raises(httpx.ConnectError):
            await c.request("POST", "https://example.com/")
        assert state["n"] == 1
        await c.aclose()

    asyncio.run(go())


def test_get_retries_are_bounded():
    state = {"n": 0}

    def h(req):
        state["n"] += 1
        raise httpx.ReadTimeout("transient")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        with pytest.raises(httpx.ReadTimeout):
            await c.get("https://example.com/")
        assert state["n"] == 4
        await c.aclose()

    asyncio.run(go())
