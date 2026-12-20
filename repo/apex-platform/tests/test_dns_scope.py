import asyncio, httpx, pytest
from apex.core.scope import Scope, OutOfScope
from apex.core.client import ScopedClient
from apex.core.scope import AuthorizationProfile


def mk_scope(**kw):
    base = dict(allow_domains=["localhost"],
                allow_cidrs=["10.0.0.0/8"],
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def test_client_refuses_hostname_resolving_out_of_scope_ip():
    s = mk_scope()
    c = ScopedClient(s, transport=httpx.MockTransport(lambda req: httpx.Response(200, text="ok")))
    with pytest.raises(OutOfScope):
        asyncio.run(c.get("https://localhost/"))


def test_client_allows_hostname_resolving_to_authorized_ip():
    s = mk_scope(allow_cidrs=["127.0.0.0/8", "::1/128"])
    c = ScopedClient(s, transport=httpx.MockTransport(lambda req: httpx.Response(200, text="ok")))
    async def go():
        r = await c.get("https://localhost/")
        assert r.status == 200
        await c.aclose()
    asyncio.run(go())
