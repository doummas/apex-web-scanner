import asyncio
import httpx

from apex.core.client import ScopedClient
from apex.core.scope import Scope, AuthorizationProfile


def scope():
    return Scope(allow_cidrs=["127.0.0.0/8"],
                 authorization=AuthorizationProfile(authorized_by="t", confirmed=True))


def run_follow(method: str, status: int, body: str = "x=1"):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path, req.content))
        if req.url.path == "/a":
            return httpx.Response(status, headers={"Location": "/b"})
        return httpx.Response(200, text="final")

    c = ScopedClient(scope(), transport=httpx.MockTransport(handler))

    async def go():
        try:
            r = await c.request(method, "http://127.0.0.1/a", content=body, follow=True)
        finally:
            await c.aclose()
        return r

    r = asyncio.run(go())
    return r, calls


def test_post_302_redirect_becomes_get_without_body():
    r, calls = run_follow("POST", 302)
    assert r.status == 200 and r.url == "http://127.0.0.1/b"
    assert r.history == ["http://127.0.0.1/a"]
    assert [c[0] for c in calls] == ["POST", "GET"]
    assert calls[1][2] in (b"", None)         # the POST body is not replayed


def test_post_303_redirect_becomes_get_without_body():
    r, calls = run_follow("POST", 303)
    assert [c[0] for c in calls] == ["POST", "GET"]
    assert calls[1][2] in (b"", None)


def test_post_307_redirect_keeps_method_and_body():
    r, calls = run_follow("POST", 307)
    assert [c[0] for c in calls] == ["POST", "POST"]
    assert calls[1][2] == b"x=1"


def test_pinned_https_request_sets_sni_hostname_and_host_header():
    from apex.core.network_policy import NetworkPolicy

    sc = Scope(allow_domains=["pinned.test"], allow_cidrs=["127.0.0.0/8"],
               authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, text="ok")

    policy = NetworkPolicy(sc, resolver=lambda host, port: ["127.0.0.1"])
    c = ScopedClient(sc, transport=httpx.MockTransport(handler), network_policy=policy)

    async def go():
        try:
            return await c.get("https://pinned.test/secure")
        finally:
            await c.aclose()

    r = asyncio.run(go())
    assert r.status == 200
    assert seen[0].url.host == "127.0.0.1"
    assert seen[0].extensions.get("sni_hostname") == b"pinned.test"
    assert seen[0].headers["host"] == "pinned.test"
