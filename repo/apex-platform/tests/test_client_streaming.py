import asyncio, gzip, io, httpx
from apex.core.scope import Scope, AuthorizationProfile
from apex.core.client import ScopedClient


def mk_scope(**kw):
    base = dict(allow_domains=["example.com"],
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def transport(handler):
    return httpx.MockTransport(handler)


def test_stream_normal_response():
    def h(req):
        return httpx.Response(200, text="hello")

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        r = await c.get("https://example.com/")
        assert r.status == 200
        assert r.text == "hello"
        assert r.truncated is False
        assert r.stream_error is None
        await c.aclose()

    asyncio.run(go())


def test_stream_empty_response():
    def h(req):
        return httpx.Response(204)

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        r = await c.get("https://example.com/")
        assert r.status == 204
        assert r.text == ""
        assert r.truncated is False
        await c.aclose()

    asyncio.run(go())


def test_stream_large_response_truncated_at_max_body():
    def h(req):
        return httpx.Response(200, content=b"x" * 100)

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h), max_body=5)
        r = await c.get("https://example.com/")
        assert r.status == 200
        assert len(r.text) == 5
        assert r.truncated is True
        assert r.stream_error is None
        await c.aclose()

    asyncio.run(go())


def test_stream_compressed_response_respects_decompressed_limit():
    payload = b"y" * 1000
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(payload)

    def h(req):
        return httpx.Response(200, content=buf.getvalue(), headers={"Content-Encoding": "gzip"})

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h), max_body=8)
        r = await c.get("https://example.com/")
        assert r.status == 200
        assert len(r.text) == 8
        assert r.truncated is True
        await c.aclose()

    asyncio.run(go())


async def short_gen():
    yield b"0123456789"


def test_stream_incomplete_response_detected_via_content_length():
    def h(req):
        r = httpx.Response(200, content=short_gen())
        r.headers["Content-Length"] = "50"
        return r

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        r = await c.get("https://example.com/")
        assert r.text == "0123456789"
        assert r.truncated is True
        assert r.stream_error is None
        await c.aclose()

    asyncio.run(go())


async def slow_gen():
    for _ in range(3):
        yield b"ab"
        await asyncio.sleep(0.05)


def test_stream_slow_server_data_is_received():
    def h(req):
        return httpx.Response(200, content=slow_gen())

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        r = await c.get("https://example.com/")
        assert r.text == "ababab"
        assert r.truncated is False
        await c.aclose()

    asyncio.run(go())


async def slow_gen2():
    for _ in range(20):
        yield b"z"
        await asyncio.sleep(0.2)


def test_stream_cancellation_during_body():
    def h(req):
        return httpx.Response(200, content=slow_gen2())

    async def go():
        c = ScopedClient(mk_scope(max_rps=50), transport=transport(h))
        task = asyncio.create_task(c.get("https://example.com/"))
        await asyncio.sleep(0.15)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        await c.aclose()

    asyncio.run(go())
