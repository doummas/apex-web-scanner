import asyncio
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from apex.core.client import ScopedClient
from apex.core.context import ScanContext
from apex.web import checks
from apex.web.xss import classify_reflection, summarize_contexts
from conftest import lab_scope


def make_ctx(base, **opts):
    sc = lab_scope()
    client = ScopedClient(sc, timeout=10.0)
    return ScanContext(scan_id="upg", target=base, scope=sc, client=client, options=opts), client


def serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def stop(srv):
    srv.shutdown()
    srv.server_close()


# ---------------------------------------------------------------- XSS contexts
def test_reflection_context_classifier():
    m = "<cx>"
    assert classify_reflection(f"<p>hello {m}</p>", m)[0].kind == "html_text"
    c = classify_reflection(f'<div title="{m}">x</div>', m)[0]
    assert c.kind == "attribute" and "title" in c.detail and c.executable_potential
    u = classify_reflection(f'<a href="/x?u={m}">go</a>', m)[0]
    assert u.kind == "url_attribute" and u.executable_potential
    s = classify_reflection(f"<script>var a='{m}';</script>", m)[0]
    assert s.kind == "script" and s.executable_potential
    assert classify_reflection(f"<!-- {m} -->", m)[0].kind == "comment"
    assert classify_reflection(f"<style>.x{{background:url({m})}}</style>", m)[0].executable_potential is False
    assert classify_reflection(f"<textarea>{m}</textarea>", m)[0].kind == "rcdata"
    enc = classify_reflection("<p>&lt;cx&gt;</p>", m)
    assert enc and enc[0].kind == "encoded" and enc[0].encoded is True
    assert classify_reflection("<p>nothing</p>", m) == []


def test_encoded_reflection_is_ignored_and_raw_reflection_is_context_tagged():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query).get("q", [""])[0]
            if u.path == "/raw":
                body = f"<html><body>Results for {q}</body></html>".encode()
            else:
                body = f"<html><body>Results for {html.escape(q)}</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = serve(H)

    async def go():
        ctx, client = make_ctx(base)
        eps = [{"url": base + "/raw?q=1", "method": "GET", "params": ["q"]},
               {"url": base + "/enc?q=1", "method": "GET", "params": ["q"]}]
        try:
            await checks.check_reflection(ctx, eps)
        finally:
            await client.aclose()
        return ctx.store.all()

    try:
        findings = asyncio.run(go())
    finally:
        stop(srv)
    assert len(findings) == 1
    f = findings[0]
    assert f.component == "/raw?q"
    assert "reflection-only" in f.tags and "context:html_text" in f.tags
    assert f.state.value == "POTENTIAL"
    assert f.quality_context["executable_potential"] is True
    assert f.quality_context["reflection_context"] == ["html_text"]


# ---------------------------------------------------------------- CORS
class _CorsHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _answer(self, head: bool):
        origin = self.headers.get("Origin")
        mode = self.server.mode
        acao = acac = None
        if origin and mode == "reflect_creds":
            acao, acac = origin, "true"
        elif origin and mode == "reflect_no_creds":
            acao = origin
        elif origin and mode == "wildcard":
            acao, acac = "*", "false"
        elif origin and mode == "null_only" and origin == "null" and self.command == "GET":
            acao, acac = "null", "true"
        elif origin and mode == "trusted_confusion" and "trusted.invalid" in origin and self.command == "GET":
            acao, acac = origin, "true"
        elif origin and mode == "trusted_confusion" and "trusted.invalid" in origin and self.command == "OPTIONS":
            acao, acac = origin, "true"
        self.send_response(204 if self.command == "OPTIONS" else 200)
        if acao:
            self.send_header("Access-Control-Allow-Origin", acao)
        if acac:
            self.send_header("Access-Control-Allow-Credentials", acac)
        body = b"" if head or self.command == "OPTIONS" else b"ok"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = lambda self: self._answer(False)          # noqa: E731
    do_HEAD = lambda self: self._answer(True)          # noqa: E731
    do_OPTIONS = lambda self: self._answer(False)      # noqa: E731


def run_cors(mode, **opts):
    srv, base = serve(_CorsHandler)
    srv.mode = mode

    async def go():
        ctx, client = make_ctx(base, **opts)
        try:
            await checks.check_cors(ctx, base)
        finally:
            await client.aclose()
        return ctx

    try:
        return asyncio.run(go()), base
    finally:
        stop(srv)


def test_cors_arbitrary_and_null_origins_with_credentials():
    ctx, _ = run_cors("reflect_creds")
    fs = [f for f in ctx.store.all() if f.rule_id == "WEB-CORS-001"]
    by_comp = {f.component: f for f in fs}
    main = by_comp["/:null" if False else "/"]
    assert main.state.value == "CONFIRMED" and len(main.evidence) == 2
    assert "data exposure is not established" in main.observation.lower()
    null = by_comp["/:null"]
    assert null.state.value == "CONFIRMED"
    assert {e.independent_key for e in null.evidence} == {"cors:null:get", "cors:null:preflight"}


def test_cors_wildcard_or_missing_credentials_is_not_reported():
    for mode in ("wildcard", "reflect_no_creds"):
        ctx, _ = run_cors(mode)
        assert ctx.store.all() == [], mode


def test_cors_trusted_origin_parser_confusion_variants():
    trusted = "https://app.trusted.invalid"
    ctx, _ = run_cors("trusted_confusion", cors_allowed_origin=trusted)
    fs = ctx.store.all()
    assert fs, "parser-confusion variants were reflected with credentials"
    assert all("Trusted-origin confusion" in f.title for f in fs)
    assert any(f.component.endswith(":suffix") for f in fs)
    for f in fs:
        assert {e.independent_key for e in f.evidence} >= {f"cors:{f.component.rsplit(':', 1)[1]}:get",
                                                          f"cors:{f.component.rsplit(':', 1)[1]}:preflight"}


def test_cors_null_only_on_get_does_not_confirm():
    ctx, _ = run_cors("null_only")
    fs = [f for f in ctx.store.all() if f.rule_id == "WEB-CORS-001"]
    # null reflected with credentials via GET, but preflight does not reflect it;
    # a single GET response is not treated as a two-signal confirmation.
    assert all(f.component != "/:null" for f in fs)


# ---------------------------------------------------------------- open redirects
def test_lab_open_redirect_variants_and_clean_control(servers):
    async def run(srv):
        ctx, client = make_ctx(srv.url)
        eps = [{"url": srv.url + "/redir?url=/", "method": "GET", "params": ["url"]}]
        try:
            await checks.check_open_redirect(ctx, eps)
        finally:
            await client.aclose()
        return ctx

    vuln = asyncio.run(run(servers["vuln"]))
    fs = vuln.store.all()
    assert len(fs) == 1 and fs[0].state.value == "CONFIRMED"
    summaries = " ".join(e.summary for e in fs[0].evidence)
    assert "absolute" in summaries and "protocol-relative" in summaries and "backslash" in summaries
    assert fs[0].component == "/redir?url"
    clean = asyncio.run(run(servers["clean"]))
    assert clean.store.all() == []


class _RedirectChainHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        sp = urlsplit(self.path)
        q = parse_qs(sp.query)
        if sp.path == "/go":
            target = q.get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", "/hop?to=" + quote(target, safe=""))
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif sp.path == "/hop":
            self.send_response(302)
            self.send_header("Location", q.get("to", ["/"])[0])
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")


def test_open_redirect_follows_in_scope_chain_and_checks_final_destination():
    srv, base = serve(_RedirectChainHandler)

    async def go():
        ctx, client = make_ctx(base)
        eps = [{"url": base + "/go?next=/", "method": "GET", "params": ["next"]}]
        try:
            await checks.check_open_redirect(ctx, eps)
        finally:
            await client.aclose()
        return ctx.store.all()

    try:
        findings = asyncio.run(go())
    finally:
        stop(srv)
    assert len(findings) == 1
    f = findings[0]
    assert f.state.value == "CONFIRMED"
    detail = " ".join(e.detail for e in f.evidence)
    assert "apex-redirect-canary.invalid" in detail and "hop_count: 2" in detail


# ---------------------------------------------------------------- exposure
class _CatchAllHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"            # no Content-Length: body ends at close

    def log_message(self, *a):
        pass

    def _send(self, head: bool, body: bytes, ctype: str):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_HEAD(self):
        p = urlsplit(self.path).path
        if getattr(self.server, "real", False) and p == "/.git/HEAD":
            self._send(True, b"ref: refs/heads/main\n", "text/plain")
        else:
            self._send(True, b"", "text/html")

    def do_GET(self):
        p = urlsplit(self.path).path
        if getattr(self.server, "real", False) and p == "/.git/HEAD":
            self._send(False, b"ref: refs/heads/main\n", "text/plain")
        else:
            self._send(False, b"<html><body>Catch-all page for every path</body></html>", "text/html")


def test_soft404_without_content_length_produces_no_exposure_finding():
    srv, base = serve(_CatchAllHandler)
    srv.real = False

    async def go():
        ctx, client = make_ctx(base)
        try:
            await checks.check_exposure(ctx, base)
        finally:
            await client.aclose()
        return ctx

    try:
        ctx = asyncio.run(go())
    finally:
        stop(srv)
    assert ctx.store.all() == []
    run = {r.test_id: r for r in ctx.runs}["WEB-EXPOSE-001"]
    assert "soft-404" in run.detail


def test_real_exposure_without_content_length_is_confirmed_by_body_compare():
    srv, base = serve(_CatchAllHandler)
    srv.real = True

    async def go():
        ctx, client = make_ctx(base)
        try:
            await checks.check_exposure(ctx, base)
        finally:
            await client.aclose()
        return ctx.store.all()

    try:
        findings = asyncio.run(go())
    finally:
        stop(srv)
    assert len(findings) == 1
    f = findings[0]
    assert f.component == "/.git/HEAD" and f.state.value == "CONFIRMED"
    assert len(f.evidence) == 2 and {e.independent_key for e in f.evidence} == {"head", "get"}
