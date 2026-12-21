import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from apex.core.client import ScopedClient
from apex.core.context import ScanContext
from apex.core.scope import AuthorizationProfile, Scope
from conftest import lab_scope
from apex.web import sqli


def endpoints(srv):
    return [
        {"url": srv.url + "/item?id=1", "method": "GET", "params": ["id"]},
        {"url": srv.url + "/product?id=1", "method": "GET", "params": ["id"]},
        {"url": srv.url + "/delay?id=1", "method": "GET", "params": ["id"]},
        {"url": srv.url + "/greet?name=x", "method": "GET", "params": ["name"]},
    ]


def make_ctx(target, **opts):
    sc = lab_scope()
    client = ScopedClient(sc, timeout=10.0)
    options = {"sqli_sleep_seconds": 0.3, "sqli_timing_candidates": 4}
    options.update(opts)
    return ScanContext(scan_id="sqli-test", target=target, scope=sc, client=client, options=options), client


def run_engine(srv, **opts):
    async def go():
        ctx, client = make_ctx(srv.url, **opts)
        try:
            await sqli.run(ctx, endpoints(srv), limit=10)
        finally:
            await client.aclose()
        return ctx

    return asyncio.run(go())


def test_sql_error_fingerprints():
    assert sqli.fingerprint_sql_error("You have an error in your SQL syntax; check")[0] == "MySQL"
    assert sqli.fingerprint_sql_error("ORA-01756: quoted string not properly terminated")[0] == "Oracle"
    assert sqli.fingerprint_sql_error("sqlite3.OperationalError: near \"x\": syntax error")[0] == "SQLite"
    assert sqli.fingerprint_sql_error("SQLSTATE[42000]")[0] == "generic"
    assert sqli.fingerprint_sql_error("normal page") is None


def test_candidate_points_come_from_insertion_engine_and_skip_non_get():
    eps = [
        {"url": "http://t/item?id=1", "method": "GET", "params": ["id"]},
        {"url": "http://t/item?id=2", "method": "GET", "params": ["id"], "duplicate": True},
        {"url": "http://t/login", "method": "POST", "params": ["user"]},
    ]
    pts = sqli.candidate_points(eps)
    assert [(p.location, p.name) for p in pts] == [("query", "id")]
    assert not sqli.candidate_points([])


def test_vulnerable_lab_detects_error_boolean_and_timing_differentials(servers):
    ctx = run_engine(servers["vuln"])
    fs = ctx.store.all()
    assert all(f.rule_id == "WEB-SQLI-001" for f in fs)
    assert len(fs) == 3, [(f.component, f.tags) for f in fs]
    by_comp = {f.component: f for f in fs}
    err = by_comp["/item?id"]
    assert "error-signature" in err.tags and "error-based" in err.tags
    assert err.state.value == "POTENTIAL"              # an error string never confirms
    boolean = by_comp["/product?id"]
    assert "boolean-differential" in boolean.tags and boolean.state.value == "POTENTIAL"
    timing = by_comp["/delay?id"]
    assert "timing-differential" in timing.tags and timing.state.value == "POTENTIAL"
    assert timing.quality_context.get("baseline_stable") is True
    assert timing.quality_context.get("control") == "clean"
    runs = {r.test_id: r for r in ctx.runs}
    assert runs["WEB-SQLI-001"].status == "executed" and runs["WEB-SQLI-001"].findings == 3
    assert runs["WEB-SQLI-001"].outcome == "POTENTIAL"


def test_clean_lab_produces_no_findings_and_is_negative(servers):
    ctx = run_engine(servers["clean"])
    assert ctx.store.all() == []
    runs = {r.test_id: r for r in ctx.runs}
    assert runs["WEB-SQLI-001"].status == "executed"
    assert runs["WEB-SQLI-001"].outcome == "NEGATIVE"


class _JitterHandler(BaseHTTPRequestHandler):
    hits = 0
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        with _JitterHandler.lock:
            _JitterHandler.hits += 1
            n = _JitterHandler.hits
        # Unstable server: every second request is slow regardless of payload.
        if n % 2 == 0:
            time.sleep(0.3)
        body = f"<html><body>Item {q.get('id', ['1'])[0][:8]}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_unstable_timing_is_not_reported_as_sqli():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _JitterHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    sc = Scope(allow_cidrs=["127.0.0.0/8"], mode=5, max_rps=50,
               authorization=AuthorizationProfile(authorized_by="t", confirmed=True))

    async def go():
        client = ScopedClient(sc, timeout=10.0)
        ctx = ScanContext(scan_id="jitter", target=base, scope=sc, client=client,
                          options={"sqli_sleep_seconds": 0.3, "sqli_timing_candidates": 4})
        try:
            await sqli.run(ctx, [{"url": base + "/x?id=1", "method": "GET", "params": ["id"]}], limit=5)
        finally:
            await client.aclose()
        return ctx

    try:
        ctx = asyncio.run(go())
    finally:
        srv.shutdown()
        srv.server_close()
    assert ctx.store.all() == []
    run = {r.test_id: r for r in ctx.runs}["WEB-SQLI-001"]
    assert run.status == "inconclusive" and run.outcome == "INCONCLUSIVE"


def test_control_with_error_signature_suppresses_error_finding():
    """A server that returns SQL-looking errors for benign controls is not flagged."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"<html><body>SQLSTATE[99999] database is busy</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    sc = lab_scope()

    async def go():
        client = ScopedClient(sc, timeout=10.0)
        ctx = ScanContext(scan_id="ctl", target=base, scope=sc, client=client,
                          options={"sqli_sleep_seconds": 0.2, "sqli_timing_candidates": 0})
        try:
            await sqli.run(ctx, [{"url": base + "/item?id=1", "method": "GET", "params": ["id"]}], limit=5)
        finally:
            await client.aclose()
        return ctx

    try:
        ctx = asyncio.run(go())
    finally:
        srv.shutdown()
        srv.server_close()
    assert ctx.store.all() == []
