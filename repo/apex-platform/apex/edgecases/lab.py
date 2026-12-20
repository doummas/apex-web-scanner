"""Isolated synthetic laboratory for edge-case and concurrency probes.

The server binds to 127.0.0.1 only.  It stores nothing durable and uses
synthetic identifiers.  A clean mode exists so a probe can be checked against a
target that documents and enforces the same property.
"""
from __future__ import annotations
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.coupon = 0
        self.balance = 100
        self.cache: dict[str, str] = {}
        self.banner = "tenant-a"


class EdgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    kind = "edge-vuln"
    state = _State()

    def log_message(self, *a):
        pass

    def _send(self, status: int, body: str, ctype: str = "application/json") -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        vuln = self.kind == "edge-vuln"
        if u.path == "/admin":
            auth = self.headers.get("Authorization", "")
            if vuln:
                # Fail-open: a malformed or invalid bearer prefix is treated as
                # authenticated instead of denied.
                if auth.startswith("Bearer "):
                    return self._send(200, json.dumps({"area": "admin", "synthetic": True}))
                return self._send(401, json.dumps({"error": "authentication required"}))
            if auth == "Bearer synthetic-admin":
                return self._send(200, json.dumps({"area": "admin", "synthetic": True}))
            return self._send(401, json.dumps({"error": "authentication required"}))
        if u.path == "/cache/banner":
            tenant = q.get("tenant", "a")
            with self.state.lock:
                if vuln:
                    # Global cache key ignores the tenant parameter.
                    if "banner" not in self.state.cache:
                        self.state.cache["banner"] = f"banner-for-{tenant}"
                    val = self.state.cache["banner"]
                else:
                    val = self.state.banner if tenant == "a" else "banner-for-b"
            return self._send(200, json.dumps({"tenant": tenant, "banner": val}))
        if u.path == "/role":
            auth = self.headers.get("Authorization", "")
            if auth != "Bearer synthetic-user":
                return self._send(401, json.dumps({"error": "authentication required"}))
            role = q.get("role") if vuln else "user"
            return self._send(200, json.dumps({"role": role or "user", "synthetic": True}))
        if u.path == "/health":
            return self._send(200, json.dumps({"ok": True, "kind": self.kind}))
        return self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return self._send(400, json.dumps({"error": "invalid json"}))
        vuln = self.kind == "edge-vuln"
        if u.path == "/coupon/redeem":
            with self.state.lock:
                if not vuln and self.state.coupon >= 1:
                    return self._send(409, json.dumps({"redeemed": False, "reason": "already redeemed"}))
                self.state.coupon += 1
                count = self.state.coupon
            return self._send(200, json.dumps({"redeemed": True, "redemption_count": count}))
        if u.path == "/balance/withdraw":
            amount = int(data.get("amount", 0))
            if vuln:
                current = self.state.balance
                time.sleep(0.05)          # widen the check/use window deterministically
                if current >= amount:
                    self.state.balance = current - amount
                    return self._send(200, json.dumps({"ok": True, "balance": self.state.balance}))
                return self._send(409, json.dumps({"ok": False, "balance": self.state.balance}))
            with self.state.lock:
                if self.state.balance >= amount:
                    self.state.balance -= amount
                    return self._send(200, json.dumps({"ok": True, "balance": self.state.balance}))
                return self._send(409, json.dumps({"ok": False, "balance": self.state.balance}))
        if u.path == "/reset" and vuln:
            with self.state.lock:
                self.state.coupon = 0
                self.state.balance = 100
                self.state.cache.clear()
            return self._send(200, json.dumps({"reset": True}))
        return self._send(404, json.dumps({"error": "not found"}))


class EdgeLabServer:
    def __init__(self, kind: str = "edge-vuln", port: int = 0):
        self.kind = kind
        self.port = port
        self._srv = None
        self._thread = None

    def start(self) -> "EdgeLabServer":
        state = _State()
        handler = type("H", (EdgeHandler,), {"kind": self.kind, "state": state})
        self._srv = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self.thread = self._thread
        self._thread.start()
        return self

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()
