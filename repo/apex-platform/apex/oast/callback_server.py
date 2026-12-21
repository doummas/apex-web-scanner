"""Self-hosted loopback callback service: HTTP and UDP DNS.

The server binds to loopback only. It is suitable for local OAST validation
(SSRF, blind XXE, blind SQLi and similar). It is NOT a public DNS OAST service:
public DNS callbacks require delegated DNS records and reachable infrastructure.
"""
from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .event_store import OASTEventStore
from .models import Interaction


class _HTTPHandler(BaseHTTPRequestHandler):
    server_version = "APEXCallback/1.0"
    protocol_version = "HTTP/1.1"

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        token = parts[0] if parts else ""
        if token:
            self.server.store.record(Interaction(
                token=token, kind="http", remote=self.client_address[0],
                method=self.command, path=parsed.path, query=parsed.query,
                user_agent=self.headers.get("User-Agent", "")[:120]))
        body = b"ok"
        self.send_response(200 if token else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle

    def log_message(self, *args) -> None:       # do not log sensitive callback data
        pass


class LocalCallbackServer:
    """Loopback HTTP + DNS callback service backed by an OASTEventStore."""

    def __init__(self, store: OASTEventStore, *, host: str = "127.0.0.1",
                 dns_domain: str = "oast.apex.test") -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the local callback server must bind to a loopback address")
        self.store = store
        self.host = "127.0.0.1" if host == "localhost" else host
        self.dns_domain = dns_domain.strip(".").lower()
        self._httpd: ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._dns_sock: socket.socket | None = None
        self._dns_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.http_port = 0
        self.dns_port = 0
        self._started = False

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "LocalCallbackServer":
        if self._started:
            return self
        self._started = True
        self._stop.clear()
        httpd = ThreadingHTTPServer((self.host, 0), _HTTPHandler)
        httpd.daemon_threads = True
        httpd.store = self.store                # type: ignore[attr-defined]
        self._httpd = httpd
        self.http_port = httpd.server_address[1]
        self._http_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                             name="apex-oast-http", daemon=True)
        self._http_thread.start()
        self._start_dns()
        return self

    def _start_dns(self) -> None:
        try:
            import dns.message  # noqa: F401
            import dns.rrset   # noqa: F401
            import dns.rdatatype  # noqa: F401
        except Exception:
            return                               # dnspython missing: HTTP-only mode
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((self.host, 0))
        sock.settimeout(0.1)
        self._dns_sock = sock
        self.dns_port = sock.getsockname()[1]
        self._dns_thread = threading.Thread(target=self._dns_loop, name="apex-oast-dns", daemon=True)
        self._dns_thread.start()

    def _dns_loop(self) -> None:
        import dns.message
        import dns.rdatatype
        import dns.rrset
        while not self._stop.is_set() and self._dns_sock is not None:
            try:
                data, addr = self._dns_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                query = dns.message.from_wire(data)
            except Exception:
                continue
            if not query.question:
                continue
            question = query.question[0]
            qname = str(question.name).rstrip(".").lower()
            qtype = dns.rdatatype.to_text(question.rdtype)
            token = qname.split(".", 1)[0]
            self.store.record(Interaction(token=token, kind="dns", remote=addr[0],
                                          method=qtype, path=qname))
            try:
                response = dns.message.make_response(query)
                if qname.endswith(self.dns_domain):
                    if question.rdtype == dns.rdatatype.A:
                        response.answer.append(dns.rrset.from_text(question.name, 30, "IN", "A", self.host))
                    elif question.rdtype == dns.rdatatype.AAAA and ":" in self.host:
                        response.answer.append(dns.rrset.from_text(question.name, 30, "IN", "AAAA", self.host))
                    else:
                        response.set_rcode(dns.rcode.NOERROR)
                else:
                    response.set_rcode(dns.rcode.NXDOMAIN)
                self._dns_sock.sendto(response.to_wire(), addr)
            except Exception:
                continue

    def stop(self) -> None:
        self._stop.set()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=2.0)
            self._http_thread = None
        if self._dns_sock is not None:
            try:
                self._dns_sock.close()
            except Exception:
                pass
            self._dns_sock = None
        if self._dns_thread is not None:
            self._dns_thread.join(timeout=2.0)
            self._dns_thread = None
        self._started = False

    def __enter__(self) -> "LocalCallbackServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.http_port}"

    @property
    def dns_nameserver(self) -> str:
        return self.host

    def availability(self) -> dict:
        return {"deployment": "local-only", "http": bool(self.http_port),
                "dns": bool(self.dns_port), "public_dns_supported": False,
                "note": ("Local loopback callbacks only. Public DNS-based OAST requires "
                         "delegated DNS records and reachable infrastructure and is not provided here.")}
