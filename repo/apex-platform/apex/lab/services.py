"""Fake Redis, MongoDB, Elasticsearch, DNS/NTP-UDP and gRPC-reflection servers for testing the live service probes.
They emulate only the handshake bytes the probes send; they are not databases."""
from __future__ import annotations
import socket, socketserver, struct, threading, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .. import __version__


def _bson_doc(items: list[tuple[str, object]]) -> bytes:
    body = b""
    for k, v in items:
        kb = k.encode() + b"\0"
        if isinstance(v, float):
            body += b"\x01" + kb + struct.pack("<d", v)
        elif isinstance(v, bool):
            body += b"\x08" + kb + (b"\x01" if v else b"\0")
        elif isinstance(v, int):
            body += b"\x10" + kb + struct.pack("<i", v)
        elif isinstance(v, list):
            inner = _bson_doc([(str(i), x) for i, x in enumerate(v)])
            body += b"\x04" + kb + inner
        else:
            s = str(v).encode() + b"\0"
            body += b"\x02" + kb + struct.pack("<i", len(s)) + s
    return struct.pack("<i", len(body) + 5) + body + b"\0"


class _Srv(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class FakeService:
    """kind: redis-open | redis-auth | mongo-open | mongo-auth | es-open | es-auth | udp | grpc-on | grpc-off"""

    def __init__(self, kind: str):
        self.kind, self.port, self._srv, self.thread = kind, 0, None, None
        self.received: list[bytes] = []

    def start(self) -> "FakeService":
        k, outer = self.kind, self
        if k.startswith("redis"):
            class H(socketserver.BaseRequestHandler):
                def handle(s):
                    d = s.request.recv(1024)
                    outer.received.append(d)
                    s.request.sendall(b"+PONG\r\n" if k == "redis-open" else b"-NOAUTH Authentication required.\r\n")
            self._srv = _Srv(("127.0.0.1", 0), H)
        elif k.startswith("mongo"):
            class H(socketserver.BaseRequestHandler):
                def handle(s):
                    while True:
                        d = s.request.recv(4096)
                        if not d:
                            return
                        outer.received.append(d)
                        rid = struct.unpack_from("<i", d, 4)[0]
                        cmd = d[21:]
                        if b"listDatabases" in cmd:
                            doc = _bson_doc([("databases", ["admin", "secretdb"]), ("ok", 1.0)]) if k == "mongo-open" else _bson_doc([("ok", 0.0), ("errmsg", "requires authentication"), ("code", 13)])
                        else:
                            doc = _bson_doc([("isWritablePrimary", True), ("maxWireVersion", 17), ("ok", 1.0)])
                        payload = struct.pack("<I", 0) + b"\0" + doc
                        s.request.sendall(struct.pack("<iiii", 16 + len(payload), 1, rid, 2013) + payload)
            self._srv = _Srv(("127.0.0.1", 0), H)
        elif k.startswith("es"):
            class H(BaseHTTPRequestHandler):
                def log_message(s, *a): pass
                def do_GET(s):
                    outer.received.append(s.path.encode())
                    if k == "es-auth":
                        s.send_response(401); s.send_header("Content-Length", "0"); s.end_headers(); return
                    body = json.dumps({"name": "n1", "cluster_name": "lab", "version": {"number": "7.10.2"}} if s.path == "/" else {"cluster_name": "lab", "status": "green"}).encode()
                    s.send_response(200); s.send_header("Content-Type", "application/json"); s.send_header("Content-Length", str(len(body))); s.end_headers(); s.wfile.write(body)
            self._srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        elif k == "udp":
            self._srv = socketserver.ThreadingUDPServer(("127.0.0.1", 0), self._udp_handler())
        elif k.startswith("grpc"):
            import grpc
            from concurrent import futures
            srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
            if k == "grpc-on":
                def refl(req_iter, ctx):
                    for _ in req_iter:
                        name = b"lab.v1.Secrets"
                        svc = b"\x0a" + bytes([len(name)]) + name
                        lst = b"\x0a" + bytes([len(svc)]) + svc
                        yield b"\x32" + bytes([len(lst)]) + lst         # field 6 list_services_response (shape only)
                h = grpc.method_handlers_generic_handler("grpc.reflection.v1alpha.ServerReflection", {"ServerReflectionInfo": grpc.stream_stream_rpc_method_handler(refl, request_deserializer=lambda b: b, response_serializer=lambda b: b)})
                srv.add_generic_rpc_handlers((h,))
            self.port = srv.add_insecure_port("127.0.0.1:0")
            srv.start()
            self._srv = srv
            return self
        else:
            raise ValueError(k)
        self.port = self._srv.server_address[1]
        self.thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self.thread.start()
        return self

    def _udp_handler(self):
        outer = self

        class U(socketserver.BaseRequestHandler):
            def handle(s):
                data, sock = s.request
                outer.received.append(data)
                if len(data) == 48 and data[0] == 0x1b:                 # NTP client request
                    sock.sendto(b"\x1c" + b"\0" * 47, s.client_address)
                elif len(data) >= 12:                                   # DNS: echo header with QR set
                    sock.sendto(data[:2] + b"\x90\x04" + data[4:12], s.client_address)
        return U

    def stop(self) -> None:
        if self.kind.startswith("grpc"):
            self._srv.stop(0)
        elif self._srv:
            self._srv.shutdown(); self._srv.server_close()
