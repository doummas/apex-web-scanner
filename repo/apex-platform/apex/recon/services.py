"""Live, read-only service probes (Redis, MongoDB, Elasticsearch, UDP DNS/NTP, segmentation).
Every connection is preceded by scope.check_host(host, port). Probes send the minimum needed to classify
authentication state and never read, list or store data (Redis: PING only; Mongo: hello + a count-only
listDatabases whose names are discarded; ES: GET / and /_cluster/health)."""
from __future__ import annotations
import asyncio, json, socket, struct
from urllib.parse import urlsplit
from ..core.context import ScanContext
from ..core.findings import Evidence, Severity, State, Confidence
from ..core.scope import ScopeViolation
from ..web.active import _f

TIMEOUT = 4.0


def _host(ctx) -> str:
    return urlsplit(ctx.target).hostname or ctx.target


def _ports(ctx, key: str, default: int) -> list[int]:
    v = (ctx.options.get("service_ports") or {}).get(key)
    if v is None:
        return [default]
    return [int(x) for x in (v if isinstance(v, list) else [v])]


async def _tcp(host: str, port: int, payload: bytes, n: int = 4096) -> bytes | None:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        w.write(payload)
        await w.drain()
        return await asyncio.wait_for(r.read(n), TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        return b""
    finally:
        w.close()


# ------------------------------------------------------------------ Redis
async def check_redis(ctx: ScanContext) -> None:
    if not ctx.test_allowed("DB-REDIS-001"):
        return
    host, n, reached = _host(ctx), 0, False
    for port in _ports(ctx, "redis", 6379):
        ctx.scope.check_host(host, port)
        data = await _tcp(host, port, b"PING\r\n")
        if data is None:
            continue
        reached = True
        if data.startswith(b"+PONG"):
            ctx.report(_f("DB-REDIS-001", f"Redis on {host}:{port} answers PING without authentication", f"tcp://{host}:{port}", "redis", "exposure",
                          "An inline PING returned +PONG with no AUTH. Redis allows unauthenticated command execution in this state. APEX sent PING only (no INFO, CONFIG or key access).",
                          [Evidence(kind="network_probe", summary="PING -> +PONG", detail=f"tcp {host}:{port}", source=f"tcp://{host}:{port}")],
                          State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
            n += 1
        elif data.startswith(b"-NOAUTH") or data.startswith(b"-DENIED"):
            ctx.log.info("redis %s:%s requires auth or protected mode", host, port)
    ctx.mark("DB-REDIS-001", "executed" if reached else "not_applicable", "" if reached else "no Redis port reachable", n)


# ------------------------------------------------------------------ MongoDB
def _bson(doc: list) -> bytes:
    body = b""
    for k, v in doc:
        if isinstance(v, bool):
            body += b"\x08" + k.encode() + b"\0" + (b"\x01" if v else b"\0")
        elif isinstance(v, int):
            body += b"\x10" + k.encode() + b"\0" + struct.pack("<i", v)
        else:
            s = str(v).encode() + b"\0"
            body += b"\x02" + k.encode() + b"\0" + struct.pack("<i", len(s)) + s
    return struct.pack("<i", len(body) + 5) + body + b"\0"


def _bson_scalars(b: bytes) -> dict:
    out, i = {}, 4
    try:
        while i < len(b) - 1:
            t = b[i]; i += 1
            j = b.index(b"\0", i); k = b[i:j].decode(); i = j + 1
            if t == 0x01: out[k] = struct.unpack_from("<d", b, i)[0]; i += 8
            elif t == 0x02:
                ln = struct.unpack_from("<i", b, i)[0]; out[k] = b[i + 4:i + 4 + ln - 1].decode(errors="replace"); i += 4 + ln
            elif t in (0x03, 0x04):
                ln = struct.unpack_from("<i", b, i)[0]; out[k] = ("doc", ln); i += ln
            elif t == 0x08: out[k] = bool(b[i]); i += 1
            elif t == 0x10: out[k] = struct.unpack_from("<i", b, i)[0]; i += 4
            elif t == 0x12: out[k] = struct.unpack_from("<q", b, i)[0]; i += 8
            else: break
    except (ValueError, struct.error):
        pass
    return out


def _op_msg(doc: bytes, rid: int) -> bytes:
    payload = struct.pack("<I", 0) + b"\0" + doc
    return struct.pack("<iiii", 16 + len(payload), rid, 0, 2013) + payload


def parse_mongo_reply(data: bytes) -> dict:
    if len(data) < 21:
        return {}
    return _bson_scalars(data[21:])


async def check_mongo(ctx: ScanContext) -> None:
    if not ctx.test_allowed("DB-MONGO-001"):
        return
    host, n, reached = _host(ctx), 0, False
    for port in _ports(ctx, "mongo", 27017):
        ctx.scope.check_host(host, port)
        hello = await _tcp(host, port, _op_msg(_bson([("hello", 1), ("$db", "admin")]), 1))
        if not hello:
            continue
        h = parse_mongo_reply(hello)
        if "ok" not in h:
            continue
        reached = True
        ld = await _tcp(host, port, _op_msg(_bson([("listDatabases", 1), ("nameOnly", True), ("$db", "admin")]), 2), 65536)
        r = parse_mongo_reply(ld or b"")
        if r.get("ok") == 1.0 and "databases" in r:
            ctx.report(_f("DB-MONGO-001", f"MongoDB on {host}:{port} serves listDatabases without authentication", f"tcp://{host}:{port}", "mongodb", "exposure",
                          "A nameOnly listDatabases command succeeded with no credentials, so authorization is not enforced. Database names were discarded and no collection was read.",
                          [Evidence(kind="network_probe", summary="hello ok; listDatabases(nameOnly) ok=1", detail=f"tcp {host}:{port}", source=f"tcp://{host}:{port}")],
                          State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
            n += 1
        elif r.get("code") == 13:
            ctx.log.info("mongo %s:%s requires authentication", host, port)
    ctx.mark("DB-MONGO-001", "executed" if reached else "not_applicable", "" if reached else "no MongoDB port answered a hello", n)


# ------------------------------------------------------------------ Elasticsearch
async def check_es(ctx: ScanContext) -> None:
    if not ctx.test_allowed("DB-ES-001"):
        return
    host, n, reached = _host(ctx), 0, False
    for port in _ports(ctx, "elasticsearch", 9200):
        ctx.scope.check_host(host, port)
        base = f"http://{host}:{port}"
        try:
            r = await ctx.client.get(base + "/")
        except Exception:
            continue
        reached = True
        if r.status != 200 or "cluster_name" not in r.text:
            continue
        try:
            ch = await ctx.client.get(base + "/_cluster/health")
        except Exception:
            ch = None
        health = ch is not None and ch.status == 200 and "status" in ch.text
        ver = ""
        try:
            ver = json.loads(r.text).get("version", {}).get("number", "")
        except ValueError:
            pass
        ctx.report(_f("DB-ES-001", f"Elasticsearch on {host}:{port} answers without authentication", base, "elasticsearch", "exposure",
                      f"GET / returned the cluster banner (version {ver or 'unknown'})" + (" and /_cluster/health also answered" if health else "") + ". No index or document was requested.",
                      [Evidence(kind="http_exchange", summary="GET / -> 200 with cluster_name", detail=f"{base}/", source=base + "/", independent_key="es:root"),
                       *([Evidence(kind="http_exchange", summary="GET /_cluster/health -> 200", detail="", source=base + "/_cluster/health", independent_key="es:health")] if health else [])],
                      State.CONFIRMED if health else State.POTENTIAL, Confidence.HIGH if health else Confidence.MEDIUM, Severity.HIGH if health else Severity.MEDIUM))
        n += 1
    ctx.mark("DB-ES-001", "executed" if reached else "not_applicable", "" if reached else "no Elasticsearch HTTP port answered", n)


# ------------------------------------------------------------------ UDP
def _udp(host: str, port: int, payload: bytes) -> bytes | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.5)
    try:
        s.sendto(payload, (host, port))
        return s.recvfrom(2048)[0]
    except OSError:
        return None
    finally:
        s.close()


DNS_STATUS = struct.pack(">HHHHHH", 0xA9E1, 0x1000, 0, 0, 0, 0)       # opcode 2 (STATUS), no questions
NTP_REQ = b"\x1b" + b"\0" * 47                                         # client mode 3


async def check_udp(ctx: ScanContext) -> None:
    if not ctx.test_allowed("NET-UDP-001"):
        return
    host = _host(ctx)
    ports = ctx.options.get("udp_ports") or {"dns": 53, "ntp": 123}
    loop, n = asyncio.get_running_loop(), 0
    for kind, port in ports.items():
        port = int(port)
        ctx.scope.check_host(host, port)
        probe = DNS_STATUS if kind == "dns" else NTP_REQ
        resp = await loop.run_in_executor(None, _udp, host, port, probe)
        if resp is None:
            continue          # no answer: open|filtered, which a single datagram cannot distinguish
        ok = (kind == "dns" and len(resp) >= 12 and resp[:2] == DNS_STATUS[:2]) or (kind == "ntp" and len(resp) >= 48 and (resp[0] & 7) == 4)
        if ok:
            ctx.report(_f("NET-UDP-001", f"{kind.upper()} answers on UDP/{port}", f"udp://{host}:{port}", kind, "exposure",
                          f"A single protocol-correct {kind.upper()} {'status query' if kind == 'dns' else 'client request'} received a valid reply ({len(resp)} bytes). Reply size {'is' if len(resp) <= len(probe) * 2 else 'exceeds'} within twice the request size; no amplification test was performed. Silence on other UDP ports is reported as open|filtered only.",
                          [Evidence(kind="network_probe", summary=f"{kind.upper()} reply, {len(resp)} bytes", detail=f"udp {host}:{port}", source=f"udp://{host}:{port}")],
                          State.INFORMATIONAL, Confidence.HIGH, Severity.INFO))
            n += 1
    ctx.mark("NET-UDP-001", "executed", "", n)


# ------------------------------------------------------------------ segmentation
async def check_seg(ctx: ScanContext) -> None:
    if not ctx.test_allowed("NET-SEG-001"):
        return
    pairs = ctx.options.get("expected_blocked") or []
    if not pairs:
        ctx.mark("NET-SEG-001", "skipped", "needs options.expected_blocked [{host, port}] describing flows that should be blocked")
        return
    n, tested, skipped = 0, 0, []
    for p in pairs:
        host, port = p["host"], int(p["port"])
        try:
            ctx.scope.check_host(host, port)
        except Exception:
            skipped.append(f"{host}:{port}")
            ctx.log.warning("segmentation pair %s:%s outside scope, not tested", host, port)
            continue
        tested += 1
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
            w.close()
        except (OSError, asyncio.TimeoutError):
            continue
        ctx.report(_f("NET-SEG-001", f"Flow to {host}:{port} is reachable but was expected to be blocked", f"tcp://{host}:{port}", "segmentation", "network",
                      "A TCP handshake completed from the scanner vantage point to a pair the operator declared must be blocked. No data was sent. Result is valid only for this vantage point.",
                      [Evidence(kind="network_probe", summary="TCP connect succeeded", detail=f"{host}:{port}", source=f"tcp://{host}:{port}")],
                      State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
        n += 1
    if tested == 0:
        ctx.mark("NET-SEG-001", "blocked", "all supplied pairs were outside authorized scope: " + ", ".join(skipped))
    else:
        ctx.mark("NET-SEG-001", "executed", ("out of scope, not tested: " + ", ".join(skipped)) if skipped else "", n)


async def run(ctx: ScanContext) -> None:
    for fn, tid in ((check_redis, "DB-REDIS-001"), (check_mongo, "DB-MONGO-001"), (check_es, "DB-ES-001"), (check_udp, "NET-UDP-001"), (check_seg, "NET-SEG-001")):
        try:
            await fn(ctx)
        except ScopeViolation as e:           # a host/port outside the authorized scope: record, never connect, continue
            ctx.mark(tid, "blocked", str(e))
