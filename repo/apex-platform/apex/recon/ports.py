"""Conservative TCP service inventory (connect scan of a short list, bounded)."""
from __future__ import annotations
import asyncio
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..core.context import ScanContext

DEFAULT_PORTS = [21, 22, 25, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200, 27017]
RISKY = {21: "FTP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 23: "Telnet"}


def identify(port: int, banner: str) -> str:
    b = banner.lower()
    if b.startswith("ssh-"):
        return "ssh"
    if b.startswith("220") and "ftp" in b:
        return "ftp"
    if b.startswith("220"):
        return "smtp"
    if b.startswith("http/"):
        return "http"
    return {80: "http", 443: "https", 8080: "http-alt", 8443: "https-alt"}.get(port, "unknown")


async def probe(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False, ""
    banner = ""
    try:
        banner = (await asyncio.wait_for(r.read(120), 0.6)).decode("latin-1", "replace").strip()
    except (asyncio.TimeoutError, OSError):
        pass
    w.close()
    try:
        await w.wait_closed()
    except Exception:
        pass
    return True, banner


async def run(ctx: ScanContext, host: str, ports: list[int] | None = None, expected: set[int] | None = None) -> list[dict]:
    ports = ports or DEFAULT_PORTS
    expected = expected or {80, 443}
    open_: list[dict] = []
    sem = asyncio.Semaphore(min(4, ctx.scope.max_concurrency))
    if not ctx.test_allowed("NET-SVC-001"):
        return open_

    async def one(p: int) -> None:
        try:
            ctx.scope.check_host(host, p)
        except Exception:
            return
        async with sem:
            ok, banner = await probe(host, p)
            await asyncio.sleep(1.0 / ctx.scope.max_rps)
        if ok:
            open_.append({"port": p, "banner": banner[:80], "service": identify(p, banner)})

    await asyncio.gather(*(one(p) for p in ports))
    n = 0
    hostasset = ctx.graph.upsert("domain" if not host.replace(".", "").isdigit() else "ip", host, source="ports")
    for o in sorted(open_, key=lambda x: x["port"]):
        s = ctx.graph.upsert("service", f"{host}:{o['port']}/tcp", source="ports", parent=hostasset.id, port=o["port"], service=o["service"], banner=o["banner"])
        if o["port"] not in expected:
            sev = Severity.MEDIUM if o["port"] in RISKY else Severity.INFO
            ctx.report(Finding(rule_id="NET-SVC-001", title=f"Unexpected open port {o['port']} ({RISKY.get(o['port'], o['service'])})", asset=host,
                               component=str(o["port"]), category="exposure", observation=f"TCP {o['port']} accepted a connection; service looks like {o['service']}",
                               evidence=[Evidence(kind="note", summary="TCP connect succeeded", detail=o["banner"], source=f"tcp:{host}:{o['port']}")],
                               state=State.INFORMATIONAL, confidence=Confidence.HIGH, severity=sev))
            n += 1
    ctx.mark("NET-SVC-001", "executed", "", n)
    return open_
