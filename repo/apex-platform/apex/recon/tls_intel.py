"""TLS inspection using the stdlib ssl module."""
from __future__ import annotations
import asyncio, socket, ssl, time
from datetime import datetime, timezone
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..core.context import ScanContext


def _handshake(host: str, port: int, *, verify: bool, minv=None, maxv=None, timeout=6.0):
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if minv is not None:
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")   # allow legacy suites for the probe only
        except ssl.SSLError:
            pass
        ctx.minimum_version = minv
    if maxv is not None:
        ctx.maximum_version = maxv
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            return {"version": t.version(), "cipher": t.cipher(), "cert": t.getpeercert(binary_form=False), "der": t.getpeercert(binary_form=True)}


def _parse_not_after(s: str) -> float:
    return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp()


async def run(ctx: ScanContext, host: str, port: int = 443) -> dict | None:
    ctx.scope.check_host(host, port)
    loop = asyncio.get_running_loop()
    info: dict = {"host": host, "port": port}
    svc = ctx.graph.upsert("service", f"{host}:{port}/tls", source="tls", port=port, protocol="tls")
    if ctx.test_allowed("NET-TLS-001"):
        n = 0
        try:
            d = await loop.run_in_executor(None, lambda: _handshake(host, port, verify=True))
            info.update(version=d["version"], cipher=d["cipher"][0], verified=True)
            cert = d["cert"]
            na = _parse_not_after(cert["notAfter"])
            days = (na - time.time()) / 86400
            info["days_to_expiry"] = round(days, 1)
            ctx.graph.upsert("certificate", f"{host}:{port}:{cert.get('serialNumber','?')}", source="tls", parent=svc.id,
                             not_after=cert["notAfter"], subject=str(cert.get("subject")))
            if days < 0:
                pass  # verified handshake fails on expired, handled below
            elif days < 14:
                ctx.report(Finding(rule_id="NET-TLS-001", title="Certificate expires soon", asset=f"{host}:{port}", component="expiry", category="tls",
                                   observation=f"Certificate expires in {days:.0f} days",
                                   evidence=[Evidence(kind="tls", summary=f"notAfter={cert['notAfter']}", source=f"tls:{host}:{port}")],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.LOW))
                n += 1
        except ssl.SSLCertVerificationError as e:
            info["verified"] = False
            try:
                d = await loop.run_in_executor(None, lambda: _handshake(host, port, verify=False))
                info.update(version=d["version"], cipher=d["cipher"][0])
                from cryptography import x509
                nafter = x509.load_der_x509_certificate(d["der"]).not_valid_after_utc.timestamp()
                days = (nafter - time.time()) / 86400
                info["days_to_expiry"] = round(days, 1)
                if days < 14:
                    ctx.report(Finding(rule_id="NET-TLS-001", title="Certificate expired" if days < 0 else "Certificate expires soon", asset=f"{host}:{port}", component="expiry", category="tls",
                                       observation=f"Certificate validity ends in {days:.0f} days (read from the unverified certificate)",
                                       evidence=[Evidence(kind="tls", summary=f"notAfter epoch={nafter:.0f}", source=f"tls:{host}:{port}")],
                                       state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM if days < 0 else Severity.LOW))
                    n += 1
            except Exception:
                pass
            ctx.report(Finding(rule_id="NET-TLS-001", title="Certificate fails verification", asset=f"{host}:{port}", component="chain", category="tls",
                               observation=f"Certificate verification failed: {e.verify_message}",
                               evidence=[Evidence(kind="tls", summary="verification error", detail=str(e.verify_message), source=f"tls:{host}:{port}")],
                               state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM))
            n += 1
        except (ssl.SSLError, OSError) as e:
            ctx.mark("NET-TLS-001", "failed", f"{type(e).__name__}: {e}")
            return info
        ctx.mark("NET-TLS-001", "executed", "", n)
    if ctx.test_allowed("NET-TLS-002"):
        n = 0
        blocked = False
        for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
            try:
                d = await loop.run_in_executor(None, lambda v=ver: _handshake(host, port, verify=False, minv=v, maxv=v))
                ctx.report(Finding(rule_id="NET-TLS-002", title=f"{label} accepted", asset=f"{host}:{port}", component=label, category="tls",
                                   observation=f"Server completed a {label} handshake",
                                   evidence=[Evidence(kind="tls", summary=f"negotiated {d['version']}", source=f"tls:{host}:{port}")],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM))
                n += 1
            except ssl.SSLError as e:
                msg = str(e).lower()
                if "no protocols available" in msg or "no ciphers available" in msg or "no cipher can be selected" in msg:
                    blocked = True   # local OpenSSL can't offer it -> inconclusive, never "passed"
            except (ValueError, OSError):
                blocked = True
        if blocked and n == 0:
            ctx.mark("NET-TLS-002", "blocked", "local TLS library cannot offer legacy protocols; result inconclusive")
        else:
            ctx.mark("NET-TLS-002", "executed", "", n)
    return info
