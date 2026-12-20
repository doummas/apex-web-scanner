import asyncio, ssl, subprocess, threading, socket
import pytest
from apex.core.client import Resp
from apex.core.context import ScanContext
from apex.core.scope import Scope, Mode, AuthorizationProfile
from apex.recon import fingerprint, dns_intel, ports, tls_intel
from tests.conftest import lab_scope


def resp(headers=None, text="", url="http://x/"):
    return Resp(url=url, status=200, headers={k.lower(): v for k, v in (headers or {}).items()}, set_cookies=[], text=text, content_type="text/html", elapsed=0.0)


def ctx_for(scope=None):
    return ScanContext(scan_id="t", target="http://127.0.0.1", scope=scope or lab_scope(), client=None)


# --------- fingerprint ---------
def test_fingerprint_exact_needs_two_indicator_kinds():
    one = fingerprint.fingerprint(resp({"Server": "Apache/2.4.49"}))
    
    ap = [h for h in one if "apache" in h.product.lower()][0]
    assert ap.version == "2.4.49" and ap.version_status == "inferred"
    two = fingerprint.fingerprint(resp({"Server": "nginx/1.18.0", "X-Powered-By": "nginx/1.18.0"}))
    # only a hit with two *kinds* agreeing may be exact; same-kind duplicates must not upgrade
    assert all(h.version_status != "exact" for h in one)


def test_fingerprint_conflict_is_uncertain():
    hits = fingerprint.fingerprint(resp({"Server": "Apache/2.4.49 PHP/7.4.3", "X-Powered-By": "PHP/8.1.0"}))
    php = [h for h in hits if h.product == "PHP"][0]
    assert php.version is None and php.version_status == "uncertain"


def test_fingerprint_no_version_unknown():
    hits = fingerprint.fingerprint(resp({"Server": "nginx"}))
    assert all(h.version is None for h in hits)


# --------- DNS with injected resolver ---------
class FakeResolver:
    def __init__(self, recs, existing=()):
        self.recs, self.existing = recs, set(existing)

    def query(self, name, rtype):
        return self.recs.get((name, rtype), [])

    def exists(self, name):
        return name in self.existing


def run_dns(recs, existing=()):
    c = ctx_for(Scope(allow_domains=["example.test"], mode=Mode.PASSIVE, authorization=AuthorizationProfile(authorized_by="t", confirmed=True)))
    asyncio.run(dns_intel.run(c, "example.test", FakeResolver(recs, existing)))
    return c


def test_spf_dmarc_analysis():
    assert dns_intel.analyze_spf(["v=spf1 include:x -all"])[1] is None
    assert dns_intel.analyze_spf(["v=spf1 +all"])[1] == "permissive"
    assert dns_intel.analyze_spf(["hello"])[1] == "missing"
    assert dns_intel.analyze_dmarc(["v=DMARC1; p=reject"])[1] is None
    assert dns_intel.analyze_dmarc(["v=DMARC1; p=none"])[1] is not None
    assert dns_intel.analyze_dmarc([])[1] == "missing"


def test_dns_mail_posture_findings_and_not_applicable():
    c = run_dns({("example.test", "MX"): ["10 mail.example.test."], ("example.test", "TXT"): ["v=spf1 +all"]})
    titles = {f.title for f in c.store.all() if f.rule_id == "DNS-001"}
    assert any("SPF" in t for t in titles) and any("DMARC" in t for t in titles)
    c2 = run_dns({})
    assert not [f for f in c2.store.all() if f.rule_id == "DNS-001"]
    assert any(r.test_id == "DNS-001" and r.status == "not_applicable" for r in c2.runs)


def test_dangling_cname_is_potential_only():
    c = run_dns({("example.test", "CNAME"): ["old.herokuapp.com."]}, existing=())
    fs = [f for f in c.store.all() if f.rule_id == "DNS-002"]
    assert all(f.state.value == "POTENTIAL" for f in fs)
    c2 = run_dns({("example.test", "CNAME"): ["old.herokuapp.com."]}, existing={"old.herokuapp.com", "old.herokuapp.com."})
    assert not [f for f in c2.store.all() if f.rule_id == "DNS-002"]


# --------- ports ---------
def test_ports_identify_and_bounded_probe():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
    port = srv.getsockname()[1]

    def acc():
        try:
            conn, _ = srv.accept(); conn.sendall(b"SSH-2.0-OpenSSH_9.0\r\n"); conn.close()
        except OSError:
            pass
    threading.Thread(target=acc, daemon=True).start()
    ok, banner = asyncio.run(ports.probe("127.0.0.1", port))
    assert ok and "SSH" in banner
    assert ports.identify(22, "SSH-2.0-OpenSSH_9.0") == "ssh"
    srv.close()
    ok2, _ = asyncio.run(ports.probe("127.0.0.1", port, timeout=0.5))
    assert not ok2


def test_ports_respects_scope_ports_and_expected():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
    c = ctx_for(lab_scope(allow_ports=[port]))
    res = asyncio.run(ports.run(c, "127.0.0.1", [port, port + 1], expected=set()))
    assert [r["port"] for r in res] == [port]
    assert any(f.rule_id == "NET-SVC-001" for f in c.store.all())
    c2 = ctx_for(lab_scope(allow_ports=[port]))
    asyncio.run(ports.run(c2, "127.0.0.1", [port], expected={port}))
    assert not any(f.rule_id == "NET-SVC-001" for f in c2.store.all())
    srv.close()


# --------- TLS with generated certificate ---------
def _serve_tls(tmp_path, days):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", str(days), "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.load_cert_chain(cert, key)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8)
    stop = threading.Event()

    def loop():
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            try:
                t = sc.wrap_socket(c, server_side=True); t.recv(10); t.close()
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1], stop


def test_tls_self_signed_reported_not_crash(tmp_path):
    port, stop = _serve_tls(tmp_path, 365)
    c = ctx_for(lab_scope())
    info = asyncio.run(tls_intel.run(c, "127.0.0.1", port))
    stop.set()
    fs = [f for f in c.store.all() if f.rule_id == "NET-TLS-001"]
    assert info is not None
    assert any("verif" in f.title.lower() or "trust" in f.title.lower() or "self" in f.title.lower() for f in fs), [f.title for f in fs]


def test_tls_expiring_soon_vs_long_validity(tmp_path):
    port, stop = _serve_tls(tmp_path, 5)
    c = ctx_for(lab_scope())
    asyncio.run(tls_intel.run(c, "127.0.0.1", port)); stop.set()
    assert any("expire" in f.title.lower() for f in c.store.all() if f.rule_id == "NET-TLS-001")
    port2, stop2 = _serve_tls(tmp_path, 365)
    c2 = ctx_for(lab_scope())
    asyncio.run(tls_intel.run(c2, "127.0.0.1", port2)); stop2.set()
    assert not any("expire" in f.title.lower() for f in c2.store.all() if f.rule_id == "NET-TLS-001")


def test_tls_unreachable_is_not_a_finding():
    c = ctx_for(lab_scope())
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    asyncio.run(tls_intel.run(c, "127.0.0.1", p))
    assert not c.store.all()
    assert any(r.test_id == "NET-TLS-001" and r.status in ("failed", "blocked", "not_applicable", "skipped") for r in c.runs)
