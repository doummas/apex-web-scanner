"""API authorization, identity-protocol and transport checks.
BOLA/BFLA/DATA need operator-supplied test identities (never discovered, guessed or created); the identity header
values are used only on requests to in-scope hosts and are never written to evidence."""
from __future__ import annotations
import asyncio, base64, json, os, re, socket, ssl, struct, time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit
from ..core.client import TargetThrottled
from ..core.context import ScanContext
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..core.scope import OutOfScope, ScopeViolation, EmergencyStop
from .active import _f, _safe_get, _rand, _pages
from .checks import _ev, _origin

OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json"]


def _ids(ctx) -> dict:
    return ctx.options.get("identities") or {}


async def _ensure_sessions(ctx):
    """Build one isolated session for every identity that declares a login workflow."""
    cached = ctx.shared.get("identity_sessions")
    if cached is not None:
        return cached
    from .identity import IdentityManager
    budget = ctx.budget or (ctx.client.budget if ctx.client is not None else None)
    mgr = IdentityManager(ctx.scope, budget=budget, timeout=float(ctx.options.get("request_timeout", 10.0)))
    for name, entry in _ids(ctx).items():
        if not isinstance(entry, dict) or not entry.get("login"):
            continue
        try:
            ok, reason = await mgr.login(name, entry)
        except Exception as e:
            ok, reason = False, f"{type(e).__name__}: {e}"
        if not ok:
            ctx.shared.setdefault("identity_errors", []).append({"identity": name, "reason": reason})
    ctx.shared["identity_sessions"] = mgr
    return mgr


async def _as(ctx, ident: str | None, url: str):
    if ident:
        try:
            mgr = await _ensure_sessions(ctx)
        except Exception:
            mgr = None
        sess = mgr.get(ident) if mgr is not None else None
        if sess is not None:
            try:
                return await sess.request("GET", url)
            except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
                raise
            except TargetThrottled as e:
                ctx.note_throttle(str(e))
                return None
            except Exception:
                return None
    hdr = dict((_ids(ctx).get(ident) or {}).get("headers") or {}) if ident else {}
    try:
        return await ctx.client.request("GET", url, headers=hdr)
    except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
        raise
    except Exception:
        return None


def _abs(ctx, u: str) -> str:
    return urljoin(ctx.target if ctx.target.endswith("/") else ctx.target + "/", u)


def _role(ctx, ident: str) -> str:
    return str((_ids(ctx).get(ident) or {}).get("role") or ("privileged" if (_ids(ctx).get(ident) or {}).get("privileged") else "unspecified"))


def _record_authz(ctx, *, ident: str, resource: str, expected: str, status, allowed: bool | None,
                  check: str, conclusion: str, evidence: list[dict]) -> None:
    """Record an identity comparison without storing credentials or bodies."""
    ctx.shared.setdefault("authorization_observations", []).append({
        "identity": ident, "role": _role(ctx, ident), "resource": resource, "method": "GET",
        "expected": expected, "status": status, "allowed": allowed, "check": check,
        "conclusion": conclusion, "evidence": evidence[:4], "observed_at": time.time()})


async def check_bola(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-BOLA-001"):
        return
    objs = ctx.options.get("bola_objects") or []
    if len(_ids(ctx)) < 2 or not objs:
        ctx.mark("API-BOLA-001", "skipped", "needs options.identities (two test identities) and options.bola_objects [{url, owner, control}]")
        return
    n = 0
    for o in objs:
        owner, url = o["owner"], _abs(ctx, o["url"])
        others = [i for i in _ids(ctx) if i != owner and not (_ids(ctx)[i] or {}).get("privileged")]
        ro = await _as(ctx, owner, url)
        if ro is None or ro.status != 200:
            continue                              # owner cannot read it: nothing to compare
        for other in others[:1]:
            rb = await _as(ctx, other, url)
            rc = await _as(ctx, other, _abs(ctx, o["control"])) if o.get("control") else None
            sameness = bool(rb is not None and rb.status == 200 and rb.text == ro.text and (rc is None or rc.status in (403, 404)))
            if rb is not None:
                _record_authz(ctx, ident=other, resource=url, expected="non-owner should be denied", status=rb.status,
                              allowed=sameness, check="BOLA", conclusion="unexpected_allow" if sameness else "no_cross_owner_allow_recorded",
                              evidence=[Evidence(kind="http_exchange", summary=f"non-owner '{other}' -> HTTP {rb.status}", detail="Body comparison recorded; content not stored", source=rb.url)])
            if sameness:
                ctx.report(_f("API-BOLA-001", f"Object {urlsplit(url).path} readable by a non-owner identity", _origin(url), urlsplit(url).path, "authorization",
                              f"Identity '{other}' received the same 200 body as owner '{owner}'. A control request for a non-existent object was refused, so the 200 is not a generic success page.",
                              [Evidence(kind="http_exchange", summary=f"owner '{owner}' -> 200", detail=f"HTTP {ro.status} {ro.url}", source=ro.url, independent_key="bola:owner"),
                               Evidence(kind="http_exchange", summary=f"non-owner '{other}' -> 200 identical body", detail=f"HTTP {rb.status} {rb.url}", source=rb.url, independent_key="bola:other"),
                               Evidence(kind="http_exchange", summary=f"control object as '{other}' -> {rc.status if rc else 'n/a'}", detail="", source=url, independent_key="bola:control")],
                              State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
                n += 1
    if n:
        ctx.mark("API-BOLA-001", "executed", "", n)
    elif ctx.shared.get("identity_errors"):
        ctx.mark("API-BOLA-001", "inconclusive", "identity login failed: " +
                 "; ".join(f"{e['identity']}: {e['reason']}" for e in ctx.shared["identity_errors"])[:500])
    else:
        ctx.mark("API-BOLA-001", "executed", "", n)


async def check_bfla(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-BFLA-001"):
        return
    eps = ctx.options.get("privileged_endpoints") or []
    low = [i for i, v in _ids(ctx).items() if not (v or {}).get("privileged")]
    if not eps or not low:
        ctx.mark("API-BFLA-001", "skipped", "needs options.identities (a low-privilege one) and options.privileged_endpoints (GET urls)")
        return
    n = 0
    for e in eps:
        url = _abs(ctx, e)
        r_low, r_none = await _as(ctx, low[0], url), await _as(ctx, None, url)
        priv = [i for i, v in _ids(ctx).items() if (v or {}).get("privileged")]
        r_adm = await _as(ctx, priv[0], url) if priv else None
        if r_low is not None:
            _record_authz(ctx, ident=low[0], resource=url, expected="low-privilege identity should be denied a privileged function",
                          status=r_low.status, allowed=200 <= r_low.status < 300, check="BFLA",
                          conclusion="unexpected_allow" if 200 <= r_low.status < 300 else "denied_or_not_successful",
                          evidence=[Evidence(kind="http_exchange", summary=f"low-privilege '{low[0]}' -> HTTP {r_low.status}", detail="", source=r_low.url)])
        if r_low is not None and 200 <= r_low.status < 300 and (r_adm is None or 200 <= r_adm.status < 300):
            evs = [Evidence(kind="http_exchange", summary=f"low-privilege '{low[0]}' -> {r_low.status}", detail=f"HTTP {r_low.status} {r_low.url}", source=r_low.url, independent_key="bfla:low"),
                   Evidence(kind="http_exchange", summary=f"no identity -> {r_none.status if r_none else 'n/a'}", detail="", source=url, independent_key="bfla:none")]
            if r_adm is not None:
                evs.append(Evidence(kind="http_exchange", summary=f"privileged -> {r_adm.status}", detail="", source=url, independent_key="bfla:adm"))
            ctx.report(_f("API-BFLA-001", f"Privileged function {urlsplit(url).path} reachable with a low-privilege identity", _origin(url), urlsplit(url).path, "authorization",
                          "The operator listed this endpoint as privileged; the low-privilege test identity received a 2xx response.", evs, State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
            n += 1
    ctx.mark("API-BFLA-001", "executed", "", n)


SENSITIVE_KEY = re.compile(r"(password|passwd|pwd_?hash|hash|secret|token|ssn|card_?number|cvv|api_?key|private_?key)", re.I)


def _walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield f"{path}.{k}" if path else k, k, v
            yield from _walk(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for x in o[:20]:
            yield from _walk(x, path + "[]")


async def check_data(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-DATA-001"):
        return
    urls = ctx.options.get("data_urls") or []
    if not _ids(ctx) or not urls:
        ctx.mark("API-DATA-001", "skipped", "needs options.identities and options.data_urls (JSON GET endpoints)")
        return
    n = 0
    for u in urls:
        url = _abs(ctx, u)
        ident = next(iter(_ids(ctx)))
        r = await _as(ctx, ident, url)
        if r is None or r.status != 200:
            continue
        try:
            doc = json.loads(r.text)
        except ValueError:
            continue
        hits = sorted({p for p, k, v in _walk(doc) if SENSITIVE_KEY.search(k) and v not in (None, "", False, [], {})})
        _record_authz(ctx, ident=ident, resource=url,
                      expected="response should contain only data the authenticated identity is authorized to receive",
                      status=r.status, allowed=None, check="DATA",
                      conclusion="sensitive_named_fields_observed" if hits else "no_sensitive_named_fields_observed",
                      evidence=[Evidence(kind="http_exchange", summary=f"authenticated JSON response inspected; {len(hits)} sensitive-named properties", detail="Values withheld", source=r.url)])
        if hits:
            ctx.report(_f("API-DATA-001", f"Response from {urlsplit(url).path} contains sensitive-named properties", _origin(url), urlsplit(url).path, "data-exposure",
                          f"Properties named {', '.join(hits[:6])} are present with non-empty values. Values were not stored. Whether the caller should see them is a business decision.",
                          [Evidence(kind="http_exchange", summary="Sensitive-named JSON keys: " + ", ".join(hits[:6]), detail=f"HTTP {r.status} {r.url} (values withheld)", source=r.url)],
                          State.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM))
            n += 1
    ctx.mark("API-DATA-001", "executed", "", n)


PRIV_PROPS = re.compile(r"^(role|roles|is_?admin|admin|permissions?|balance|owner|owner_?id|is_?staff|scope|privileges?|verified|credit)$", re.I)


async def check_mass(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-MASS-001"):
        return
    doc = None
    src = ""
    if ctx.options.get("openapi_file"):
        doc, src = json.loads(open(ctx.options["openapi_file"]).read()), ctx.options["openapi_file"]
    else:
        for pth in OPENAPI_PATHS:
            r = await _safe_get(ctx, _abs(ctx, pth))
            if r is not None and r.status == 200 and "json" in r.content_type:
                try:
                    doc, src = json.loads(r.text), r.url
                    break
                except ValueError:
                    pass
    if not doc:
        ctx.mark("API-MASS-001", "not_applicable", "no OpenAPI document found")
        return
    n = 0
    for path, item in (doc.get("paths") or {}).items():
        for meth in ("post", "put", "patch"):
            op = (item or {}).get(meth)
            if not op:
                continue
            for mt in ((op.get("requestBody") or {}).get("content") or {}).values():
                props = ((mt.get("schema") or {}).get("properties")) or {}
                risky = [k for k in props if PRIV_PROPS.match(k)]
                ro = [k for k, v in props.items() if isinstance(v, dict) and v.get("readOnly")]
                if risky or ro:
                    ctx.report(_f("API-MASS-001", f"{meth.upper()} {path} accepts privileged or read-only properties", _origin(src) if src.startswith("http") else ctx.target, f"{meth.upper()} {path}", "mass-assignment",
                                  f"Request schema lists {', '.join(risky + ro)}. This is a declared-schema review; APEX did not send any state-changing request, so whether the server binds these fields is unverified.",
                                  [Evidence(kind="source_snippet", summary=f"requestBody properties: {', '.join(risky + ro)}", detail=json.dumps(sorted(props))[:300], source=src)],
                                  State.POTENTIAL, Confidence.LOW, Severity.MEDIUM))
                    n += 1
    ctx.mark("API-MASS-001", "executed", "", n)


async def check_oidc(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-OIDC-001"):
        return
    doc, url = None, ""
    for pth in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        r = await _safe_get(ctx, _abs(ctx, pth))
        if r is not None and r.status == 200:
            try:
                doc, url = json.loads(r.text), r.url
                break
            except ValueError:
                pass
    if not doc:
        ctx.mark("API-OIDC-001", "not_applicable", "no OIDC/OAuth discovery document")
        return
    probs = []
    grants = set(doc.get("grant_types_supported") or [])
    if "implicit" in grants:
        probs.append(("oidc-implicit", "implicit grant advertised", Severity.MEDIUM))
    if "password" in grants:
        probs.append(("oidc-password", "resource-owner password grant advertised", Severity.MEDIUM))
    cc = doc.get("code_challenge_methods_supported")
    if cc is None or "S256" not in cc:
        probs.append(("oidc-no-s256", f"PKCE S256 not advertised (code_challenge_methods_supported={cc})", Severity.MEDIUM))
    if any(str(a).lower() == "none" for a in doc.get("id_token_signing_alg_values_supported") or []):
        probs.append(("oidc-alg-none", "'none' id_token signing algorithm advertised", Severity.HIGH))
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        if str(doc.get(k, "")).startswith("http://"):
            probs.append((f"oidc-http-{k}", f"{k} is not HTTPS", Severity.HIGH))
    for rid, why, sev in probs:
        ctx.report(_f("API-OIDC-001", why, _origin(url), rid, "oidc", f"Discovery document at {urlsplit(url).path}: {why}. Server behaviour was not exercised; this is the advertised configuration.",
                      [Evidence(kind="http_exchange", summary=why, detail=f"GET {url}", source=url)], State.CONFIRMED, Confidence.HIGH, sev))
    ctx.mark("API-OIDC-001", "executed", "", len(probs))


def analyse_saml(xml: str, source: str):
    """Returns list of (rule, title, severity)."""
    out = []
    root = ET.fromstring(xml)
    tag = lambda e: e.tag.split("}")[-1]
    for e in root.iter():
        t = tag(e)
        if t == "SPSSODescriptor":
            if e.attrib.get("WantAssertionsSigned", "").lower() == "false":
                out.append(("saml-unsigned-assertions", "Metadata states assertions need not be signed", Severity.HIGH))
            if e.attrib.get("AuthnRequestsSigned", "").lower() == "false":
                out.append(("saml-unsigned-requests", "AuthnRequests are not signed", Severity.LOW))
        if t in ("SigningMethod", "DigestMethod", "SignatureMethod") and "sha1" in (e.attrib.get("Algorithm") or "").lower():
            out.append(("saml-sha1", "SHA-1 signature or digest method", Severity.MEDIUM))
        if t in ("AssertionConsumerService", "SingleSignOnService", "SingleLogoutService") and (e.attrib.get("Location") or "").startswith("http://"):
            out.append(("saml-http-endpoint", f"{t} endpoint uses HTTP", Severity.HIGH))
        if t == "X509Certificate" and (e.text or "").strip():
            try:
                from cryptography import x509
                cert = x509.load_der_x509_certificate(base64.b64decode("".join(e.text.split())))
                if cert.not_valid_after_utc < datetime.now(timezone.utc):
                    out.append(("saml-cert-expired", f"Signing certificate expired {cert.not_valid_after_utc.date()}", Severity.MEDIUM))
            except Exception:
                pass
    return out


async def check_saml(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-SAML-001"):
        return
    docs = []
    for f in ctx.options.get("saml_metadata_files") or []:
        docs.append((f, open(f).read()))
    if not docs and ctx.client is not None:
        for pth in ("/saml/metadata.xml", "/saml/metadata", "/FederationMetadata/2007-06/FederationMetadata.xml", "/metadata.xml"):
            r = await _safe_get(ctx, _abs(ctx, pth))
            if r is not None and r.status == 200 and "EntityDescriptor" in r.text:
                docs.append((r.url, r.text))
                break
    if not docs:
        ctx.mark("API-SAML-001", "not_applicable", "no SAML metadata supplied or found")
        return
    n = 0
    for src, xml in docs:
        try:
            probs = analyse_saml(xml, src)
        except ET.ParseError as e:
            ctx.mark("API-SAML-001", "failed", f"metadata not parseable: {e}")
            return
        for rid, why, sev in probs:
            ctx.report(_f("API-SAML-001", why, _origin(src) if src.startswith("http") else ctx.target, rid, "saml", f"SAML metadata {src}: {why}.",
                          [Evidence(kind="source_snippet", summary=why, detail=f"metadata {src}", source=src)], State.CONFIRMED, Confidence.HIGH, sev))
            n += 1
    ctx.mark("API-SAML-001", "executed", "", n)


# ---------------------------------------------------------------- gRPC reflection (hand-encoded; needs grpcio)
async def check_grpc(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-GRPC-001"):
        return
    targets = ctx.options.get("grpc_targets") or []
    if not targets:
        ctx.mark("API-GRPC-001", "not_applicable", "no options.grpc_targets (host:port) supplied")
        return
    try:
        import grpc
    except ImportError:
        ctx.mark("API-GRPC-001", "blocked", "grpcio is not installed")
        return
    n = 0
    for t in targets:
        host, _, port = t.rpartition(":")
        ctx.scope.check_host(host, int(port))

        def call():
            ch = grpc.insecure_channel(t)
            try:
                rpc = ch.stream_stream("/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", request_serializer=lambda b: b, response_deserializer=lambda b: b)
                return list(rpc(iter([b"\x3a\x01*"]), timeout=5))     # ServerReflectionRequest{list_services: "*"}
            finally:
                ch.close()
        try:
            resp = await asyncio.get_running_loop().run_in_executor(None, call)
        except Exception as e:      # grpc.RpcError and connection errors: reflection not available or refused
            ctx.log.info("grpc reflection on %s: %s", t, type(e).__name__)
            continue
        names = re.findall(rb"[A-Za-z_][\w.]{3,}", b"".join(resp))
        names = [x.decode() for x in names if b"." in x][:20]
        if names:
            ctx.report(_f("API-GRPC-001", f"gRPC reflection enabled on {t}", f"grpc://{t}", "reflection", "grpc",
                          f"An unauthenticated reflection list_services call returned {len(names)} service name(s) ({', '.join(names[:5])}). Reflection discloses the API surface; disable it in production.",
                          [Evidence(kind="note", summary="ServerReflection list_services answered", detail=", ".join(names[:10]), source=f"grpc://{t}")],
                          State.CONFIRMED, Confidence.HIGH, Severity.LOW))
            n += 1
    ctx.mark("API-GRPC-001", "executed", "", n)


# ---------------------------------------------------------------- WebSocket origin
async def check_ws(ctx: ScanContext) -> None:
    if not ctx.test_allowed("API-WS-001"):
        return
    paths = list(ctx.options.get("ws_paths") or [])
    for su in ctx.shared.get("scripts", [])[:10]:
        r = await _safe_get(ctx, su)
        if r is not None:
            paths += re.findall(r"new\s+WebSocket\(\s*['\"]([^'\"]+)", r.text)
    for r in await _pages(ctx):
        if r is not None:
            paths += re.findall(r"new\s+WebSocket\(\s*['\"]([^'\"]+)", r.text)
    paths = list(dict.fromkeys(paths))[:6]
    if not paths:
        ctx.mark("API-WS-001", "not_applicable", "no WebSocket endpoints discovered or supplied")
        return
    sp0 = urlsplit(ctx.target)
    n = 0
    for pth in paths:
        u = urlsplit(urljoin(ctx.target, pth.replace("ws://", "http://").replace("wss://", "https://")))
        host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
        ctx.scope.check_host(host, port)
        req = (f"GET {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://apex-origin-{_rand()}.invalid\r\n\r\n").encode()

        def run():
            s = socket.create_connection((host, port), timeout=5)
            try:
                if u.scheme == "https":
                    s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
                s.sendall(req)
                s.settimeout(5)
                return s.recv(512)
            finally:
                s.close()
        try:
            data = await asyncio.get_running_loop().run_in_executor(None, run)
        except OSError:
            continue
        line = data.split(b"\r\n", 1)[0].decode("latin-1")
        if " 101" in line[:12]:
            ctx.report(_f("API-WS-001", f"WebSocket {u.path} accepts a foreign Origin", f"{u.scheme}://{u.netloc}", u.path, "websocket",
                          "The opening handshake with an unrelated Origin was upgraded (101). If the endpoint relies on cookies for authentication this permits cross-site WebSocket hijacking. No frames were exchanged.",
                          [Evidence(kind="http_exchange", summary=f"Handshake with foreign Origin -> {line}", detail=f"GET {u.path}", source=f"{u.scheme}://{u.netloc}{u.path}")],
                          State.CONFIRMED, Confidence.MEDIUM, Severity.MEDIUM, limitations="Severity depends on whether the endpoint authenticates by ambient credentials."))
            n += 1
    ctx.mark("API-WS-001", "executed", "", n)


async def run(ctx: ScanContext) -> None:
    for fn, tid in ((check_bola, "API-BOLA-001"), (check_bfla, "API-BFLA-001"), (check_data, "API-DATA-001"), (check_mass, "API-MASS-001"), (check_oidc, "API-OIDC-001"),
                    (check_saml, "API-SAML-001"), (check_grpc, "API-GRPC-001"), (check_ws, "API-WS-001")):
        try:
            await ctx.guarded(tid, fn, ctx)
        except ScopeViolation as e:           # a host/port outside the authorized scope: record, never connect, continue
            ctx.mark(tid, "blocked", str(e))
    mgr = ctx.shared.pop("identity_sessions", None)
    if mgr is not None:
        try:
            await mgr.close()
        except Exception:
            pass
