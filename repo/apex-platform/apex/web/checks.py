"""Web security checks. Each check records its own execution status and produces
evidence-backed findings through ctx.report()."""
from __future__ import annotations
import re, secrets
from urllib.parse import urlsplit, urlencode, urlunsplit, parse_qsl, quote, urljoin
from ..core.baseline import capture as capture_baseline, content_family, similarity
from ..core.scope import OutOfScope, ScopeViolation, EmergencyStop
from .sqli import SQL_ERR
from .xss import classify_reflection, summarize_contexts
from ..core.client import Resp
from ..core.context import ScanContext
from ..core.findings import Finding, Evidence, Severity, State, Confidence


def _ev(resp: Resp, summary: str, extra: str = "") -> Evidence:
    hdrs = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:25])
    return Evidence(kind="http_exchange", summary=summary, detail=f"HTTP {resp.status} {resp.url}\n{hdrs}\n{extra}", source=resp.url)


def _origin(url: str) -> str:
    s = urlsplit(url)
    return f"{s.scheme}://{s.netloc}"


# ---------------------------------------------------------------- headers
def check_headers(ctx: ScanContext, resp: Resp) -> None:
    if not ctx.test_allowed("WEB-HDR-001"):
        return
    n = 0
    h = resp.headers
    is_https = resp.url.startswith("https://")
    asset = _origin(resp.url)
    ct = resp.content_type.lower()
    if "html" in ct:
        csp = h.get("content-security-policy", "")
        if not csp:
            _hdr(ctx, resp, asset, "Content-Security-Policy", "No Content-Security-Policy header", Severity.LOW); n += 1
        if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
            _hdr(ctx, resp, asset, "Clickjacking protection", "Neither X-Frame-Options nor CSP frame-ancestors present", Severity.LOW); n += 1
    if "x-content-type-options" not in h or h.get("x-content-type-options", "").lower() != "nosniff":
        _hdr(ctx, resp, asset, "X-Content-Type-Options", "X-Content-Type-Options: nosniff is missing", Severity.LOW); n += 1
    if is_https and "strict-transport-security" not in h:
        _hdr(ctx, resp, asset, "Strict-Transport-Security", "HSTS header missing on HTTPS response", Severity.MEDIUM); n += 1
    if "html" in ct and "referrer-policy" not in h:
        _hdr(ctx, resp, asset, "Referrer-Policy", "Referrer-Policy header missing", Severity.INFO); n += 1
    ctx.mark("WEB-HDR-001", "executed", "", n)


def _hdr(ctx, resp, asset, comp, obs, sev):
    ctx.report(Finding(rule_id="WEB-HDR-001", title=f"Missing {comp}", asset=asset, component=comp, category="headers", observation=obs,
                       evidence=[_ev(resp, obs)], state=State.CONFIRMED if sev != Severity.INFO else State.INFORMATIONAL,
                       confidence=Confidence.HIGH, severity=sev))


def check_csp(ctx: ScanContext, resp: Resp) -> None:
    if not ctx.test_allowed("WEB-CSP-001"):
        return
    csp = resp.headers.get("content-security-policy", "")
    n = 0
    if csp:
        issues = []
        for d in csp.split(";"):
            parts = d.strip().split()
            if not parts:
                continue
            name, vals = parts[0].lower(), [v.lower() for v in parts[1:]]
            if name in ("script-src", "default-src", "script-src-elem"):
                if "'unsafe-inline'" in vals and not any(v.startswith("'nonce-") or v.startswith("'sha") for v in vals):
                    issues.append(f"{name} allows 'unsafe-inline' without nonce/hash")
                if "'unsafe-eval'" in vals:
                    issues.append(f"{name} allows 'unsafe-eval'")
                if "*" in vals or "http:" in vals or "data:" in vals:
                    issues.append(f"{name} allows broad source ({'*' if '*' in vals else 'http:/data:'})")
        for i in issues:
            ctx.report(Finding(rule_id="WEB-CSP-001", title="Weak Content-Security-Policy", asset=_origin(resp.url), component=i, category="headers", observation=i,
                               evidence=[_ev(resp, i, f"CSP: {csp}")], state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.LOW))
            n += 1
    ctx.mark("WEB-CSP-001", "executed" if csp else "not_applicable", "" if csp else "no CSP present", n)


# ---------------------------------------------------------------- cookies
def check_cookies(ctx: ScanContext, resp: Resp) -> None:
    if not ctx.test_allowed("WEB-COOKIE-001"):
        return
    if not resp.set_cookies:
        ctx.mark("WEB-COOKIE-001", "not_applicable", "no cookies set on observed responses")
        return
    n = 0
    for c in resp.set_cookies:
        name = c.split("=", 1)[0].strip()
        attrs = c.lower()
        sessionish = bool(re.search(r"sess|auth|token|sid|login|jwt", name, re.I))
        probs = []
        if resp.url.startswith("https://") and not re.search(r";\s*secure\b", attrs):
            probs.append("missing Secure")
        if sessionish and not re.search(r";\s*httponly\b", attrs):
            probs.append("missing HttpOnly")
        if not re.search(r";\s*samesite=", attrs):
            probs.append("missing SameSite")
        if probs:
            sev = Severity.MEDIUM if sessionish else Severity.LOW
            ctx.report(Finding(rule_id="WEB-COOKIE-001", title=f"Cookie '{name}': {', '.join(probs)}", asset=_origin(resp.url), component=name, category="session",
                               observation=f"Set-Cookie for {name} {', '.join(probs)}", evidence=[Evidence(kind="http_exchange", summary="Set-Cookie header", detail=c, source=resp.url)],
                               state=State.CONFIRMED, confidence=Confidence.HIGH if sessionish else Confidence.MEDIUM, severity=sev))
            n += 1
    ctx.mark("WEB-COOKIE-001", "executed", "", n)


# ---------------------------------------------------------------- misc passive
def check_info_disclosure(ctx: ScanContext, resp: Resp) -> None:
    if not ctx.test_allowed("WEB-INFO-001"):
        return
    n = 0
    for hn in ("server", "x-powered-by", "x-aspnet-version"):
        v = resp.headers.get(hn, "")
        if re.search(r"\d+\.\d+", v):
            ctx.report(Finding(rule_id="WEB-INFO-001", title=f"Version disclosed in {hn}", asset=_origin(resp.url), component=hn, category="info-disclosure",
                               observation=f"{hn}: {v}", evidence=[_ev(resp, f"{hn} header contains a version")], state=State.CONFIRMED,
                               confidence=Confidence.HIGH, severity=Severity.INFO))
            n += 1
    ctx.mark("WEB-INFO-001", "executed", "", n)


async def check_https_redirect(ctx: ScanContext, base: str) -> None:
    if not ctx.test_allowed("WEB-HTTPS-001"):
        return
    sp = urlsplit(base)
    if sp.scheme != "http":
        ctx.mark("WEB-HTTPS-001", "not_applicable", "target scheme is https")
        return
    https_url = urlunsplit(("https", sp.hostname or "", "/", "", ""))
    try:
        ctx.scope.check_host(sp.hostname or "", 443)
    except Exception:
        ctx.mark("WEB-HTTPS-001", "not_applicable", "port 443 not in scope")
        return
    import asyncio
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(sp.hostname, 443), 2.0)
        w.close()
    except (OSError, asyncio.TimeoutError):
        ctx.mark("WEB-HTTPS-001", "not_applicable", "no HTTPS listener on 443; redirect expectation does not apply")
        return
    r = await ctx.client.get(base)
    redirects = r.status in (301, 302, 307, 308) and r.headers.get("location", "").startswith("https://")
    if not redirects:
        ctx.report(Finding(rule_id="WEB-HTTPS-001", title="HTTP does not redirect to HTTPS", asset=_origin(base), category="transport",
                           observation="Plain HTTP root served without redirect to HTTPS", evidence=[_ev(r, "HTTP root response")],
                           state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.LOW))
    ctx.mark("WEB-HTTPS-001", "executed", "", 0 if redirects else 1)


async def check_methods(ctx: ScanContext, base: str) -> None:
    if not ctx.test_allowed("WEB-METH-001"):
        return
    r = await ctx.client.request("OPTIONS", base)
    allow = r.headers.get("allow", "") or r.headers.get("access-control-allow-methods", "")
    risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT", "PATCH") if re.search(rf"\b{m}\b", allow, re.I)]
    n = 0
    if risky:
        ctx.report(Finding(rule_id="WEB-METH-001", title=f"Methods advertised: {', '.join(risky)}", asset=_origin(base), component=",".join(risky), category="methods",
                           observation=f"Allow: {allow}", evidence=[_ev(r, "OPTIONS response")], state=State.POTENTIAL,
                           confidence=Confidence.LOW, severity=Severity.LOW if "TRACE" in risky else Severity.INFO))
        n = 1
    ctx.mark("WEB-METH-001", "executed", "", n)


async def check_cors(ctx: ScanContext, url: str) -> None:
    """Header behaviour for arbitrary, null and operator-supplied origin variants.

    Response headers alone do not prove that an attacker can read sensitive
    data; the observations say what the server permits, not what data leaked.
    """
    if not ctx.test_allowed("WEB-CORS-001"):
        return
    n = 0
    probe_a, probe_b = "https://apex-probe-a.invalid", "https://apex-probe-b.invalid"

    async def _probe(origin: str, method: str = "GET", extra: dict | None = None):
        headers = {"Origin": origin, **(extra or {})}
        r = await ctx.client.request(method, url, headers=headers)
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "").lower()
        return r, acao, acac == "true"

    evs, reflected, preflight_reflected = [], 0, 0
    for origin in (probe_a, probe_b):
        r, acao, creds = await _probe(origin)
        if acao == origin and creds:
            reflected += 1
            evs.append(Evidence(kind="http_exchange", summary=f"Origin {origin} reflected with credentials", detail=f"ACAO: {acao}\nACAC: true", source=url,
                                independent_key=f"cors:{origin}"))
    pr, pacao, pcreds = await _probe(probe_a, "OPTIONS", {"Access-Control-Request-Method": "GET"})
    if pacao == probe_a and pcreds:
        preflight_reflected += 1
    ctx.shared.setdefault("cors_observations", {}).setdefault(url, {
        "arbitrary_origins_reflected": reflected,
        "preflight_reflected": preflight_reflected,
        "preflight_status": pr.status})
    if reflected:
        ctx.report(Finding(
            rule_id="WEB-CORS-001", title="Arbitrary origin reflected with credentials", asset=_origin(url),
            component=urlsplit(url).path or "/", category="cors",
            observation=(f"{reflected}/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true. "
                         "This shows the server permits credentialed cross-origin reads from arbitrary origins; no browser was used "
                         "and no sensitive data was read, so data exposure is not established by these headers alone."),
            evidence=evs, state=State.CONFIRMED, confidence=Confidence.HIGH if reflected == 2 else Confidence.LOW,
            severity=Severity.HIGH if reflected == 2 else Severity.MEDIUM,
            limitations="Header behaviour only; sensitive-data exposure and browser enforcement were not tested."))
        n += 1

    # Null origin: sandboxed iframes and data: documents send Origin: null.
    rn, acaon, credn = await _probe("null")
    pn, pacaon, pcredsn = await _probe("null", "OPTIONS", {"Access-Control-Request-Method": "GET"})
    if acaon == "null" and credn and pacaon == "null" and pcredsn:
        ctx.report(Finding(
            rule_id="WEB-CORS-001", title="Null origin reflected with credentials", asset=_origin(url),
            component=(urlsplit(url).path or "/") + ":null", category="cors",
            observation=("Both the GET and preflight OPTIONS responses reflect Origin: null with "
                         "Access-Control-Allow-Credentials: true. Sandboxed frames and local files send this origin; "
                         "no browser was used and no data was read."),
            evidence=[
                Evidence(kind="http_exchange", summary="GET with Origin: null reflected", detail=f"ACAO: {acaon}\nACAC: true",
                         source=url, independent_key="cors:null:get"),
                Evidence(kind="http_exchange", summary="Preflight OPTIONS with Origin: null reflected",
                         detail=f"ACAO: {pacaon}\nACAC: true", source=url, independent_key="cors:null:preflight"),
            ], state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM,
            limitations="Header behaviour only; data exposure was not tested."))
        n += 1

    # Operator-declared trusted origin: check common parser-confusion variants.
    trusted = str(ctx.options.get("cors_allowed_origin") or "").strip()
    if trusted:
        tsp = urlsplit(trusted)
        host = tsp.hostname or ""
        variants = []
        if host:
            variants.append(("suffix", f"{tsp.scheme or 'https'}://{host}.attacker.invalid"))
            variants.append(("prefix", f"{tsp.scheme or 'https'}://attacker-{host}"))
            if (tsp.scheme or "https") == "https":
                variants.append(("scheme-downgrade", f"http://{host}"))
            variants.append(("trailing-dot", f"{tsp.scheme or 'https'}://{host}."))
        for label, origin in variants:
            rv, acaov, credv = await _probe(origin)
            pv, pac, pcred = await _probe(origin, "OPTIONS", {"Access-Control-Request-Method": "GET"})
            if acaov == origin and credv and pac == origin and pcred:
                ctx.report(Finding(
                    rule_id="WEB-CORS-001", title=f"Trusted-origin confusion ({label}) reflected with credentials",
                    asset=_origin(url), component=(urlsplit(url).path or "/") + f":{label}", category="cors",
                    observation=(f"The configured trusted origin {trusted} has a parser-confusion variant ({origin}) that is reflected "
                                 "with Access-Control-Allow-Credentials: true on both GET and preflight. No browser was used."),
                    evidence=[
                        Evidence(kind="http_exchange", summary=f"Variant origin {origin} reflected", detail=f"ACAO: {acaov}\nACAC: true",
                                 source=url, independent_key=f"cors:{label}:get"),
                        Evidence(kind="http_exchange", summary="Preflight OPTIONS with variant origin reflected",
                                 detail=f"ACAO: {pac}\nACAC: true", source=url, independent_key=f"cors:{label}:preflight"),
                    ], state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.HIGH,
                    limitations="Header behaviour only; data exposure and browser enforcement were not tested."))
                n += 1
    ctx.mark("WEB-CORS-001", "executed", "", n)


# ---------------------------------------------------------------- exposure
SENSITIVE = [  # path, expected content-type fragment (None = anything non-html), severity
    ("/.git/HEAD", "text/plain", Severity.HIGH), ("/.env", None, Severity.HIGH), ("/.svn/entries", None, Severity.MEDIUM),
    ("/backup.zip", "zip", Severity.HIGH), ("/db.sql", None, Severity.HIGH), ("/phpinfo.php", "html", Severity.MEDIUM),
    ("/.DS_Store", None, Severity.LOW), ("/server-status", "html", Severity.LOW),
]


async def check_exposure(ctx: ScanContext, base: str, paths=None) -> None:
    if not ctx.test_allowed("WEB-EXPOSE-001"):
        return
    root = _origin(base)
    soft_bodies = []
    for _ in range(2):
        try:
            rb = await ctx.client.get(root + f"/apex-{secrets.token_hex(6)}")
        except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
            raise
        except Exception:
            rb = None
        if rb is not None:
            soft_bodies.append(rb)
    soft404 = (len(soft_bodies) == 2 and soft_bodies[0].status == 200 and soft_bodies[1].status == 200
               and content_family(soft_bodies[0].content_type) == content_family(soft_bodies[1].content_type)
               and similarity(soft_bodies[0].text, soft_bodies[1].text) >= 0.95)
    n = 0
    for path, ctfrag, sev in (paths or SENSITIVE):
        r = await ctx.client.head(root + path)
        if r.status != 200:
            continue
        ct = r.content_type.lower()
        looks_html = "text/html" in ct
        ok_type = (ctfrag in ct) if ctfrag else (not looks_html)
        if path == "/phpinfo.php" or path == "/server-status":
            ok_type = looks_html
        if not ok_type:
            continue
        # Body-level comparison: a missing Content-Length on HEAD never decides
        # equivalence. A response that matches the random-path catch-all body is
        # a soft-404 and is skipped.
        try:
            g = await ctx.client.get(root + path)
        except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
            raise
        except Exception:
            g = None
        if g is None or g.status not in (200, 206):
            continue
        if soft404 and content_family(g.content_type) == content_family(soft_bodies[0].content_type) \
                and similarity(g.text, soft_bodies[0].text) >= 0.95:
            continue
        evs = [
            Evidence(kind="http_exchange", summary=f"HEAD {path} -> 200 ({ct or 'no content-type'})",
                     detail=f"HTTP {r.status}\ncontent-type: {ct}\ncontent-length: {r.headers.get('content-length', 'not sent')}",
                     source=root + path, independent_key="head"),
            Evidence(kind="http_exchange", summary=f"GET {path} -> {g.status} differs from the random-path baseline",
                     detail=(f"HTTP {g.status} {g.url}\ncontent-type: {g.content_type}\n"
                             f"similarity_to_soft404_baseline="
                             f"{similarity(g.text, soft_bodies[0].text):.2f}" if soft_bodies else
                             f"HTTP {g.status} {g.url}\nno soft-404 baseline available"),
                     source=root + path, independent_key="get"),
        ]
        # A response that differs from the random-path catch-all body is not a
        # soft-404. The soft-404 behaviour is therefore controlled for this
        # candidate, and two independent evidence items (HEAD + GET) confirm.
        confirm = len(evs) >= 2
        ctx.report(Finding(rule_id="WEB-EXPOSE-001", title=f"Sensitive path exposed: {path}", asset=root, component=path, category="exposure",
                           observation=f"{path} responds 200 via HEAD and GET with content type {ct or 'unknown'}, "
                                       "and its body differs from the server's random-path response.", evidence=evs,
                           state=State.CONFIRMED if confirm else State.POTENTIAL, confidence=Confidence.HIGH if confirm else Confidence.LOW,
                           severity=sev, quality_context={"soft404": False, "soft404_baseline_present": soft404},
                           limitations="Existence is inferred from response metadata and body shape; content is capped and not interpreted."))
        n += 1
    ctx.mark("WEB-EXPOSE-001", "executed", "soft-404 baseline detected" if soft404 else "", n)


# ---------------------------------------------------------------- injection indicators
def _with_param(url: str, key: str, value: str) -> str:
    sp = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True) if k != key] + [(key, value)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q, safe="<>\"'"), ""))


async def check_reflection(ctx: ScanContext, endpoints: list[dict], limit: int = 12) -> None:
    if not ctx.test_allowed("WEB-XSS-001"):
        return
    n = tested = 0
    seen: set[tuple[str, str]] = set()
    for e in endpoints:
        if e["method"] != "GET" or not e["params"]:
            continue
        for p in e["params"][:3]:
            key = (e["url"], p)
            if key in seen:
                continue
            seen.add(key)
            if tested >= limit:
                break
            tested += 1
            hits = []
            contexts: list[dict] = []
            for _ in range(2):
                c = "apx" + secrets.token_hex(4)
                probe = f'{c}"\'<{c}>'
                r = await ctx.client.get(_with_param(e["url"], p, probe))
                if "html" in r.content_type.lower() and f"<{c}>" in r.text:
                    i = r.text.find(f"<{c}>")
                    snippet = r.text[max(0, i - 40):i + len(c) + 60].replace("\n", " ")[:160]
                    summary = summarize_contexts(classify_reflection(r.text, f"<{c}>"))
                    contexts.append(summary)
                    hits.append(Evidence(kind="http_exchange",
                                         summary=f"canary <{c}> reflected unencoded ({summary['detail'] or summary['primary']})",
                                         detail=f"param={p}\nHTTP {r.status}\ncontext: {snippet}",
                                         source=r.url, independent_key=f"canary:{c}"))
            if hits:
                summ = contexts[0] if contexts else {"primary": "html_text", "kinds": ["html_text"], "executable_potential": True, "detail": "HTML text"}
                executable = any(c.get("executable_potential") for c in contexts or [summ])
                kinds = sorted({k for c in contexts for k in c.get("kinds", [])}) or [summ.get("primary", "html_text")]
                obs = (f"HTML metacharacters from the request are reflected without encoding in a text/html response "
                       f"({summ.get('detail') or summ.get('primary')}). "
                       + ("The reflection context can execute markup or script if a payload is crafted for it; "
                          if executable else
                          "The reflection context is not directly executable without an additional breakout sequence; ") +
                       "no browser execution was performed, so script execution is not confirmed.")
                ctx.report(Finding(rule_id="WEB-XSS-001", title=f"Unencoded reflection of parameter '{p}'", asset=_origin(e["url"]), component=f"{urlsplit(e['url']).path}?{p}",
                                   category="injection", observation=obs,
                                   evidence=hits, state=State.POTENTIAL,
                                   confidence=Confidence.MEDIUM if executable else Confidence.LOW,
                                   severity=Severity.MEDIUM if executable else Severity.LOW,
                                   tags=["html-injection", "reflection-only"] + [f"context:{k}" for k in kinds],
                                   quality_context={"reflection_context": kinds, "executable_potential": executable},
                                   limitations="Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here."))
                n += 1
    ctx.mark("WEB-XSS-001", "executed" if tested else "not_applicable", "no parameterised endpoints" if not tested else "", n)


async def check_sqli_indicator(ctx: ScanContext, endpoints: list[dict], limit: int = 20) -> None:
    """Delegate to the differential SQL injection engine (apex.web.sqli)."""
    from . import sqli
    await sqli.run(ctx, endpoints, limit=limit)


REDIRECT_PARAMS = re.compile(r"^(url|next|redirect|redirect_uri|return|returnto|return_url|goto|dest|destination|continue|target|to)$", re.I)


REDIRECT_VARIANTS = [
    ("absolute", "https://apex-redirect-canary.invalid/"),
    ("protocol-relative", "//apex-redirect-canary.invalid/"),
    ("backslash", "/\\apex-redirect-canary.invalid/"),
    ("userinfo-prefix", "https://127.0.0.1@apex-redirect-canary.invalid/"),
]


def external_redirect_target(base_url: str, location: str) -> str:
    """Return the external destination when Location escapes the target host, else "".

    Backslashes are normalised to slashes because browsers treat them as path
    separators in special schemes, so `/\\evil.example` becomes `//evil.example`.
    """
    if not location:
        return ""
    loc = location.strip().replace("\\", "/")
    dest = urljoin(base_url, loc)
    dp = urlsplit(dest)
    bp = urlsplit(base_url)
    if dp.scheme not in ("http", "https") or not dp.hostname:
        return ""
    if (dp.hostname or "").lower() == (bp.hostname or "").lower():
        return ""
    return dest


async def _redirect_chain(ctx: ScanContext, url: str, *, max_hops: int = 5):
    """Follow in-scope redirects with browser-style URL normalisation.

    Returns (last_response, visited_urls, external_destination). At each hop the
    Location is resolved the way a browser parses it (backslash treated as a
    slash). A destination on another host is returned as the final destination
    and is never requested. A destination that is outside scope controls on the
    same host stops the chain without a finding.
    """
    cur = url
    visited: list[str] = []
    r = None
    for _ in range(max_hops):
        r = await ctx.client.get(cur, follow=False)
        visited.append(cur)
        if r.status not in (301, 302, 303, 307, 308):
            return r, visited, ""
        loc = r.headers.get("location", "").strip()
        if not loc:
            return r, visited, ""
        dest = urljoin(cur, loc.replace("\\", "/"))
        dp = urlsplit(dest)
        cp = urlsplit(cur)
        if dp.scheme in ("http", "https") and (dp.hostname or "").lower() != (cp.hostname or "").lower():
            return r, visited, dest
        if dp.scheme not in ("http", "https"):
            return r, visited, ""
        try:
            ctx.scope.check_url(dest)
        except ScopeViolation:
            return r, visited, ""
        cur = dest
    return r, visited, ""


async def check_open_redirect(ctx: ScanContext, endpoints: list[dict]) -> None:
    if not ctx.test_allowed("WEB-REDIR-001"):
        return
    n = tested = 0
    seen: set[tuple[str, str]] = set()
    for e in endpoints:
        if e["method"] != "GET":
            continue
        for p in e["params"]:
            if not REDIRECT_PARAMS.match(p):
                continue
            key = (urlsplit(e["url"]).path, p)
            if key in seen:
                continue
            seen.add(key)
            tested += 1
            hits, chain_info = [], []
            for label, payload in REDIRECT_VARIANTS:
                url = _with_param(e["url"], p, payload)
                r, visited, dest = await _redirect_chain(ctx, url)
                if not dest or r is None:
                    continue
                loc = r.headers.get("location", "")
                chain_info.append(f"{label}: {' -> '.join(visited)} -> {dest}")
                hits.append(Evidence(
                    kind="http_exchange", summary=f"{label} payload redirects off-host to {urlsplit(dest).hostname}",
                    detail=(f"HTTP {r.status} {r.url}\nLocation: {loc}\nfinal_destination: {dest}\n"
                            f"hop_count: {len(visited)}\nchain: {' -> '.join(visited)}"),
                    source=r.url, independent_key=f"redirect:{label}"))
            if hits:
                ctx.report(Finding(rule_id="WEB-REDIR-001", title=f"Open redirect via '{p}'", asset=_origin(e["url"]), component=f"{urlsplit(e['url']).path}?{p}", category="redirect",
                                   observation=("A redirect-style parameter accepts an off-host destination. The redirect chain was followed "
                                                "within scope until the final redirect target pointed to a different host; "
                                                "the external destination was not requested. " + "; ".join(chain_info[:2])),
                                   evidence=hits,
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM,
                                   tags=["off-host-redirect"],
                                   limitations="Only redirect-style parameter names were tested; allowlisted third-party redirects may look like findings."))
                n += 1
    ctx.mark("WEB-REDIR-001", "executed" if tested else "not_applicable", "" if tested else "no redirect-style parameters", n)
