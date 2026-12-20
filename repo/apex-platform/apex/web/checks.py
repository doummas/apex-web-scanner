"""Web security checks. Each check records its own execution status and produces
evidence-backed findings through ctx.report()."""
from __future__ import annotations
import re, secrets
from urllib.parse import urlsplit, urlencode, urlunsplit, parse_qsl, quote
from ..core.baseline import capture as capture_baseline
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
    if not ctx.test_allowed("WEB-CORS-001"):
        return
    evs, reflected = [], 0
    for origin in ("https://apex-probe-a.invalid", "https://apex-probe-b.invalid"):
        r = await ctx.client.get(url, headers={"Origin": origin})
        acao, acac = r.headers.get("access-control-allow-origin", ""), r.headers.get("access-control-allow-credentials", "").lower()
        if acao == origin and acac == "true":
            reflected += 1
            evs.append(Evidence(kind="http_exchange", summary=f"Origin {origin} reflected with credentials", detail=f"ACAO: {acao}\nACAC: {acac}", source=url,
                                independent_key=f"cors:{origin}"))
    n = 0
    if reflected:
        f = Finding(rule_id="WEB-CORS-001", title="Arbitrary origin reflected with credentials", asset=_origin(url), component=urlsplit(url).path or "/", category="cors",
                    observation=f"{reflected}/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true", evidence=evs,
                    state=State.CONFIRMED, confidence=Confidence.HIGH if reflected == 2 else Confidence.LOW, severity=Severity.HIGH if reflected == 2 else Severity.MEDIUM)
        ctx.report(f)
        n = 1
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
    # soft-404 baseline
    rnd = f"/apex-{secrets.token_hex(6)}"
    bl = await ctx.client.head(root + rnd)
    soft404 = bl.status == 200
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
        evs = [Evidence(kind="http_exchange", summary=f"HEAD {path} -> 200 ({ct or 'no content-type'}, length {r.headers.get('content-length', '?')})", detail=f"HTTP {r.status}\ncontent-type: {ct}",
                        source=root + path, independent_key="head")]
        if soft404 and (r.headers.get("content-length") == bl.headers.get("content-length") and ct == bl.content_type.lower()):
            continue  # indistinguishable from the server's catch-all
        # corroboration: a second, differently-shaped request (conditional Range probe)
        r2 = await ctx.client.get(root + path, headers={"Range": "bytes=0-0"})
        if r2.status in (200, 206):
            evs.append(Evidence(kind="http_exchange", summary=f"1-byte range request -> {r2.status}", detail=f"HTTP {r2.status} length-limited probe; body not retained", source=root + path, independent_key="range"))
        confirm = len(evs) >= 2 and not soft404
        ctx.report(Finding(rule_id="WEB-EXPOSE-001", title=f"Sensitive path exposed: {path}", asset=root, component=path, category="exposure",
                           observation=f"{path} responds 200 with non-error content type {ct or 'unknown'}", evidence=evs,
                           state=State.CONFIRMED if confirm else State.POTENTIAL, confidence=Confidence.HIGH if confirm else Confidence.LOW, severity=sev))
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
            for _ in range(2):
                c = "apx" + secrets.token_hex(4)
                probe = f'{c}"\'<{c}>'
                r = await ctx.client.get(_with_param(e["url"], p, probe))
                if "html" in r.content_type.lower() and f"<{c}>" in r.text:
                    i = r.text.find(f"<{c}>")
                    snippet = r.text[max(0, i - 40):i + len(c) + 60].replace("\n", " ")[:160]
                    hits.append(Evidence(kind="http_exchange", summary=f"canary <{c}> reflected unencoded", detail=f"param={p}\nHTTP {r.status}\ncontext: {snippet}",
                                         source=r.url, independent_key=f"canary:{c}"))
            if hits:
                ctx.report(Finding(rule_id="WEB-XSS-001", title=f"Unencoded reflection of parameter '{p}'", asset=_origin(e["url"]), component=f"{urlsplit(e['url']).path}?{p}",
                                   category="injection", observation=("HTML metacharacters from the request are reflected without encoding in a text/html response. "
                                                                      "This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed."),
                                   evidence=hits, state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.MEDIUM,
                                   tags=["html-injection", "reflection-only"],
                                   limitations="Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here."))
                n += 1
    ctx.mark("WEB-XSS-001", "executed" if tested else "not_applicable", "no parameterised endpoints" if not tested else "", n)


SQL_ERR = re.compile(r"(you have an error in your sql syntax|unclosed quotation mark|quoted string not properly terminated|sqlite3?\.(operational|programming)error|SQLSTATE\[|pg_query\(\)|ORA-\d{5}|unterminated quoted string|near \".*\": syntax error)", re.I)


async def check_sqli_indicator(ctx: ScanContext, endpoints: list[dict], limit: int = 10) -> None:
    if not ctx.test_allowed("WEB-SQLI-001"):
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
            base = await capture_baseline(ctx, e["url"], samples=2)
            if base is None:
                continue
            orig = dict(parse_qsl(urlsplit(e["url"]).query)).get(p, "") or "1"
            # Benign control changes the value without SQL metacharacters.  If
            # the same error signature appears there, the differential is not
            # specific to SQL syntax and is suppressed.
            ctl = await ctx.client.get(_with_param(e["url"], p, orig + "apexcontrol"))
            if SQL_ERR.search(ctl.text) or SQL_ERR.search(base.text):
                continue
            probes = []
            for _ in range(2):
                probes.append(await ctx.client.get(_with_param(e["url"], p, orig + "'")))
            matches = [SQL_ERR.search(r.text) for r in probes]
            if all(matches):
                mr = matches[0]
                evs = [
                    Evidence(kind="http_exchange", summary="Baseline response contains no SQL error signature",
                             detail=f"stable={base.stable} similarity={base.similarity:.2f}; HTTP {base.status}", source=e["url"],
                             independent_key="sqli:baseline"),
                    Evidence(kind="http_exchange", summary="Benign control value contains no SQL error signature",
                             detail=f"control value appended without SQL metacharacters; HTTP {ctl.status}", source=ctl.url,
                             independent_key="sqli:control"),
                ]
                for idx, r in enumerate(probes, 1):
                    evs.append(Evidence(kind="http_exchange", summary=f"error signature on repeated quote probe {idx}: {mr.group(0)[:60]}",
                                        detail=f"HTTP {r.status}; identical probe repeated to check reproducibility", source=r.url,
                                        independent_key="sqli:quote-probe"))
                ctx.report(Finding(rule_id="WEB-SQLI-001", title=f"SQL error message triggered via '{p}'", asset=_origin(e["url"]), component=f"{urlsplit(e['url']).path}?{p}", category="injection",
                                   observation=("A trailing single quote produced a database error signature on two repeated probes; the baseline and a benign control did not. "
                                                "This is an error-based injection signal, not proof that data can be extracted."),
                                   evidence=evs, state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.HIGH,
                                   tags=["error-based", "error-signature"],
                                   quality_context={"baseline_stable": base.stable, "control": "clean", "interference": base.interference},
                                   limitations=("Baseline responses were unstable between samples. " if not base.stable else "") +
                                               "Repeated identical probes are reproducibility checks, not independent evidence sources."))
                n += 1
    ctx.mark("WEB-SQLI-001", "executed" if tested else "not_applicable", "" if tested else "no parameterised endpoints", n)


REDIRECT_PARAMS = re.compile(r"^(url|next|redirect|redirect_uri|return|returnto|return_url|goto|dest|destination|continue|target|to)$", re.I)


async def check_open_redirect(ctx: ScanContext, endpoints: list[dict]) -> None:
    if not ctx.test_allowed("WEB-REDIR-001"):
        return
    n = tested = 0
    canary = "https://apex-redirect-canary.invalid/"
    for e in endpoints:
        for p in e["params"]:
            if not REDIRECT_PARAMS.match(p) or e["method"] != "GET":
                continue
            tested += 1
            r = await ctx.client.get(_with_param(e["url"], p, canary))
            if r.status in (301, 302, 303, 307, 308) and r.headers.get("location", "") == canary:
                ctx.report(Finding(rule_id="WEB-REDIR-001", title=f"Open redirect via '{p}'", asset=_origin(e["url"]), component=f"{urlsplit(e['url']).path}?{p}", category="redirect",
                                   observation="Server redirects to an arbitrary external URL supplied in the parameter",
                                   evidence=[Evidence(kind="http_exchange", summary=f"HTTP {r.status} Location echoes canary", detail=f"Location: {canary}", source=r.url)],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM))
                n += 1
    ctx.mark("WEB-REDIR-001", "executed" if tested else "not_applicable", "" if tested else "no redirect-style parameters", n)
