"""Additional web checks. Every probe is bounded, uses harmless canaries and goes through the scoped client.
Nothing here attempts data extraction, file reads outside a differential on the target's own parameter,
command execution (outside LAB_ONLY), or external callbacks."""
from __future__ import annotations
import asyncio, base64, binascii, json, random, re, socket, string
from urllib.parse import urlsplit, urlunsplit, urlencode, parse_qsl, unquote
from ..core.baseline import capture as capture_baseline
from ..core.client import Resp, TargetThrottled
from ..core.context import ScanContext
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..core.scope import OutOfScope, ScopeViolation, EmergencyStop
from .checks import _ev, _origin, _with_param

LIMIT_PARAMS = 20


def _rand(n=6) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _get_eps(ctx: ScanContext) -> list[dict]:
    return [e for e in ctx.shared.get("endpoints", []) if e["method"] == "GET" and e["params"]]


def _probe_targets(eps: list[dict], limit=LIMIT_PARAMS):
    seen, out = set(), []
    for e in eps:
        path = urlsplit(e["url"]).path
        for p in e["params"]:
            if (path, p) in seen:
                continue
            seen.add((path, p))
            out.append((e, p))
    return out[:limit]


def _f(rule, title, asset, comp, cat, obs, ev, state, conf, sev, **kw) -> Finding:
    return Finding(rule_id=rule, title=title, asset=asset, component=comp, category=cat, observation=obs, evidence=ev, state=state, confidence=conf, severity=sev, **kw)


async def _safe_get(ctx, url, **kw):
    try:
        return await ctx.client.get(url, **kw)
    except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
        raise
    except TargetThrottled as e:
        ctx.note_throttle(str(e))
        return None
    except Exception:
        return None


# ---------------------------------------------------------------- error-signature differential (NoSQL, LDAP, XPath)
SIGS = {
    "WEB-NOSQL-001": re.compile(r"MongoServerError|MongoError|unknown (top level )?operator|BSONTypeError|CastError|Cannot apply \$|\$where is not allowed", re.I),
    "WEB-LDAP-001": re.compile(r"InvalidSearchFilter|javax\.naming|LDAPException|Bad search filter|ldap_search\(|Invalid DN syntax|unbalanced parenthes", re.I),
    "WEB-XPATH-001": re.compile(r"XPathException|XPath syntax error|XPathEvalError|SimpleXMLElement::xpath|lxml\.etree\.XPath|Invalid expression", re.I),
}
TITLES = {"WEB-NOSQL-001": "NoSQL operator error signature", "WEB-LDAP-001": "LDAP filter error signature", "WEB-XPATH-001": "XPath error signature"}


def _key_variant(url: str, key: str, newkey: str, value: str) -> str:
    sp = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True) if k != key] + [(newkey, value)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q, safe="<>\"'$[]()*"), ""))


async def check_error_differential(ctx: ScanContext, tid: str) -> None:
    if not ctx.test_allowed(tid):
        return
    targets = _probe_targets(_get_eps(ctx))
    n = 0
    for e, p in targets:
        base = await capture_baseline(ctx, e["url"], samples=2)
        if base is None or SIGS[tid].search(base.text):
            continue
        if tid == "WEB-NOSQL-001":
            url = _key_variant(e["url"], p, f"{p}[$apex]", "1")
        elif tid == "WEB-LDAP-001":
            url = _with_param(e["url"], p, "apex)")
        else:
            url = _with_param(e["url"], p, "'")
        r = await _safe_get(ctx, url)
        if r is not None and SIGS[tid].search(r.text):
            m = SIGS[tid].search(r.text)
            evs = [Evidence(kind="http_exchange", summary="Baseline response contains no error signature",
                            detail=f"stable={base.stable} similarity={base.similarity:.2f}; HTTP {base.status}", source=e["url"],
                            independent_key=f"{tid}:baseline"),
                   Evidence(kind="http_exchange", summary=f"Probe response contains '{m.group(0)[:60]}'",
                            detail=f"HTTP {r.status}; malformed probe", source=r.url, independent_key=f"{tid}:probe")]
            ctx.report(_f(tid, f"{TITLES[tid]} via '{p}'", _origin(e["url"]), f"{urlsplit(e['url']).path}?{p}", "injection",
                          f"A malformed probe produced an error signature ('{m.group(0)[:60]}') that the baseline response does not contain. "
                          "This is an error-signal differential; it does not establish query execution or data access.",
                          evs, State.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM, tags=["error-signature"],
                          quality_context={"baseline_stable": base.stable, "interference": base.interference},
                          limitations=("Baseline responses were unstable between samples. " if not base.stable else "") +
                                      "No injection-specific control or data-extraction test was performed."))
            n += 1
    ctx.mark(tid, "executed" if targets else "not_applicable", "" if targets else "no GET parameters discovered", n)


# ---------------------------------------------------------------- SSTI
SSTI_SYNTAX = ["{{%d*%d}}", "${%d*%d}", "<%%= %d*%d %%>", "#{%d*%d}"]


async def check_ssti(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-SSTI-001"):
        return
    targets = _probe_targets(_get_eps(ctx))
    n = 0
    for e, p in targets:
        base = await _safe_get(ctx, e["url"])
        if base is None:
            continue
        for syn in SSTI_SYNTAX:
            evs, ok = [], True
            for _ in range(2):
                a, b = random.randint(1100, 9000), random.randint(11, 97)
                payload = syn % (a, b)
                prod = str(a * b)
                r = await _safe_get(ctx, _with_param(e["url"], p, payload))
                if r is None or prod not in r.text or prod in base.text or payload in r.text:
                    ok = False
                    break
                evs.append(Evidence(kind="http_exchange", summary=f"Expression {payload} evaluated to {prod}", detail=f"HTTP {r.status} {r.url}", source=r.url, independent_key=f"ssti:{payload}"))
            if ok:
                ctx.report(_f("WEB-SSTI-001", f"Server-side template expression evaluated via '{p}'", _origin(e["url"]), f"{urlsplit(e['url']).path}?{p}", "injection",
                              f"Two different arithmetic expressions in {syn.split('%')[0]}...-syntax were computed by the server and the raw expressions are not echoed",
                              evs, State.CONFIRMED, Confidence.HIGH, Severity.HIGH))
                n += 1
                break
    ctx.mark("WEB-SSTI-001", "executed" if targets else "not_applicable", "" if targets else "no GET parameters discovered", n)


# ---------------------------------------------------------------- CRLF
async def check_crlf(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-CRLF-001"):
        return
    targets = _probe_targets(_get_eps(ctx), 30)
    n = 0
    for e, p in targets:
        tok = _rand()
        r = await _safe_get(ctx, _with_param(e["url"], p, f"/apex\r\nX-Apex-Crlf: {tok}"))
        if r is not None and r.headers.get("x-apex-crlf") == tok:
            ctx.report(_f("WEB-CRLF-001", f"CRLF injection into response headers via '{p}'", _origin(e["url"]), f"{urlsplit(e['url']).path}?{p}", "injection",
                          "An injected line break created a new response header carrying a random canary",
                          [Evidence(kind="http_exchange", summary="Response contains injected header X-Apex-Crlf with the canary", detail=f"HTTP {r.status} {r.url}\nx-apex-crlf: {tok}", source=r.url)],
                          State.CONFIRMED, Confidence.HIGH, Severity.MEDIUM))
            n += 1
    ctx.mark("WEB-CRLF-001", "executed" if targets else "not_applicable", "" if targets else "no GET parameters discovered", n)


# ---------------------------------------------------------------- Host header
async def check_host(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-HOST-001"):
        return
    pages = [ctx.target] + [e["url"] for e in ctx.shared.get("endpoints", []) if e["kind"] == "page"][:20]
    seen, n = set(), 0
    for url in pages:
        if url in seen:
            continue
        seen.add(url)
        for hdr in ("X-Forwarded-Host", "Host"):
            canary = f"apex-{_rand()}.invalid"
            try:
                r = await ctx.client.request("GET", url, headers={hdr: canary})
            except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
                raise
            except Exception:
                continue
            in_location = canary in r.headers.get("location", "")
            in_body = canary in r.text
            if in_location or in_body:
                where = "Location header" if in_location else "response body"
                state = State.POTENTIAL if in_location else State.INFORMATIONAL
                severity = Severity.LOW if in_location else Severity.INFO
                confidence = Confidence.MEDIUM if in_location else Confidence.LOW
                obs = (f"The supplied {hdr} value appears in the {where}. "
                       + ("This shows the value can influence a generated URL, but cache poisoning, password-reset poisoning, "
                          "and routing impact were not tested." if in_location else
                          "Reflection in a response body alone does not show that the value influences generated links or security decisions."))
                ctx.report(_f("WEB-HOST-001", f"{hdr} value reflected in {where}", _origin(url), f"{urlsplit(url).path or '/'}:{hdr}", "host-header",
                              obs,
                              [Evidence(kind="http_exchange", summary=f"{hdr}: {canary} appears in the {where}", detail=f"HTTP {r.status} {r.url}", source=r.url)],
                              state, confidence, severity,
                              tags=["header-reflection"],
                              limitations="No cache, password-reset, or routing behaviour was tested; reflection alone is not poisoning."))
                n += 1
                break
    ctx.mark("WEB-HOST-001", "executed", "", n)


# ---------------------------------------------------------------- traversal normalisation differential
FILE_PARAM = re.compile(r"^(file|filename|path|page|doc|document|template|include|name|src|dir|folder|resource)$", re.I)


async def check_traversal(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-TRAV-001"):
        return
    cands = []
    for e in _get_eps(ctx):
        sp = urlsplit(e["url"])
        for k, v in parse_qsl(sp.query, keep_blank_values=True):
            if FILE_PARAM.match(k) and v and "/" not in v and ".." not in v:
                cands.append((e, k, v))
    cands = cands[:10]
    n = 0
    for e, k, v in cands:
        r0 = await _safe_get(ctx, e["url"])
        if r0 is None or r0.status != 200 or not r0.text:
            continue
        r1 = await _safe_get(ctx, _with_param(e["url"], k, "./" + v))
        r2 = await _safe_get(ctx, _with_param(e["url"], k, "apexdir/../" + v))
        r3 = await _safe_get(ctx, _with_param(e["url"], k, "apexdir/" + v))
        if not (r1 and r2 and r3):
            continue
        if r1.text == r0.text and r2.status == 200 and r2.text == r0.text and (r3.status != 200 or r3.text != r0.text):
            ctx.report(_f("WEB-TRAV-001", f"Traversal sequences are resolved in '{k}'", _origin(e["url"]), f"{urlsplit(e['url']).path}?{k}", "path-traversal",
                          "x/../name returns the same content as name while x/name does not: the server resolves '..' in this parameter. No path outside the application's own value was requested.",
                          [_ev(r0, "name"), _ev(r2, "apexdir/../name returns identical content"), _ev(r3, "apexdir/name (control) differs")],
                          State.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM,
                          limitations="Shows that sequences are resolved, not how far; APEX never requests system files."))
            n += 1
    ctx.mark("WEB-TRAV-001", "executed" if cands else "not_applicable", "" if cands else "no file-like parameters", n)


# ---------------------------------------------------------------- XXE (internal entity only)
async def check_xxe(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-XXE-001"):
        return
    urls = list(ctx.options.get("xml_endpoints", []))
    for e in ctx.shared.get("endpoints", []):
        if re.search(r"xml|soap|wsdl|import|feed", urlsplit(e["url"]).path, re.I):
            urls.append(e["url"])
    base = ctx.target.rstrip("/")
    urls.append(base + "/xml")
    urls = list(dict.fromkeys(urls))[:8]
    n = tested = 0
    hdr = {"Content-Type": "application/xml"}
    for u in urls:
        try:
            r0 = await ctx.client.request("POST", u, headers=hdr, content=b'<?xml version="1.0"?><a>apexbase</a>')
        except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
            raise
        except Exception:
            continue
        if r0.status >= 300 or "apexbase" not in r0.text:
            continue          # does not demonstrably accept and process XML; nothing is sent
        tested += 1
        mark = "apex-xxe-" + _rand()
        doc = f'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY apexent "{mark}">]><a>&apexent;</a>'.encode()
        r = await ctx.client.request("POST", u, headers=hdr, content=doc)
        if mark in r.text and "&apexent;" not in r.text:
            ctx.report(_f("WEB-XXE-001", "XML endpoint processes internal DTD entities", _origin(u), urlsplit(u).path, "xxe",
                          "An internal entity defined in a DOCTYPE was expanded in the parsed output. This demonstrates DTD/entity processing. "
                          "External entities and external DTDs were not requested, so external entity disclosure, SSRF, and file access are not demonstrated.",
                          [Evidence(kind="http_exchange", summary="Internal entity expanded in the response", detail=f"HTTP {r.status} {r.url}\nmarker={mark}", source=r.url)],
                          State.POTENTIAL, Confidence.MEDIUM, Severity.LOW, tags=["internal-entity-only"],
                          limitations="Internal entity expansion only; external entity resolution was deliberately not tested."))
            n += 1
    ctx.mark("WEB-XXE-001", "executed" if tested else "not_applicable", "" if tested else "no endpoint accepted a plain XML probe", n)


# ---------------------------------------------------------------- CMDI (LAB_ONLY)
CMD_PARAM = re.compile(r"^(host|ip|addr|address|cmd|command|ping|domain|target|exec|hostname)$", re.I)


async def check_cmdi(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-CMDI-001"):
        return
    cands = [(e, p) for e, p in _probe_targets(_get_eps(ctx), 50) if CMD_PARAM.match(p)][:6]
    n = 0
    for e, p in cands:
        sp = urlsplit(e["url"])
        orig = dict(parse_qsl(sp.query)).get(p, "")
        evs = []
        for sep in (";", "|"):
            a, b = random.randint(1100, 9000), random.randint(11, 97)
            r = await _safe_get(ctx, _with_param(e["url"], p, f"{orig}{sep}echo $(({a}*{b}))"))
            if r is None or str(a * b) not in r.text or "$((" in r.text:
                break
            evs.append(Evidence(kind="http_exchange", summary=f"'{sep}echo $(({a}*{b}))' returned {a * b}", detail=f"HTTP {r.status} {r.url}", source=r.url, independent_key=f"cmdi:{sep}"))
        else:
            ctx.report(_f("WEB-CMDI-001", f"Shell command separator evaluated via '{p}'", _origin(e["url"]), f"{sp.path}?{p}", "command-injection",
                          "Two different separators each executed an arithmetic echo whose result appears in the response and whose text is not reflected",
                          evs, State.CONFIRMED, Confidence.HIGH, Severity.CRITICAL, limitations="LAB_ONLY: runs a harmless echo; never run against systems you do not own."))
            n += 1
    ctx.mark("WEB-CMDI-001", "executed" if cands else "not_applicable", "" if cands else "no command-like parameters", n)


# ---------------------------------------------------------------- DESER / SSRF / UPLOAD (passive) and static JS checks
def ser_signature(v: str) -> str | None:
    v = unquote(v)
    cands = [v]
    try:
        cands.append(base64.b64decode(v + "=" * (-len(v) % 4), validate=False).decode("latin-1"))
    except (binascii.Error, ValueError):
        pass
    for c in cands:
        if c.startswith("\xac\xed\x00\x05") or v.lower().startswith("aced0005") or v.startswith("rO0AB"):
            return "Java serialization"
        if re.match(r'^[OaCsi]:\d+:[{"]', c):
            return "PHP serialize()"
        if c.startswith(("\x80\x03", "\x80\x04", "\x80\x05")) or v.startswith(("gASV", "gAN")):
            return "Python pickle"
        if c.startswith("\x00\x01\x00\x00\x00\xff\xff\xff\xff") or v.startswith("AAEAAAD/////"):
            return ".NET BinaryFormatter"
        if v.startswith("/wEP"):
            return ".NET ViewState"
    return None


async def _pages(ctx: ScanContext, limit=25) -> list[Resp]:
    cache = ctx.shared.setdefault("_page_bodies", {})
    urls = [ctx.target] + [e["url"] for e in ctx.shared.get("endpoints", []) if e["kind"] == "page" and e["method"] == "GET"]
    for u in list(dict.fromkeys(urls))[:limit]:
        if u not in cache:
            cache[u] = await _safe_get(ctx, u)
    return [r for r in cache.values() if r is not None]


async def check_deser(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-DESER-001"):
        return
    pages = await _pages(ctx)
    n = 0
    seen = set()
    for r in pages:
        vals = []
        for sc in r.set_cookies:
            m = re.match(r"([^=;]+)=([^;]*)", sc)
            if m:
                vals.append((f"cookie {m.group(1)}", m.group(2)))
        for m in re.finditer(r"<input[^>]+type=['\"]hidden['\"][^>]*>", r.text, re.I):
            nm, vl = re.search(r"name=['\"]([^'\"]+)", m.group(0)), re.search(r"value=['\"]([^'\"]+)", m.group(0))
            if nm and vl:
                vals.append((f"hidden field {nm.group(1)}", vl.group(1)))
        for k, v in parse_qsl(urlsplit(r.url).query):
            vals.append((f"parameter {k}", v))
        for where, v in vals:
            sig = ser_signature(v) if len(v) >= 8 else None
            if sig and (where, sig) not in seen:
                seen.add((where, sig))
                ctx.report(_f("WEB-DESER-001", f"{sig} data in {where}", _origin(r.url), where, "deserialization",
                              f"The value of {where} carries a {sig} signature. This shows that serialized objects cross the trust boundary; it does not show that the server deserializes unsafely. The value is not stored.",
                              [Evidence(kind="http_exchange", summary=f"{where} matches {sig}", detail=f"HTTP {r.status} {r.url} (value withheld)", source=r.url)],
                              State.POTENTIAL, Confidence.LOW, Severity.LOW))
                n += 1
    ctx.mark("WEB-DESER-001", "executed", "", n)


SSRF_NAME = re.compile(r"^(url|uri|dest|destination|redirect_?url|webhook|callback|feed|proxy|target|link|src|image_?url|fetch|endpoint)$", re.I)


async def check_ssrf(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-SSRF-001"):
        return
    n = 0
    seen = set()
    candidates: list[tuple[dict, str, str]] = []
    for e in ctx.shared.get("endpoints", []):
        sp = urlsplit(e["url"])
        qd = dict(parse_qsl(sp.query))
        for p in e["params"]:
            val = qd.get(p, "")
            if (SSRF_NAME.match(p) or re.match(r"https?://", val)) and (sp.path, p) not in seen:
                seen.add((sp.path, p))
                candidates.append((e, p, sp.path))
                ctx.report(_f("WEB-SSRF-001", f"Parameter '{p}' looks like a server-side fetch target", _origin(e["url"]), f"{sp.path}?{p}", "ssrf",
                              "Name or sample value suggests the server fetches this URL. No proof of a server-side fetch is claimed by this indicator; use an OAST provider to test the candidate.",
                              [Evidence(kind="note", summary=f"{e['method']} {sp.path} parameter {p}", detail=f"sample value: {val[:80]}", source=e["url"])],
                              State.POTENTIAL, Confidence.LOW, Severity.LOW))
                n += 1
    ctx.mark("WEB-SSRF-001", "executed" if ctx.shared.get("endpoints") else "not_applicable", "" if ctx.shared.get("endpoints") else "no endpoints discovered", n)
    await _ssrf_oast(ctx, candidates)


async def _ssrf_oast(ctx: ScanContext, candidates: list[tuple[dict, str, str]]) -> None:
    """Confirm a server-side fetch only with a uniquely correlated callback."""
    tid = "WEB-SSRF-002"
    if ctx.oast is None:
        if ctx.test_allowed(tid):
            ctx.mark(tid, "blocked", "no OAST provider configured for this scan (set options.oast)")
        return
    if not ctx.test_allowed(tid):
        return
    if not candidates:
        ctx.mark(tid, "not_applicable", "no URL-like parameters discovered")
        return
    wait = float(ctx.options.get("oast_wait_seconds", 2.0))
    n = 0
    tested = 0
    for e, p, path in candidates[:10]:
        alloc = ctx.oast.allocate(ctx.scan_id, test_id=tid, endpoint=e["url"],
                                  insertion_point=p, technique="ssrf")
        probe_url = _with_param(e["url"], p, alloc.http_url)
        r = await _safe_get(ctx, probe_url)
        tested += 1
        corr = await ctx.oast.wait(alloc.token, timeout=wait)
        if not corr.confirmed:
            continue
        kinds = ", ".join(corr.interaction_kinds) or "unknown"
        evs = [Evidence(kind="http_exchange", summary=f"Probe sent to '{p}' with unique callback URL",
                        detail=f"HTTP {r.status if r else 'n/a'} {probe_url}", source=probe_url,
                        independent_key=f"ssrf:probe:{alloc.token}"),
               Evidence(kind="oast", summary=f"Correlated {kinds} callback for token {alloc.token[:6]}…",
                        detail=f"outcome={corr.outcome}; kinds={kinds}; events={len(corr.http_events) + len(corr.dns_events)}; {corr.reason}",
                        source=f"oast://{alloc.token[:6]}", independent_key=f"ssrf:callback:{alloc.token}")]
        ctx.report(_f(tid, f"SSRF confirmed via out-of-band callback through '{p}'", _origin(e["url"]), f"{path}?{p}", "ssrf",
                      f"The target was given a unique callback URL in parameter '{p}' and the callback service recorded a {kinds} interaction with the exact token. "
                      "No internal network, cloud metadata or private resource was requested.",
                      evs, State.CONFIRMED, Confidence.HIGH, Severity.HIGH, tags=["oast-callback"],
                      limitations="The local OAST provider only proves an application-originated callback to the loopback listener; public DNS OAST requires delegated infrastructure."))
        n += 1
    if n:
        ctx.mark(tid, "executed", "", n)
    else:
        ctx.mark(tid, "inconclusive", "no callback observed; absence of a callback is not proof that SSRF is absent")


async def check_upload(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-UPLOAD-001"):
        return
    pages = await _pages(ctx)
    n = forms = 0
    for r in pages:
        for fm in re.finditer(r"<form\b([^>]*)>(.*?)</form>", r.text, re.I | re.S):
            attrs, inner = fm.group(1), fm.group(2)
            fi = re.search(r"<input[^>]+type=['\"]file['\"][^>]*>", inner, re.I)
            if not fi:
                continue
            forms += 1
            act = re.search(r"action=['\"]([^'\"]*)", attrs)
            action = act.group(1) if act else r.url
            issues = []
            if "accept=" not in fi.group(0).lower():
                issues.append("file input has no accept restriction (client-side hint only; server validation unknown)")
            if action.startswith("http://") and urlsplit(r.url).scheme == "https" or (action.startswith("http://") and not re.match(r"http://(127\.|localhost)", r.url)):
                issues.append("form posts to an http:// action")
            if not re.search(r"csrf|token|nonce|_wpnonce|authenticity", inner, re.I):
                issues.append("no CSRF-style hidden token in the form")
            if issues:
                ctx.report(_f("WEB-UPLOAD-001", "Upload form weaknesses visible in the HTML", _origin(r.url), f"{urlsplit(r.url).path}#upload", "upload",
                              "; ".join(issues) + ". No file was uploaded.",
                              [Evidence(kind="http_exchange", summary="; ".join(issues)[:200], detail=f"HTTP {r.status} {r.url}", source=r.url)],
                              State.POTENTIAL, Confidence.LOW, Severity.LOW))
                n += 1
    ctx.mark("WEB-UPLOAD-001", "executed" if forms else "not_applicable", "" if forms else "no upload forms found", n)


async def _script_sources(ctx: ScanContext) -> list[tuple[str, str]]:
    out = []
    for r in await _pages(ctx):
        for i, m in enumerate(re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", r.text, re.I | re.S)):
            out.append((f"{r.url}#inline{i}", m.group(1)))
    for su in ctx.shared.get("scripts", [])[:15]:
        r = await _safe_get(ctx, su)
        if r is not None and r.status == 200:
            out.append((su, r.text))
    return out


SRC = r"(?:location\.(?:hash|search|href)|document\.(?:referrer|URL|documentURI)|window\.name)"
SINK = re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|\beval\s*\(|setTimeout\s*\(\s*[^,)]*|insertAdjacentHTML\s*\([^,]*,)\s*[^;\n]*" + SRC)


async def check_domxss(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-DOMXSS-001"):
        return
    srcs = await _script_sources(ctx)
    n = 0
    for name, code in srcs:
        m = SINK.search(code)
        if m:
            ctx.report(_f("WEB-DOMXSS-001", "DOM source flows into an HTML/code sink in the same expression", _origin(name), name, "dom-xss",
                          "Static pattern match only: a browser-controlled source appears in the same statement as a sink. No browser was run, so exploitability is not confirmed.",
                          [Evidence(kind="source_snippet", summary=m.group(0)[:120].strip(), detail=m.group(0)[:200], source=name)],
                          State.POTENTIAL, Confidence.LOW, Severity.MEDIUM))
            n += 1
    ctx.mark("WEB-DOMXSS-001", "executed" if srcs else "not_applicable", "" if srcs else "no scripts available", n)


async def check_pmsg(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-PMSG-001"):
        return
    srcs = await _script_sources(ctx)
    n = 0
    for name, code in srcs:
        for m in re.finditer(r"addEventListener\s*\(\s*['\"]message['\"]\s*,\s*(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|\w+\s*=>)\s*\{", code):
            i, depth = m.end() - 1, 0
            for j in range(i, len(code)):
                depth += code[j] == "{"
                depth -= code[j] == "}"
                if depth == 0:
                    body = code[i:j]
                    break
            else:
                body = code[i:]
            if not re.search(r"\.origin\b|\.source\b", body):
                ctx.report(_f("WEB-PMSG-001", "postMessage listener never checks the sender origin", _origin(name), name, "postmessage",
                              "Static review: the message handler body does not read event.origin. Whether it is exploitable depends on what the handler does with the data.",
                              [Evidence(kind="source_snippet", summary="message listener without origin check", detail=code[m.start():m.start() + 160], source=name)],
                              State.POTENTIAL, Confidence.LOW, Severity.MEDIUM))
                n += 1
    ctx.mark("WEB-PMSG-001", "executed" if srcs else "not_applicable", "" if srcs else "no scripts available", n)


# ---------------------------------------------------------------- prototype pollution (response-shape differential)
async def check_proto(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-PROTO-001"):
        return
    n = tested = 0
    for e, p in _probe_targets(_get_eps(ctx), 30):
        base = await _safe_get(ctx, e["url"])
        if base is None or "json" not in base.content_type.lower():
            continue
        try:
            b = json.loads(base.text)
        except ValueError:
            continue
        if not isinstance(b, dict):
            continue
        tested += 1
        for form in ("__proto__[{k}]", "constructor[prototype][{k}]"):
            k = "apexpp" + _rand(4)
            r = await _safe_get(ctx, _key_variant(e["url"], "\0", form.format(k=k), "canary-" + k))
            try:
                j = json.loads(r.text) if r else None
            except ValueError:
                j = None
            if isinstance(j, dict) and k in j and k not in b:
                ctx.report(_f("WEB-PROTO-001", "Prototype-pollution style parameter changes the JSON response", _origin(e["url"]), f"{urlsplit(e['url']).path}:{form.split('[')[0]}", "prototype-pollution",
                              f"A {form.split('[')[0]} parameter produced a new top-level key in the JSON response. This indicates unsafe merging of request parameters; global pollution was not attempted.",
                              [_ev(base, "Baseline JSON"), _ev(r, f"New key {k} appears", f"probe form {form}")],
                              State.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM))
                n += 1
                break
    ctx.mark("WEB-PROTO-001", "executed" if tested else "not_applicable", "" if tested else "no JSON endpoints with parameters", n)


# ---------------------------------------------------------------- request smuggling indicator (LAB_ONLY, raw socket)
async def check_smuggling(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-SMUG-001"):
        return
    sp = urlsplit(ctx.target)
    host, port = sp.hostname or "", sp.port or (443 if sp.scheme == "https" else 80)
    if sp.scheme == "https":
        ctx.mark("WEB-SMUG-001", "not_applicable", "raw-socket probe supports plain HTTP lab targets only")
        return
    ctx.scope.check_host(host, port)
    req = (f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n").encode()

    def run() -> bytes:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(req)
            s.settimeout(5)
            buf = b""
            try:
                while len(buf) < 2048:
                    c = s.recv(1024)
                    if not c:
                        break
                    buf += c
            except socket.timeout:
                pass
            return buf
    try:
        data = await asyncio.get_running_loop().run_in_executor(None, run)
    except OSError as ex:
        ctx.mark("WEB-SMUG-001", "failed", str(ex))
        return
    line = data.split(b"\r\n", 1)[0].decode("latin-1")
    n = 0
    if re.match(r"HTTP/1\.[01] (2|3)\d\d", line):
        ctx.report(_f("WEB-SMUG-001", "Server accepts a request with both Content-Length and Transfer-Encoding", _origin(ctx.target), "CL+TE", "request-smuggling",
                      f"Reply '{line}'. RFC 9112 says such a message must be treated as an error or have its Content-Length removed; acceptance is a precondition for desync attacks, not proof of one. No desync payload was sent.",
                      [Evidence(kind="http_exchange", summary=f"Status line: {line}", detail="raw CL+TE request", source=ctx.target)],
                      State.POTENTIAL, Confidence.LOW, Severity.LOW, limitations="One server in isolation; smuggling depends on a front-end/back-end pair."))
        n = 1
    ctx.mark("WEB-SMUG-001", "executed", f"reply: {line}", n)


# ---------------------------------------------------------------- stored XSS (LAB_ONLY)
async def check_sxss(ctx: ScanContext) -> None:
    if not ctx.test_allowed("WEB-SXSS-001"):
        return
    forms = [e for e in ctx.shared.get("endpoints", []) if e["kind"] == "form" and e["method"] == "POST" and e["params"]][:4]
    n = 0
    for e in forms:
        tok = _rand(8)
        marker = f"<i id=apex{tok}>apex{tok}</i>"
        field = e["params"][0]
        try:
            await ctx.client.request("POST", e["url"], headers={"Content-Type": "application/x-www-form-urlencoded"}, content=urlencode({field: marker}).encode())
        except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
            raise
        except Exception:
            continue
        r = await _safe_get(ctx, e["url"])
        if r is not None and marker in r.text:
            ctx.report(_f("WEB-SXSS-001", f"Stored HTML is returned unencoded ({field})", _origin(e["url"]), f"{urlsplit(e['url']).path}:{field}", "xss",
                          "A harmless marker element submitted through the form is returned raw by a later GET. This demonstrates stored HTML injection; "
                          "no browser was used, so script execution in a victim context is not confirmed.",
                          [Evidence(kind="http_exchange", summary="Marker element present unencoded in a later response", detail=f"HTTP {r.status} {r.url}", source=r.url)],
                          State.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM, tags=["stored-html-only"],
                          limitations="LAB_ONLY: writes data to the target. Browser execution and sanitisation context were not evaluated."))
            n += 1
    ctx.mark("WEB-SXSS-001", "executed" if forms else "not_applicable", "" if forms else "no POST forms discovered", n)


ACTIVE_CHECKS = {
    "check_ssti": "WEB-SSTI-001", "check_crlf": "WEB-CRLF-001", "check_host": "WEB-HOST-001",
    "check_traversal": "WEB-TRAV-001", "check_xxe": "WEB-XXE-001", "check_cmdi": "WEB-CMDI-001",
    "check_deser": "WEB-DESER-001", "check_ssrf": "WEB-SSRF-001", "check_upload": "WEB-UPLOAD-001",
    "check_domxss": "WEB-DOMXSS-001", "check_pmsg": "WEB-PMSG-001", "check_proto": "WEB-PROTO-001",
    "check_smuggling": "WEB-SMUG-001", "check_sxss": "WEB-SXSS-001",
}


async def run(ctx: ScanContext) -> None:
    for t in ("WEB-NOSQL-001", "WEB-LDAP-001", "WEB-XPATH-001"):
        await ctx.guarded(t, check_error_differential, ctx, t)
    for fn in (check_ssti, check_crlf, check_host, check_traversal, check_xxe, check_cmdi, check_deser, check_ssrf, check_upload,
               check_domxss, check_pmsg, check_proto, check_smuggling, check_sxss):
        await ctx.guarded(ACTIVE_CHECKS[fn.__name__], fn, ctx)
