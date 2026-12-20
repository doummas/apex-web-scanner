"""WordPress assessment engine (black-box + authorized inventory)."""
from __future__ import annotations
import json, re, secrets
from urllib.parse import urlsplit, urljoin
import httpx
from ..core.context import ScanContext
from ..core.client import Resp
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..intel.correlate import correlate, CorrelationReport
from ..intel.versions import Verdict, cmp
from . import detect as D

CORE_NAMESPACES = {"wp/v2", "oembed/1.0", "wp-site-health/v1", "wp-block-editor/v1", "wp-abilities/v1", "wp/v3"}
SEV_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


async def _get(ctx: ScanContext, url: str, head: bool = False) -> Resp | None:
    try:
        return await (ctx.client.head(url) if head else ctx.client.get(url))
    except Exception as e:
        from ..core.scope import OutOfScope, EmergencyStop
        if isinstance(e, (OutOfScope, EmergencyStop)):
            raise
        return None


async def latest_core_version(transport=None) -> str | None:
    """Optional third-party lookup (api.wordpress.org). Returns None when unavailable."""
    try:
        async with httpx.AsyncClient(timeout=10, transport=transport) as c:
            r = await c.get("https://api.wordpress.org/core/version-check/1.7/")
            if r.status_code == 200:
                offers = r.json().get("offers", [])
                return offers[0]["current"] if offers else None
    except (httpx.HTTPError, ValueError, KeyError):
        return None
    return None


def _ev_http(r: Resp, summary: str, ik: str = "") -> Evidence:
    return Evidence(kind="http_exchange", summary=summary, detail=f"HTTP {r.status} {r.url}\ncontent-type: {r.content_type}", source=r.url, independent_key=ik)


async def assess(ctx: ScanContext, base: str, providers: list, latest_core: str | None = None, fetch_assets: int = 8) -> dict | None:
    sp = urlsplit(base)
    root_url = f"{sp.scheme}://{sp.netloc}"
    site = root_url
    root = ctx.shared.get("root") or await _get(ctx, root_url + "/")
    if root is None:
        ctx.mark("WP-DET-001", "failed", "root not reachable")
        return None
    rest_resp = await _get(ctx, root_url + "/wp-json/")
    rest_index = None
    if rest_resp and rest_resp.status == 200 and "json" in rest_resp.content_type.lower():
        try:
            rest_index = json.loads(rest_resp.text)
        except ValueError:
            rest_index = None
    login = await _get(ctx, root_url + "/wp-login.php")
    det = D.detect_wordpress(root, rest_index, login)
    if not ctx.test_allowed("WP-DET-001"):
        return None
    if not det.detected:
        ctx.mark("WP-DET-001", "executed", "WordPress not detected (fewer than 2 independent signals)", 0)
        for t in [t for t in __import__("apex.core.registry", fromlist=["REGISTRY"]).REGISTRY.tests.values() if t.domain == "wordpress" and t.implemented and t.id != "WP-DET-001"]:
            if not t.id.startswith("WP-PHP"):
                ctx.mark(t.id, "not_applicable", "WordPress not detected on target")
        return None
    wp_asset = ctx.graph.upsert("cms", f"WordPress@{site}", source="wordpress", confidence=det.confidence)
    ctx.report(Finding(rule_id="WP-DET-001", title="WordPress detected", asset=site, component="wordpress", category="detection",
                       observation=f"{len(det.signals)} independent signals: " + ", ".join(s.kind for s in det.signals),
                       evidence=[Evidence(kind="note", summary=f"{s.kind}: {s.detail}", source=site, independent_key=s.kind) for s in det.signals],
                       state=State.INFORMATIONAL, confidence=Confidence(det.confidence), severity=Severity.INFO))
    ctx.mark("WP-DET-001", "executed", "", 1)
    out: dict = {"site": site, "detection": {"detected": True, "confidence": det.confidence, "signals": [s.__dict__ for s in det.signals]},
                 "core": {}, "plugins": [], "themes": [], "config": [], "rest": {}, "intel_status": {}, "notes": []}

    # ---------------- soft-404 baseline ----------------
    bl = await _get(ctx, f"{root_url}/apex-{secrets.token_hex(6)}.txt", head=True)
    soft404 = bool(bl and bl.status == 200)

    # ---------------- core version ----------------
    feed = await _get(ctx, root_url + "/feed/")
    readme = await _get(ctx, root_url + "/readme.html")
    vr = D.core_version_evidence(root, feed, readme)
    out["core"] = {"version": vr.version, "status": vr.status, "evidence": [e.__dict__ for e in vr.evidence]}
    wp_asset.attrs.update(version=vr.version, version_status=vr.status)
    if ctx.test_allowed("WP-CFG-005"):
        n = 0
        if readme and readme.status == 200 and "WordPress" in readme.text and re.search(r"Version\s+\d", readme.text):
            ctx.report(Finding(rule_id="WP-CFG-005", title="readme.html discloses WordPress version", asset=site, component="/readme.html", category="config",
                               observation="Default readme.html is publicly reachable and states a version", evidence=[_ev_http(readme, "GET /readme.html -> 200")],
                               state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.INFO)); n = 1
        ctx.mark("WP-CFG-005", "executed", "", n)
    # core update status + advisories
    if ctx.test_allowed("WP-CORE-001"):
        n = 0
        if vr.version and latest_core and vr.status in ("exact", "inferred"):
            try:
                behind = cmp(vr.version, latest_core) < 0
            except ValueError:
                behind = False
            out["core"]["latest"] = latest_core
            if behind:
                ctx.report(Finding(rule_id="WP-CORE-001", title=f"WordPress {vr.version} is behind current release {latest_core}", asset=site, component="core-update", category="core",
                                   observation="Core update available. Older branches may still receive security backports; check the vendor release notes.",
                                   evidence=[Evidence(kind="version", summary=f"detected {vr.version} ({vr.status}); latest {latest_core}", source="api.wordpress.org")],
                                   state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.LOW)); n += 1
        rep = await correlate("core", "wordpress", vr.version, vr.status, providers) if vr.version else None
        if rep:
            out["intel_status"]["core"] = rep.provider_status
            n += _emit_correlations(ctx, rep, site, "WP-CORE-001", "WordPress core", [Evidence(kind="version", summary=f"{e.kind}={e.version}", source=e.source, independent_key=e.kind) for e in vr.evidence])
            out["core"]["advisories"] = [m.advisory.redacted() | {"verdict": m.verdict.value, "reason": m.reason} for m in rep.matches]
            if not rep.complete:
                out["notes"].append("Core vulnerability intelligence lookup was unavailable: absence of advisories is not evidence of safety.")
        elif not vr.version:
            out["notes"].append("Core version unknown/uncertain: no vulnerability claim is made.")
        ctx.mark("WP-CORE-001", "executed", "", n)

    # ---------------- components ----------------
    texts = {root.url: root.text}
    for s in sorted(set(re.findall(r'(?:src|href)=["\']([^"\']+\.(?:js|css)[^"\']*)', root.text)))[:fetch_assets]:
        u = urljoin(root.url, s)
        if urlsplit(u).netloc != sp.netloc:
            continue
        r = await _get(ctx, u)
        if r and r.status == 200:
            texts[u] = r.text
    comps = D.extract_components(texts)
    for c in comps.values():
        D.finalize_from_hints(c)
        r = await _get(ctx, f"{root_url}/wp-content/{'plugins' if c.kind == 'plugin' else 'themes'}/{c.slug}/{'readme.txt' if c.kind == 'plugin' else 'style.css'}")
        (D.apply_readme if c.kind == "plugin" else D.apply_style_css)(c, r)
        D.resolve_version(c)
    active_theme = None
    themes = [c for c in comps.values() if c.kind == "theme"]
    if themes:
        active_theme = max(themes, key=lambda c: len(c.refs))
        active_theme.active = True
    for c in comps.values():
        a = ctx.graph.upsert(c.kind, f"{c.slug}@{site}", source="wordpress", parent=wp_asset.id, confidence=c.confidence, version=c.version, version_status=c.version_status, installed=c.installed)
        rid = "WP-PLG-001" if c.kind == "plugin" else "WP-THM-001"
        ctx.test_allowed(rid)
    for rid in ("WP-PLG-001", "WP-THM-001"):
        n = 0
        for c in comps.values():
            if (c.kind == "plugin") != (rid == "WP-PLG-001"):
                continue
            # a single reference does not establish installation
            if c.installed != "present" and len(c.refs) < 2:
                out["notes"].append(f"{c.kind} '{c.slug}' only referenced once; not treated as installed")
                continue
            rep = await correlate("plugin" if c.kind == "plugin" else "theme", c.slug, c.version, c.version_status, providers)
            out["intel_status"][f"{c.kind}:{c.slug}"] = rep.provider_status
            c.advisories = [m.advisory.redacted() | {"verdict": m.verdict.value, "reason": m.reason} for m in rep.matches]
            evs = [Evidence(kind="version", summary=f"{e.kind}={e.version}", source=e.source, independent_key=e.kind) for e in c.version_evidence]
            n += _emit_correlations(ctx, rep, site, rid, f"{c.kind} {c.slug}", evs, component=c.slug)
            if not rep.complete:
                out["notes"].append(f"Intelligence lookup incomplete for {c.kind} {c.slug}: no safety conclusion drawn.")
            if c.version is None:
                out["notes"].append(f"{c.kind} {c.slug}: version {c.version_status}; vulnerability applicability cannot be evaluated.")
        ctx.mark(rid, "executed" if comps else "not_applicable", "" if comps else "no plugins/themes discovered", n)
    out["plugins"] = [c.to_dict() for c in comps.values() if c.kind == "plugin"]
    out["themes"] = [c.to_dict() for c in comps.values() if c.kind == "theme"]

    # ---------------- configuration ----------------
    async def exposed(path: str, require_nonhtml=True):
        r = await _get(ctx, root_url + path, head=True)
        if not r or r.status != 200:
            return None
        if require_nonhtml and "text/html" in r.content_type.lower():
            return None
        if soft404 and bl and r.headers.get("content-length") == bl.headers.get("content-length") and r.content_type == bl.content_type:
            return None
        r2 = await _get(ctx, root_url + path + "", head=False) if False else None
        rr = await ctx.client.get(root_url + path, headers={"Range": "bytes=0-0"})
        evs = [_ev_http(r, f"HEAD {path} -> 200", "head")]
        if rr.status in (200, 206):
            evs.append(Evidence(kind="http_exchange", summary=f"1-byte range request -> {rr.status}", detail="body not retained", source=root_url + path, independent_key="range"))
        return evs

    if ctx.test_allowed("WP-CFG-001"):
        x = await _get(ctx, root_url + "/xmlrpc.php")
        n = 0
        if x and x.status in (200, 405) and "XML-RPC server accepts POST requests only" in x.text:
            ctx.report(Finding(rule_id="WP-CFG-001", title="XML-RPC endpoint reachable", asset=site, component="/xmlrpc.php", category="config",
                               observation="xmlrpc.php responds with the canonical XML-RPC message. Availability alone is not a vulnerability; no authentication was attempted.",
                               evidence=[_ev_http(x, "GET /xmlrpc.php")], state=State.INFORMATIONAL, confidence=Confidence.HIGH, severity=Severity.INFO)); n = 1
        ctx.mark("WP-CFG-001", "executed", "", n)
    if ctx.test_allowed("WP-CFG-002"):
        evs = await exposed("/wp-content/debug.log")
        n = 0
        if evs:
            ctx.report(Finding(rule_id="WP-CFG-002", title="debug.log appears publicly accessible", asset=site, component="/wp-content/debug.log", category="config",
                               observation="Metadata requests indicate a non-HTML debug.log is served. Content not downloaded.", evidence=evs,
                               state=State.CONFIRMED if len(evs) >= 2 else State.POTENTIAL, confidence=Confidence.HIGH if len(evs) >= 2 else Confidence.LOW, severity=Severity.MEDIUM)); n = 1
        ctx.mark("WP-CFG-002", "executed", "soft-404 baseline active" if soft404 else "", n)
    if ctx.test_allowed("WP-CFG-003"):
        n = 0
        for p in ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.old", "/wp-config.txt", "/wp-config.php.save", "/wp-config.php.orig", "/backup.sql", "/wordpress.sql", "/db.sql"):
            evs = await exposed(p)
            if evs:
                ctx.report(Finding(rule_id="WP-CFG-003", title=f"Possible backup/export exposed: {p}", asset=site, component=p, category="config",
                                   observation="Metadata indicates a non-HTML resource at a common backup path. Never downloaded.", evidence=evs,
                                   state=State.CONFIRMED if len(evs) >= 2 else State.POTENTIAL, confidence=Confidence.HIGH if len(evs) >= 2 else Confidence.LOW, severity=Severity.HIGH)); n += 1
        ctx.mark("WP-CFG-003", "executed", "", n)
    if ctx.test_allowed("WP-CFG-004"):
        up = await _get(ctx, root_url + "/wp-content/uploads/")
        n = 0
        if up and up.status == 200 and re.search(r"<title>Index of /|<h1>Index of /", up.text):
            ctx.report(Finding(rule_id="WP-CFG-004", title="Directory listing enabled on uploads", asset=site, component="/wp-content/uploads/", category="config",
                               observation="Autoindex page returned", evidence=[_ev_http(up, "GET /wp-content/uploads/ shows index")], state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.MEDIUM)); n = 1
        ctx.mark("WP-CFG-004", "executed", "", n)

    # ---------------- REST ----------------
    if ctx.test_allowed("WP-REST-001"):
        n = 0
        if rest_index:
            ns = rest_index.get("namespaces", [])
            custom = [x for x in ns if x not in CORE_NAMESPACES]
            routes = rest_index.get("routes", {}) or {}
            croutes = []
            for rt, meta in routes.items():
                if meta.get("namespace") in custom:
                    methods = sorted({m for e in meta.get("endpoints", []) for m in e.get("methods", [])})
                    croutes.append({"route": rt, "namespace": meta.get("namespace"), "methods": methods})
            out["rest"] = {"namespaces": ns, "custom_namespaces": custom, "custom_routes": croutes, "route_count": len(routes)}
            for rt in croutes:
                writes = [m for m in rt["methods"] if m in ("POST", "PUT", "PATCH", "DELETE")]
                ctx.graph.upsert("endpoint", f"REST {rt['route']}", source="wordpress-rest", parent=wp_asset.id, methods=rt["methods"], namespace=rt["namespace"])
                if writes:
                    ctx.report(Finding(rule_id="WP-REST-001", title=f"Custom REST route accepts {','.join(writes)}: {rt['route']}", asset=site, component=rt["route"], category="rest",
                                       observation="Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.",
                                       evidence=[Evidence(kind="http_exchange", summary="listed in /wp-json/ index", detail=f"methods={rt['methods']}", source=root_url + "/wp-json/")],
                                       state=State.INFORMATIONAL, confidence=Confidence.MEDIUM, severity=Severity.INFO)); n += 1
        ctx.mark("WP-REST-001", "executed" if rest_index else "not_applicable", "" if rest_index else "REST index not available", n)
    # ---------------- WooCommerce / multisite ----------------
    if ctx.test_allowed("WP-WOO-001"):
        woo = comps.get(("plugin", "woocommerce"))
        wc_ns = [x for x in (rest_index or {}).get("namespaces", []) if x.startswith("wc/")]
        if woo or wc_ns:
            ctx.report(Finding(rule_id="WP-WOO-001", title="WooCommerce detected", asset=site, component="woocommerce", category="woocommerce",
                               observation=f"version {woo.version if woo else 'unknown'}; REST namespaces {wc_ns}. Checkout/order permission tests need an authorized sandbox store.",
                               evidence=[Evidence(kind="note", summary="plugin reference or wc/* REST namespace", source=site)], state=State.INFORMATIONAL, confidence=Confidence.MEDIUM, severity=Severity.INFO))
            out["woocommerce"] = {"version": woo.version if woo else None, "rest_namespaces": wc_ns}
            ctx.mark("WP-WOO-001", "executed", "", 1)
        else:
            ctx.mark("WP-WOO-001", "not_applicable", "WooCommerce not detected")
    if ctx.test_allowed("WP-MS-001"):
        su = await _get(ctx, root_url + "/wp-signup.php", head=True)
        ms = bool(su and su.status == 200 and "html" in su.content_type.lower() and not soft404) or any("sites" in x for x in (rest_index or {}).get("namespaces", []))
        if ms:
            ctx.report(Finding(rule_id="WP-MS-001", title="Multisite indicators present", asset=site, component="multisite", category="multisite", observation="wp-signup.php reachable or sites namespace present. Role-boundary tests require authenticated audit.",
                               evidence=[Evidence(kind="note", summary="multisite signal", source=site)], state=State.INFORMATIONAL, confidence=Confidence.LOW, severity=Severity.INFO))
        out["multisite_indicators"] = ms
        ctx.mark("WP-MS-001", "executed", "", int(ms))
    ctx.shared.setdefault("wordpress", []).append(out)
    return out


def _emit_correlations(ctx: ScanContext, rep: CorrelationReport, site: str, rule_id: str, label: str, version_ev: list[Evidence], component: str | None = None) -> int:
    n = 0
    for m in rep.affected():
        a = m.advisory
        evs = list(version_ev) + [Evidence(kind="advisory", summary=f"{a.id} ({a.source})" + ("" if a.no_persist else f": {a.title}"), detail=m.reason + (f"; fixed in {a.fixed_in}" if a.fixed_in and not a.no_persist else ""),
                                          source=(a.references[0] if a.references else a.source), independent_key=f"advisory:{a.source}")]
        sev = SEV_MAP.get((a.severity or "").lower(), Severity.MEDIUM)
        title_core = f"affected-version match {a.id}"
        ctx.report(Finding(rule_id=rule_id, title=f"{label} {rep.version or ''}: {title_core}".replace("  ", " "), asset=site, component=f"{component or rep.component}:{a.id}", category="vulnerability-intel",
                           cve=a.cves, observation=(f"Version-range correlation: {m.reason}. This establishes that the identified version falls inside an advisory's affected range; "
                                                    "it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. "
                                                    "Exploitability was not tested."),
                           evidence=evs, state=State.POTENTIAL, confidence=Confidence.MEDIUM,
                           severity=sev, references=[r for r in a.references][:4],
                           tags=[f"verdict:{m.verdict.value}", f"fixed:{a.fixed_in}" if a.fixed_in else "fixed:unknown", "version-only"],
                           limitations="Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.",
                           risk={k: v for k, v in {"cvss": a.cvss, "cvss_vector": a.cvss_vector, "cvss_source": a.source}.items() if v is not None} if not a.no_persist else {}))
        n += 1
    return n
