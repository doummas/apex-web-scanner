"""Scan assembly: profiles -> modules -> orchestrator -> persistence."""
from __future__ import annotations
import asyncio, ipaddress, json, logging, random, uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
import httpx
from sqlalchemy.engine import Engine
from . import __version__, catalogue, store, appmap, planning
from .config import get_settings
from .scanconfig import PROFILE_MAX_PAGES, crawl_kwargs, resolve_options
from .core.client import ScopedClient
from .core.budget import ResourceBudget
from .core.context import ScanContext
from .core.findings import Finding, Evidence, Severity, State, Confidence
from .core.graph import AssetGraph
from .core.orchestrator import Module, Orchestrator
from .core.registry import REGISTRY, coverage, TestRun
from .core.scope import Scope, Mode, OutOfScope, EmergencyStop
from .db import audit as db_audit, make_engine, migrate
from .intel.providers import LocalAdvisoryProvider, WPScanProvider
from .recon import dns_intel, tls_intel, ports, fingerprint
from .sast import python_ast, secrets as secret_scan
from .domains import iac, sca
from .web import crawler, checks, js, api as webapi, active as webactive, api_authz, browser
from .recon import services as live_services
from . import artifacts as art, nuclei_adapter
from .wordpress import engine as wp_engine, phpscan

log = logging.getLogger("apex.scanner")
PROFILES = {
    "passive": ["dns"],
    "recon": ["dns", "http", "tls", "ports"],
    "web": ["dns", "http", "tls", "crawl", "browser", "web_checks", "js", "api", "appmap", "attack_paths"],
    "wordpress": ["dns", "http", "tls", "crawl", "browser", "web_checks", "js", "api", "wordpress", "appmap", "attack_paths"],
    "full": ["dns", "http", "tls", "ports", "crawl", "browser", "web_checks", "web_active", "js", "api", "api_authz", "services", "wordpress", "source", "artifacts", "nuclei", "appmap", "attack_paths", "vpi"],
    "source": ["source", "artifacts"],
    "research": ["research"],
    "nuclei": ["http", "nuclei"],
    # Module 25 active probes.  The module itself refuses anything except a
    # loopback target in LAB_ONLY scope, so this profile cannot be pointed at a
    # production system.
    "edge": ["edge_research"],
    "active": ["dns", "http", "tls", "crawl", "browser", "web_checks", "web_active", "js", "api", "api_authz", "services", "appmap", "attack_paths"],
    # Progressive aliases.  They select existing modules only; no separate
    # scanner is introduced.  Deep adds active verification to the standard web
    # profile and remains bounded by the same scope/request controls.
    "quick": ["dns", "http", "tls", "crawl", "browser", "web_checks", "appmap", "attack_paths"],
    "standard": ["dns", "http", "tls", "crawl", "browser", "web_checks", "js", "api", "appmap", "attack_paths"],
    "deep": ["dns", "http", "tls", "ports", "crawl", "browser", "web_checks", "web_active", "js", "api", "api_authz", "services", "wordpress", "appmap", "attack_paths", "vpi"],
    "comprehensive": ["dns", "http", "tls", "ports", "crawl", "browser", "web_checks", "web_active", "js", "api", "api_authz", "services", "wordpress", "source", "artifacts", "appmap", "attack_paths", "vpi"],
    # VPI profile: run human-approved Vulnerability Pattern Intelligence rules
    # against safe observation bundles supplied in options.vpi_cases (CLI) or
    # already present in ScanContext.shared. No network requests by VPI rules.
    "vpi": ["vpi"],
}
ACTIVE_RUNNING: dict[str, Orchestrator] = {}
ACTIVE_CLIENTS: dict[str, ScopedClient] = {}


def _is_ip_or_local(h: str) -> bool:
    if h in ("localhost",):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def build_providers(opts: dict) -> list:
    s = get_settings()
    provs: list = []
    lf = opts.get("advisory_file") or s.local_advisory_file
    if lf:
        provs.append(LocalAdvisoryProvider(lf))
    if s.wpscan_api_token and not (opts.get("offline") or s.intel_offline):
        provs.append(WPScanProvider(s.wpscan_api_token))
    return provs


async def _ensure_root(ctx: ScanContext, attempts: int = 3):
    if ctx.shared.get("root") is not None:
        return ctx.shared["root"]
    last: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            r = await ctx.client.get(ctx.target, follow=True)
            ctx.shared["root"] = r
            return r
        except (httpx.TransportError, httpx.TimeoutException) as e:
            # Bounded recovery for transient transport failures only.
            last = e
            await asyncio.sleep(min(0.5 * (2 ** attempt), 1.0) * (0.5 + random.random()))
        except Exception:
            raise
    err = last if last is not None else Exception("root request failed")
    ctx.shared["root_error"] = f"{type(err).__name__}: {err}"
    raise err


# ------------------------------------------------------------------ modules
async def m_dns(ctx: ScanContext) -> None:
    host = urlsplit(ctx.target).hostname or ""
    if _is_ip_or_local(host):
        for t in ("DNS-001", "DNS-002", "DNS-003"):
            ctx.mark(t, "not_applicable", "target is an IP address or localhost")
        return
    await dns_intel.run(ctx, host, ctx.options.get("resolver"))


async def m_edge_research(ctx: ScanContext) -> None:
    from .edgecases import engine as edge_engine
    await edge_engine.run(ctx)


async def m_http(ctx: ScanContext) -> None:
    r = await _ensure_root(ctx)
    host = urlsplit(ctx.target).hostname or ""
    dom = ctx.graph.upsert("ip" if _is_ip_or_local(host) and host != "localhost" else "domain", host, source="http")
    wa = ctx.graph.upsert("webapp", ctx.target, source="http", parent=dom.id, status=r.status, title=None)
    hits = fingerprint.fingerprint(r)
    ctx.shared["tech"] = []
    for h in hits:
        t = ctx.graph.upsert("technology", f"{h.product}", source="fingerprint", confidence=h.confidence, version=h.version, version_status=h.version_status, category=h.category)
        ctx.graph.relate(wa.id, t.id, "uses", "fingerprint")
        ctx.graph.attach_tech(wa.id, h.product + (f" {h.version}" if h.version else ""))
        ctx.shared["tech"].append({"asset": ctx.target, "product": h.product, "version": h.version, "version_status": h.version_status, "confidence": h.confidence, "indicators": h.indicators})
    checks.check_info_disclosure(ctx, r)
    checks.check_headers(ctx, r)
    checks.check_csp(ctx, r)
    checks.check_cookies(ctx, r)


async def m_tls(ctx: ScanContext) -> None:
    sp = urlsplit(ctx.target)
    if sp.scheme != "https":
        for t in ("NET-TLS-001", "NET-TLS-002"):
            ctx.mark(t, "not_applicable", "target is not https")
        return
    ctx.shared["tls"] = await tls_intel.run(ctx, sp.hostname, sp.port or 443)


async def m_ports(ctx: ScanContext) -> None:
    host = urlsplit(ctx.target).hostname or ""
    pl = ctx.options.get("ports")
    expected = {urlsplit(ctx.target).port or (443 if ctx.target.startswith("https") else 80)} | set(ctx.options.get("expected_ports", []))
    ctx.shared["open_ports"] = await ports.run(ctx, host, pl, expected)


async def m_crawl(ctx: ScanContext) -> None:
    await _ensure_root(ctx)
    result = await crawler.crawl(ctx, ctx.target, max_pages=ctx.options.get("max_pages", 40),
                                 **crawl_kwargs(ctx.options))
    # From this point the inventory exists and can gate test dispatch.  The
    # planner is deliberately not allowed to suppress its own discovery inputs.
    ctx.shared["plan_enforcement"] = True
    ctx.shared["crawl_result"] = result
    # Normalise the discovered endpoints into the shared insertion-point model.
    from .web.insertions import count_points, discover_points
    points = discover_points(ctx.shared.get("endpoints") or [])
    ctx.shared["insertion_points"] = [p.to_dict() for p in points]
    ctx.shared["insertion_points_summary"] = {**count_points(points), "total": len(points)}


async def m_web_checks(ctx: ScanContext) -> None:
    base = ctx.target
    eps = ctx.shared.get("endpoints", [])
    await ctx.guarded("WEB-HTTPS-001", checks.check_https_redirect, ctx, base)
    await ctx.guarded("WEB-METH-001", checks.check_methods, ctx, base)
    await ctx.guarded("WEB-CORS-001", checks.check_cors, ctx, base)
    await ctx.guarded("WEB-EXPOSE-001", checks.check_exposure, ctx, base)
    await ctx.guarded("WEB-XSS-001", checks.check_reflection, ctx, eps)
    await ctx.guarded("WEB-SQLI-001", checks.check_sqli_indicator, ctx, eps)
    await ctx.guarded("WEB-REDIR-001", checks.check_open_redirect, ctx, eps)


async def m_browser(ctx: ScanContext) -> None:
    """Optional browser discovery; reports unavailable without a real engine."""
    ctx.shared["browser_result"] = await browser.run(ctx)


async def m_js(ctx: ScanContext) -> None:
    await js.run(ctx, ctx.shared.get("scripts", []))


async def m_api(ctx: ScanContext) -> None:
    await webapi.run(ctx, ctx.target)


async def m_wordpress(ctx: ScanContext) -> None:
    await _ensure_root(ctx)
    providers = build_providers(ctx.options)
    latest = ctx.options.get("latest_core")
    if latest is None and not ctx.options.get("offline") and not get_settings().intel_offline:
        latest = await wp_engine.latest_core_version()
    await wp_engine.assess(ctx, ctx.target, providers, latest)


PHP_RULE_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


def _relative_source(path: str, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(path).name


def _source_meta(path: str, root: Path, line: int, rule_id: str, function: str = "") -> dict:
    rel = _relative_source(path, root)
    return {"file": rel, "line": line, "column": None, "function": function,
            "category": "static-rule", "rule": rule_id,
            "call_chain": [], "data_flow": [],
            "root_cause_key": f"{rule_id}|{rel}|{line}|{function}",
            "provenance": "OBSERVED"}


def report_source(ctx: ScanContext, paths: list[str]) -> list[Finding]:
    produced: list[Finding] = []
    ran: dict[str, int] = {}
    for p in paths:
        root = Path(p)
        if not root.exists():
            continue
        for fa in phpscan.analyze_path(root):
            ctx.graph.upsert("source_file", fa.path, source="php-analysis", handlers=len(fa.ajax), rest_routes=len(fa.rest_routes), shortcodes=fa.shortcodes)
            for h in fa.ajax:
                ctx.graph.upsert("endpoint", f"AJAX {h['hook']}", source="php-analysis", parent=ctx.graph.find("source_file", fa.path).id, public=h["public"])
            for r in fa.rest_routes:
                ctx.graph.upsert("endpoint", f"REST {r['namespace']}{r['route']}", source="php-analysis", parent=ctx.graph.find("source_file", fa.path).id, methods=r["methods"])
            root = Path(p)
            for f in fa.findings:
                sev = PHP_RULE_SEV[f.severity]
                produced.append(ctx.report(Finding(rule_id=f.rule_id, title=f.title, asset=fa.path, component=f"{f.function}:{f.line}", category="php-static", observation=f.detail,
                                   evidence=[Evidence(kind="source_snippet", summary=f"{fa.path}:{f.line} in {f.function}()", detail=f.snippet, source=f"{fa.path}:{f.line}")],
                                   state=State.POTENTIAL if sev != Severity.INFO else State.INFORMATIONAL, confidence=Confidence.LOW, severity=sev, domain="wordpress",
                                   source=_source_meta(fa.path, root, f.line, f.rule_id, f.function))))
                ran[f.rule_id] = ran.get(f.rule_id, 0) + 1
    for rid in [t.id for t in REGISTRY.by_domain("wordpress") if t.id.startswith("WP-PHP") and t.implemented]:
        ctx.mark(rid, "executed", "", ran.get(rid, 0))
    return produced


def source_module(ctx: ScanContext) -> None:
    paths = ctx.options.get("source_paths", [])
    if not paths:
        for t in REGISTRY.tests.values():
            if t.implemented and (t.id.startswith(("WP-PHP", "SRC-", "IAC-", "CI-")) or t.id == "CLOUD-IAM-001"):
                ctx.mark(t.id, "skipped", "no source_paths supplied")
        return
    source_findings: list[Finding] = report_source(ctx, paths)
    py: dict[str, int] = {}
    for p in paths:
        root = Path(p)
        for f in python_ast.analyze_dir(p):
            sev = PHP_RULE_SEV[f.severity]
            ctx.graph.upsert("source_file", f.file, source="python-ast")
            source_findings.append(ctx.report(Finding(rule_id=f.rule_id, title=f.title, asset=f.file, component=f"{f.line}", category="sast-python", observation=f.title,
                               evidence=[Evidence(kind="source_snippet", summary=f"{f.file}:{f.line}", detail=f.snippet, source=f"{f.file}:{f.line}")],
                               state=State.POTENTIAL, confidence=Confidence.LOW, severity=sev,
                               source=_source_meta(f.file, root, f.line, f.rule_id, f.function))))
            py[f.rule_id] = py.get(f.rule_id, 0) + 1
        sec = secret_scan.scan_dir(p)
        for s in sec:
            source_findings.append(ctx.report(Finding(rule_id="SRC-SEC-001", title=f"{s['kind']} in source", asset=s["file"], component=str(s["line"]), category="secrets",
                               observation="Pattern match; value redacted and never used.", evidence=[Evidence(kind="source_snippet", summary=f"{s['kind']} at line {s['line']}", detail="[redacted]", source=f"{s['file']}:{s['line']}")],
                               state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=PHP_RULE_SEV[s["severity"]],
                               source=_source_meta(s["file"], root, s["line"], "SRC-SEC-001"))))
        py["SRC-SEC-001"] = py.get("SRC-SEC-001", 0) + len(sec)
        for f in iac.analyze_path(p):
            source_findings.append(ctx.report(Finding(rule_id=f["rule_id"], title=f["title"], asset=f["file"], component=str(f["line"]), category="config-review", observation=f["title"],
                               evidence=[Evidence(kind="source_snippet", summary=f"{f['file']}:{f['line']}", detail=f["title"], source=f"{f['file']}:{f['line']}")],
                               state=State.CONFIRMED, confidence=Confidence.HIGH, severity=PHP_RULE_SEV[f["severity"]],
                               source=_source_meta(f["file"], root, f["line"], f["rule_id"]))))
            py[f["rule_id"]] = py.get(f["rule_id"], 0) + 1
    for t in REGISTRY.tests.values():
        if t.implemented and (t.id.startswith(("SRC-PY", "SRC-SEC", "IAC-", "CI-")) or t.id == "CLOUD-IAM-001"):
            ctx.mark(t.id, "executed", "", py.get(t.id, 0))
    ctx.mark("SCA-DEP-001", "skipped", "SCA runs via `apex sca` (needs OSV network access)")

    # The semantic research run is also the source of structured data-flow
    # evidence.  It is performed once and emitted only when research findings
    # are enabled, avoiding duplicate analysis.
    from .research.runner import emit_research_run, run_research
    try:
        research_run = run_research(paths, wordpress=bool(ctx.options.get("enable_research")))
    except Exception as exc:
        research_run = None
        ctx.log.warning("source research failed: %s", exc)
        ctx.shared.setdefault("source_errors", []).append(f"semantic research failed: {type(exc).__name__}: {exc}")
    if research_run is not None and ctx.options.get("enable_research"):
        emit_research_run(ctx, research_run)
        # Research findings carry their own source metadata; include them in the
        # source map and genealogy.
        for stored in ctx.store.all():
            if isinstance(stored.source, dict) and stored.source.get("file"):
                if stored not in source_findings:
                    source_findings.append(stored)

    from .source_intel import build_source_intelligence, refresh_all
    from .source_intel.persistence import attach_roots, load_previous
    previous = load_previous(ctx.engine, paths)
    source_map, candidates = build_source_intelligence(
        paths, previous=previous, existing_findings=source_findings,
        flows=research_run.flow_details if research_run is not None else [],
    )
    counts: dict[str, int] = {}
    for cand in candidates:
        stored = ctx.report(cand)
        source_findings.append(stored)
        counts[cand.rule_id] = counts.get(cand.rule_id, 0) + 1
    refresh_all(source_map, source_findings)
    attach_roots(source_map, paths)
    ctx.shared["source_intelligence"] = source_map
    for rid in ("SRC-BUG-001", "SRC-BUG-002", "SRC-BUG-003", "SRC-SEC-002", "SRC-SEC-003"):
        ctx.mark(rid, "executed", "", counts.get(rid, 0))


async def m_source(ctx: ScanContext) -> None:
    source_module(ctx)


async def m_research(ctx: ScanContext) -> None:
    from .research.runner import report_research
    report_research(ctx)


LIVE_AND_CONFIG = {"DB-REDIS-001", "DB-MONGO-001", "DB-ES-001"}
SEV_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}
STATE_MAP = {"CONFIRMED": State.CONFIRMED, "POTENTIAL": State.POTENTIAL, "INFORMATIONAL": State.INFORMATIONAL}


def _run_artifact_reviewer(ctx: ScanContext, tid: str, paths: list[str]) -> int:
    reg = REGISTRY.get(tid)
    try:
        status, issues = art.run_reviewer(tid, paths, ctx.options)
    except Exception as e:
        ctx.mark(tid, "failed", f"{type(e).__name__}: {e}")
        return 0
    if status == "not_applicable":
        ctx.mark(tid, "not_applicable", art.notes(art.REVIEWERS[tid](paths, ctx.options)) or "artifact is not of the applicable kind")
        return 0
    for i in issues:
        st = STATE_MAP.get(i.state, State.POTENTIAL)
        ctx.report(Finding(rule_id=tid, title=i.title, asset=i.file or ", ".join(map(str, paths))[:200], component=i.component, category=reg.category, domain=reg.domain, observation=i.detail,
                           evidence=[Evidence(kind="source_snippet", summary=f"{i.file}:{i.line}" if i.line else i.file, detail=i.snippet[:300], source=f"{i.file}:{i.line}" if i.line else i.file)],
                           state=st, confidence=Confidence.HIGH if st == State.CONFIRMED else Confidence.MEDIUM, severity=SEV_MAP.get(i.severity, Severity.INFO) if st != State.INFORMATIONAL else Severity.INFO))
    return len(issues)


async def m_artifacts(ctx: ScanContext) -> None:
    """Runs reviewers explicitly mapped via options.artifacts {test_id: [paths]}. Tests without a mapping are marked skipped."""
    mapping: dict[str, list[str]] = dict(ctx.options.get("artifacts") or {})
    for tid in sorted(art.REVIEWERS):
        if tid not in REGISTRY.tests or not REGISTRY.get(tid).implemented:
            continue
        if tid in mapping:
            if not ctx.test_allowed(tid):
                continue
            prior = next((r.findings for r in reversed(ctx.runs) if r.test_id == tid and r.status == "executed"), 0)
            before = len(ctx.runs)
            n = _run_artifact_reviewer(ctx, tid, mapping[tid])
            if len(ctx.runs) == before:          # reviewer ran (not marked failed / not_applicable)
                ctx.mark(tid, "executed", "", n + prior)
        elif tid not in LIVE_AND_CONFIG:
            ctx.mark(tid, "skipped", "no options.artifacts entry supplied for this test")


async def m_web_active(ctx: ScanContext) -> None:
    await webactive.run(ctx)


async def m_api_authz(ctx: ScanContext) -> None:
    await api_authz.run(ctx)


async def m_services(ctx: ScanContext) -> None:
    await live_services.run(ctx)


async def m_appmap(ctx: ScanContext) -> None:
    """Build the integrated inventory and graphs from recorded observations."""
    inventory = appmap.build(ctx)
    inventory["plan"] = planning.build(ctx, inventory)
    inventory["insertion_points_summary"] = ctx.shared.get("insertion_points_summary") or {}
    ctx.shared["application_map"] = inventory


async def m_attack_paths(ctx: ScanContext) -> None:
    """Compose recorded findings into ranked attack-path hypotheses (no requests)."""
    from .paths.engine import build

    result = build(ctx)
    ctx.shared["attack_paths"] = result
    counts = result["counts"]
    if not counts["eligible_findings"]:
        ctx.mark("PATH-CHAIN-001", "not_applicable", "no confirmed or potential findings to compose")
        return
    detail = (f"{counts['paths']} path(s) from {counts['eligible_findings']} eligible finding(s); "
              f"{counts['confirmed']} confirmed-link and {counts['potential']} potential-link path(s)")
    ctx.mark("PATH-CHAIN-001", "executed", detail, counts["paths"])


async def m_nuclei(ctx: ScanContext) -> None:
    await nuclei_adapter.run(ctx)


async def m_vpi(ctx: ScanContext) -> None:
    from .vpi.scanner import run as run_vpi
    await run_vpi(ctx)


MODULES: dict[str, Module] = {
    "dns": Module("dns", m_dns),
    "http": Module("http", m_http),
    "tls": Module("tls", m_tls, optional_deps=["http"]),
    "ports": Module("ports", m_ports, optional_deps=["http"]),
    "crawl": Module("crawl", m_crawl, depends_on=["http"]),
    "browser": Module("browser", m_browser, depends_on=["crawl"]),
    "web_checks": Module("web_checks", m_web_checks, depends_on=["crawl"]),
    "js": Module("js", m_js, depends_on=["crawl"]),
    "api": Module("api", m_api, depends_on=["crawl"], optional_deps=["js"]),
    "wordpress": Module("wordpress", m_wordpress, depends_on=["http"], optional_deps=["crawl"]),
    "source": Module("source", m_source),
    "research": Module("research", m_research),
    "web_active": Module("web_active", m_web_active, depends_on=["crawl"]),
    "api_authz": Module("api_authz", m_api_authz, depends_on=["crawl"], optional_deps=["js"]),
    "services": Module("services", m_services),
    "appmap": Module("appmap", m_appmap, depends_on=["crawl"], optional_deps=["js", "api", "api_authz", "wordpress", "source"]),
    "artifacts": Module("artifacts", m_artifacts, optional_deps=["services", "source"]),
    "nuclei": Module("nuclei", m_nuclei, optional_deps=["http"]),
    "attack_paths": Module("attack_paths", m_attack_paths, depends_on=["appmap"]),
    "edge_research": Module("edge_research", m_edge_research),
    "vpi": Module("vpi", m_vpi, optional_deps=["api_authz", "appmap"]),
}


def select_modules(profile: str, engine: Engine | None, ctx_ref: dict, extra: list[str] | None = None) -> list[Module]:
    names = PROFILES[profile] if profile in PROFILES else extra or []
    chosen = set(names)
    mods = []
    for n in names:
        m = MODULES[n]
        fn = m.fn

        async def wrapped(ctx, _fn=fn):
            await _fn(ctx)
            if engine is not None:
                store.checkpoint(engine, ctx)
        mods.append(Module(m.name, wrapped, [d for d in m.depends_on if d in chosen], [d for d in m.optional_deps if d in chosen], m.timeout))
    return mods


async def run_scan(target: str, scope: Scope, profile: str = "web", options: dict | None = None, engine: Engine | None = None, scan_id: str | None = None,
                   transport: httpx.AsyncBaseTransport | None = None, resume: bool = False, project_id: int | None = None,
                   modules: list[str] | None = None, manifest: dict | None = None) -> dict:
    """Run a scan.  `modules` (scan-as-code) selects an explicit module list; `profile` is then only a label."""
    catalogue.load()
    options = dict(options or {})
    crawl_base = options.pop("_crawl_profile", None)
    if modules is None and profile not in PROFILES:
        raise ValueError(f"unknown profile {profile}; choose from {sorted(PROFILES)}")
    if modules is not None:
        unknown = [m for m in modules if m not in MODULES]
        if unknown:
            raise ValueError(f"unknown modules {unknown}")
    options = resolve_options(crawl_base or profile if modules is not None else profile, options)
    scope.require_authorization()
    if profile not in ("source", "research") and not (modules is not None and set(modules) <= {"source", "research", "artifacts"}):
        scope.check_url(target)   # target itself must be in scope
    s = get_settings()
    scan_id = scan_id or uuid.uuid4().hex[:12]
    engine = engine or make_engine()
    migrate(engine)
    audit_fn = lambda ev, d: db_audit(engine, scan_id, ev, d)
    prior_done: set[str] = set()
    if resume:
        prev = store.load_scan(engine, scan_id)
        if not prev:
            raise ValueError("unknown scan to resume")
        prior_done = {m["module"] for m in prev["modules"] if m["status"] == "done"}
        if modules is None and (prev.get("config") or {}).get("modules"):
            modules = prev["config"]["modules"]
    else:
        store.create_scan(engine, scan_id, target, profile, scope.model_dump_json(), {"options": {k: v for k, v in options.items() if k not in ("resolver", "identities")}, "profile": profile, "modules": modules, "crawl_profile": crawl_base}, __version__, project_id)
        if manifest is not None:
            from .scanascode import manifest as _mf
            _mf.save(engine, scan_id, manifest)
        audit_fn("scan_started", {"target": target, "profile": profile, "authorized_by": scope.authorization.authorized_by, "reference": scope.authorization.reference, "mode": scope.mode.name})
    budget = ResourceBudget(scope.max_requests_per_target,
                            audit=audit_fn if options.get("audit_requests") else None)
    client = ScopedClient(scope, options.get("user_agent") or s.user_agent, options.get("request_timeout", s.request_timeout),
                          audit=audit_fn if options.get("audit_requests") else None, transport=transport,
                          verify=not options.get("insecure_tls", False),
                          max_body=int(options.get("max_response_size", 512_000)), budget=budget)
    ctx = ScanContext(scan_id=scan_id, target=target, scope=scope, client=client,
                      options=options, engine=engine, budget=budget)
    oast_provider = None
    oast_cfg = options.get("oast")
    if oast_cfg:
        from .oast import LocalOASTProvider
        cfg = oast_cfg if isinstance(oast_cfg, dict) else {}
        if cfg.get("mode", "local") == "local":
            oast_provider = LocalOASTProvider(
                ttl=float(cfg.get("ttl", 300)), retention=float(cfg.get("retention", 600)))
            ctx.oast = oast_provider
            ctx.shared["oast_availability"] = oast_provider.availability()
    if resume:
        prev = store.load_scan(engine, scan_id)
        ctx.graph = AssetGraph.from_json(prev["graph"])
        ctx.shared.update(prev["state"])
        ctx.runs += [TestRun(test_id=r["test_id"], status=r["status"], detail=r["detail"], findings=r["findings"]) for r in prev["test_runs"]]
        for f in prev["findings"]:
            ctx.store.add(Finding(**f))
    orch = Orchestrator(select_modules(profile, engine, {}, extra=modules) if modules is None else select_modules("__explicit__", engine, {}, extra=modules), engine=engine)
    ACTIVE_RUNNING[scan_id] = orch
    ACTIVE_CLIENTS[scan_id] = client
    watchdog = None
    if options.get("max_duration_seconds"):
        async def _duration_guard(limit: float) -> None:
            await asyncio.sleep(limit)
            audit_fn("duration_budget_exceeded", {"limit_seconds": limit})
            orch.cancel()
        watchdog = asyncio.create_task(_duration_guard(float(options["max_duration_seconds"])))
    async def _control_poll() -> None:
        # Persistent run control: state lives in the database, so pause/resume/throttle
        # issued from the API, CLI or another process is honoured by this scan.
        from .scanascode.store import get_control
        applied: tuple = (False, None)
        while True:
            await asyncio.sleep(0.4)
            try:
                c = get_control(engine, scan_id)
                want = (c["state"] == "paused", c["rps"])
                if want != applied:
                    client.paused = want[0]
                    if want[1]:
                        client.set_rate(min(float(want[1]), client.max_rps))
                    audit_fn("run_control_applied", {"paused": want[0], "rps": want[1]})
                    applied = want
            except Exception:  # control polling must never kill a scan
                log.exception("control poll failed")
    poller = asyncio.create_task(_control_poll())
    status, err = "completed", None
    try:
        res = await orch.run(ctx, resume_done=prior_done)
        if any(v == "cancelled" for v in res.values()):
            status = "cancelled"
        elif any(v == "failed" for v in res.values()):
            status = "completed_with_errors"
    except Exception as e:
        status, err = "failed", f"{type(e).__name__}: {e}"
        log.exception("scan failed")
    finally:
        poller.cancel()
        if watchdog is not None:
            watchdog.cancel()
        if oast_provider is not None:
            oast_provider.stop()
        ACTIVE_RUNNING.pop(scan_id, None)
        ACTIVE_CLIENTS.pop(scan_id, None)
        await client.aclose()
        store.checkpoint(engine, ctx)
        store.finish_scan(engine, scan_id, status, err)
        audit_fn("scan_finished", {"status": status, "errors": orch.errors})
    out = store.load_scan(engine, scan_id)
    out["module_errors"] = orch.errors
    out["coverage"] = coverage(REGISTRY, ctx.runs)
    return out


def cancel_scan(scan_id: str) -> bool:
    o = ACTIVE_RUNNING.get(scan_id)
    if o:
        o.cancel()
        return True
    return False
