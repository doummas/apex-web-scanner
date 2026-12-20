"""Nuclei integration: safe selection of default templates, linting + running of custom templates.
Requires the external `nuclei` binary (ProjectDiscovery, MIT) and a template directory. Neither is bundled.
Every request nuclei makes is bounded by APEX scope (target pre-checked, results post-filtered, rate/concurrency taken
from the scope). Nuclei itself resolves its own network I/O, so APEX cannot see its individual requests; this is
documented in docs/NUCLEI.md."""
from __future__ import annotations
import asyncio, json, os, re, shutil
from pathlib import Path
from urllib.parse import urlsplit
import yaml
from .core.context import ScanContext
from .core.findings import Finding, Evidence, Severity, State, Confidence
from .core.scope import Mode, EMERGENCY, ScopeViolation

DENY_TAGS = {"dos", "fuzz", "intrusive", "bruteforce", "brute-force", "default-login", "default-logins", "destructive", "oast", "rce", "sqli", "lfi", "ssrf", "xxe", "ssti", "fileupload"}
DEFAULT_SUBDIRS = ["http/technologies", "http/exposures", "http/misconfiguration", "http/exposed-panels"]
PASSIVE_TAGS = {"tech", "exposure", "exposures", "misconfig", "misconfiguration", "detect", "panel", "config"}
BAD_PROTOCOLS = {"code", "javascript", "headless", "file", "tcp", "network", "websocket", "whois", "flow"}
SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO, "unknown": Severity.INFO}
SENSITIVE_TAGS = {"token", "secrets", "keys", "config", "backup", "logs", "disclosure"}


def nuclei_bin() -> str | None:
    p = os.environ.get("APEX_NUCLEI_BIN")
    if p and os.access(p, os.X_OK):
        return p
    return shutil.which("nuclei")


def templates_dir(opts: dict | None = None) -> Path | None:
    for c in ((opts or {}).get("nuclei_templates"), os.environ.get("APEX_NUCLEI_TEMPLATES"), str(Path.home() / "nuclei-templates")):
        if c and Path(c).is_dir():
            return Path(c)
    return None


def lint_template(path: Path, allow_denied: bool = False) -> list[str]:
    """Return a list of reasons the template is rejected; empty list means acceptable."""
    try:
        doc = yaml.safe_load(path.read_text(errors="replace"))
    except Exception as e:
        return [f"YAML parse error: {type(e).__name__}"]
    if not isinstance(doc, dict):
        return ["not a YAML mapping"]
    out = []
    if not doc.get("id"):
        out.append("missing id")
    info = doc.get("info")
    if not isinstance(info, dict) or not info.get("name"):
        out.append("missing info.name")
    tags = info.get("tags", "") if isinstance(info, dict) else ""
    taglist = {t.strip().lower() for t in (tags if isinstance(tags, list) else str(tags).split(","))} - {""}
    if not allow_denied and taglist & DENY_TAGS:
        out.append("denied tags: " + ",".join(sorted(taglist & DENY_TAGS)))
    for k in BAD_PROTOCOLS:
        if k in doc:
            out.append(f"protocol '{k}' is not allowed")
    if not any(k in doc for k in ("http", "requests", "dns", "ssl")):
        out.append("no http/dns/ssl section")
    raw = path.read_text(errors="replace")
    if re.search(r"interactsh|oast\.", raw, re.I):
        out.append("uses out-of-band (OAST) interaction")
    for sect in (doc.get("http") or doc.get("requests") or []):
        if not isinstance(sect, dict):
            continue
        for p in sect.get("path") or []:
            if re.match(r"https?://", str(p)) and not str(p).startswith(("{{BaseURL}}", "{{RootURL}}", "{{Hostname}}")):
                out.append(f"absolute foreign URL {p}")
        for r in sect.get("raw") or []:
            if re.search(r"^Host:\s*(?!\{\{)", str(r), re.M):
                out.append("raw request pins a foreign Host")
        if sect.get("attack") or sect.get("payloads"):
            out.append("payload/attack (brute-force style) sections are not allowed")
        if sect.get("redirects") and sect.get("max-redirects", 0) > 0 and not sect.get("host-redirects"):
            pass
    return out


def collect_templates(paths: list[str | Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_file() and p.suffix in (".yaml", ".yml"):
            out.append(p)
        elif p.is_dir():
            out += sorted(q for q in p.rglob("*") if q.suffix in (".yaml", ".yml"))
    return out


def _redact(s: str) -> str:
    s = re.sub(r"(?i)(password|secret|token|key|authorization)([\"'=:\s]+)[^\s\"',;]{4,}", r"\1\2[redacted]", s)
    return s[:120]


async def _run_nuclei(ctx: ScanContext, args: list[str], timeout: float) -> tuple[list[dict], str]:
    binp = nuclei_bin()
    proc = await asyncio.create_subprocess_exec(binp, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                                                 env={**os.environ, "NO_COLOR": "1", "HOME": os.environ.get("HOME", "/tmp")})
    rows: list[dict] = []
    err = ""

    async def reader():
        assert proc.stdout
        async for line in proc.stdout:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass

    async def watch():
        while proc.returncode is None:
            if EMERGENCY.is_set():
                proc.kill()
                return
            await asyncio.sleep(0.2)
    tasks = [asyncio.ensure_future(reader()), asyncio.ensure_future(watch())]
    try:
        await asyncio.wait_for(proc.wait(), timeout)
    except asyncio.TimeoutError:
        err = f"nuclei exceeded {timeout:.0f}s and was killed"
        proc.kill()
    except asyncio.CancelledError:
        proc.kill()
        raise
    finally:
        await asyncio.sleep(0.05)
        for t in tasks:
            t.cancel()
        if proc.stderr and proc.returncode is not None:
            try:
                err = err or (await proc.stderr.read())[-400:].decode(errors="replace")
            except Exception:
                pass
    return rows, err


def _base_args(ctx: ScanContext) -> list[str]:
    sc = ctx.scope
    return ["-jsonl", "-silent", "-no-color", "-duc", "-ni", "-or", "-type", "http,dns,ssl", "-rl", str(max(1, int(sc.max_rps))), "-c", str(sc.max_concurrency),
            "-timeout", "8", "-retries", "0", "-mhe", "20", "-u", ctx.target]


async def _verify(ctx: ScanContext, url: str) -> int | None:
    try:
        r = await ctx.client.get(url)
        return r.status
    except Exception:
        return None


async def _to_findings(ctx: ScanContext, rule: str, rows: list[dict], origin: str) -> int:
    n, seen = 0, set()
    for row in rows:
        url = row.get("matched-at") or row.get("host") or ""
        tid = row.get("template-id", "?")
        if url.startswith("http"):
            try:
                ctx.scope.check_url(url)
            except ScopeViolation:
                ctx.log.warning("nuclei result %s out of scope, dropped", url)
                continue
        key = (tid, url, row.get("matcher-name"))
        if key in seen:
            continue
        seen.add(key)
        info = row.get("info") or {}
        tags = info.get("tags") or []
        tags = tags if isinstance(tags, list) else str(tags).split(",")
        tagset = {t.lower() for t in tags}
        sev = SEV.get(str(info.get("severity", "info")).lower(), Severity.INFO)
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        cves = [cves] if isinstance(cves, str) else cves
        ev = [Evidence(kind="http_exchange", summary=f"nuclei template {tid} matched" + (f" (matcher {row['matcher-name']})" if row.get("matcher-name") else ""), detail=f"{row.get('type', 'http')} {url}", source=url or origin, independent_key=f"nuclei:{tid}:{url}")]
        state, conf = State.POTENTIAL, Confidence.MEDIUM
        if row.get("type") == "http" and url.startswith("http") and tagset & PASSIVE_TAGS and not tagset & DENY_TAGS and not cves:
            st = await _verify(ctx, url)
            if st is not None and 200 <= st < 400:
                ev.append(Evidence(kind="http_exchange", summary=f"APEX independent re-request -> {st}", detail=f"GET {url}", source=url, independent_key=f"recheck:{url}"))
                state, conf = State.CONFIRMED, Confidence.HIGH
        ext = row.get("extracted-results") or []
        if ext and not tagset & SENSITIVE_TAGS:
            ev.append(Evidence(kind="note", summary="extracted: " + "; ".join(_redact(str(x)) for x in ext[:3]), detail="", source=url or origin))
        elif ext:
            ev.append(Evidence(kind="note", summary=f"{len(ext)} extracted value(s) withheld (sensitive-tagged template)", detail="", source=url or origin))
        f = Finding(rule_id=rule, title=info.get("name") or tid, asset=origin, component=tid, category="nuclei",
                    observation=((info.get("description") or "").strip()[:400] or f"Template {tid} matched.") + " A template match is not exploitation; template quality is the template author's.",
                    evidence=ev, state=state, confidence=conf, severity=sev if state != State.INFORMATIONAL else Severity.INFO,
                    cve=[str(c) for c in cves], limitations="Result produced by a third-party template engine; APEX verified reachability only." if state == State.CONFIRMED else "Unverified template match.")
        ctx.report(f)
        n += 1
    return n


async def run_default(ctx: ScanContext) -> None:
    tid = "NUC-DEFAULT-001"
    if not ctx.test_allowed(tid):
        return
    if ctx.options.get("nuclei_default") is False:
        ctx.mark(tid, "skipped", "options.nuclei_default=false")
        return
    if not nuclei_bin():
        ctx.mark(tid, "blocked", "nuclei binary not found (set APEX_NUCLEI_BIN or install via scripts/install_nuclei.sh)")
        return
    td = templates_dir(ctx.options)
    if td is None:
        ctx.mark(tid, "blocked", "no nuclei template directory (set options.nuclei_templates or APEX_NUCLEI_TEMPLATES)")
        return
    ctx.scope.check_url(ctx.target)
    lab = ctx.scope.mode == Mode.LAB_ONLY
    ids = ctx.options.get("nuclei_ids")
    args = _base_args(ctx)
    if ids:
        args += ["-id", ",".join(ids), "-t", str(td)]
    else:
        subs = [td / s for s in (ctx.options.get("nuclei_subdirs") or DEFAULT_SUBDIRS)]
        subs = [s for s in subs if s.exists()]
        if not subs:
            ctx.mark(tid, "blocked", "template directory has none of the expected subdirectories")
            return
        for s in subs:
            args += ["-t", str(s)]
    if not lab:
        args += ["-etags", ",".join(sorted(DENY_TAGS))]
    rows, err = await _run_nuclei(ctx, args, float(ctx.options.get("nuclei_timeout", 300)))
    n = await _to_findings(ctx, "NUC-DEFAULT-001", rows, ctx.target)
    if err and not rows and "killed" in err:
        ctx.mark(tid, "failed", err)
    else:
        ctx.mark(tid, "executed", f"{len(rows)} raw result(s)", n)


async def run_custom(ctx: ScanContext) -> None:
    tid = "NUC-CUSTOM-001"
    if not ctx.test_allowed(tid):
        return
    paths = ctx.options.get("nuclei_custom_templates") or []
    if not paths:
        ctx.mark(tid, "skipped", "no options.nuclei_custom_templates supplied")
        return
    if not nuclei_bin():
        ctx.mark(tid, "blocked", "nuclei binary not found (set APEX_NUCLEI_BIN or install via scripts/install_nuclei.sh)")
        return
    ctx.scope.check_url(ctx.target)
    ok, rejected = [], {}
    for t in collect_templates(paths):
        probs = lint_template(t, allow_denied=False)
        if probs:
            rejected[str(t)] = probs
        else:
            ok.append(t)
    for p, why in rejected.items():
        ctx.log.warning("custom template rejected %s: %s", p, why)
    if not ok:
        ctx.mark(tid, "blocked", "no custom template passed the linter: " + "; ".join(f"{Path(p).name}: {', '.join(w)}" for p, w in list(rejected.items())[:5]))
        return
    args = _base_args(ctx)
    for t in ok:
        args += ["-t", str(t)]
    rows, err = await _run_nuclei(ctx, args, float(ctx.options.get("nuclei_timeout", 300)))
    n = await _to_findings(ctx, "NUC-CUSTOM-001", rows, ctx.target)
    detail = f"{len(ok)} template(s) run, {len(rejected)} rejected by linter" + (f" ({', '.join(Path(p).name for p in rejected)})" if rejected else "")
    ctx.mark(tid, "failed" if (err and "killed" in err) else "executed", detail, n)


async def run(ctx: ScanContext) -> None:
    await run_default(ctx)
    await run_custom(ctx)
