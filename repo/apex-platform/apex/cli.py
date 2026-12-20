"""APEX command line. Every network-touching command requires explicit scope and an authorization attestation."""
from __future__ import annotations
import asyncio, json, sys
from pathlib import Path
from typing import List, Optional
import typer
from rich.console import Console
from rich.table import Table

from . import __version__, catalogue
from .core.registry import REGISTRY, REGISTRY_VERSION
from .core.scope import Scope, AuthorizationProfile, Mode, trigger_emergency_stop

app = typer.Typer(help="APEX - authorized security assessment platform", no_args_is_help=True)
intel_app = typer.Typer(help="Vulnerability intelligence helpers")
lab_app = typer.Typer(help="Local vulnerable laboratory")
app.add_typer(intel_app, name="intel")
app.add_typer(lab_app, name="lab")
source_app = typer.Typer(help="Source intelligence projects, snapshots and re-analysis")
app.add_typer(source_app, name="source")
vpi_app = typer.Typer(help="Vulnerability Pattern Intelligence: sources, normalization, rule proposals and review")
app.add_typer(vpi_app, name="vpi")
console = Console()


def _scope(allow_domain, allow_cidr, exclude, rps, mode, authorized_by, reference, attest, ports=None, concurrency=4) -> Scope:
    if not attest:
        console.print("[red]Refusing to run: pass --i-am-authorized to attest you are authorized to test this target.[/red]")
        raise typer.Exit(2)
    if not authorized_by:
        console.print("[red]--authorized-by is required[/red]")
        raise typer.Exit(2)
    if not allow_domain and not allow_cidr:
        console.print("[red]No scope given.[/red] APEX never infers scope from the target. Add the exact host(s) you are authorized to test, for example:\n"
                      "  --allow-domain example.org   (add --allow-domain www.example.org for other hostnames you own)\n"
                      "  --allow-cidr 203.0.113.0/24")
        raise typer.Exit(2)
    if mode.upper() not in Mode.__members__:
        console.print(f"[red]Unknown mode {mode!r}; choose from {', '.join(Mode.__members__)}[/red]")
        raise typer.Exit(2)
    ex_cidr = [x for x in exclude if "/" in x]
    try:
        return _build_scope(allow_domain, allow_cidr, exclude, ex_cidr, ports, mode, rps, concurrency, authorized_by, reference)
    except ValueError as e:
        console.print(f"[red]Invalid scope: {str(e).splitlines()[-1] if str(e) else e}[/red]")
        raise typer.Exit(2)


def _build_scope(allow_domain, allow_cidr, exclude, ex_cidr, ports, mode, rps, concurrency, authorized_by, reference) -> Scope:
    return Scope(allow_domains=list(allow_domain), allow_cidrs=list(allow_cidr), exclude_domains=[x for x in exclude if "/" not in x], exclude_cidrs=ex_cidr,
                 allow_ports=ports or None, mode=Mode[mode.upper()], max_rps=rps, max_concurrency=concurrency,
                 authorization=AuthorizationProfile(authorized_by=authorized_by, reference=reference, confirmed=True))


def _print_scan(r: dict) -> None:
    console.print(f"Scan {r['id']} status [bold]{r['status']}[/bold], {len(r['findings'])} findings")
    t = Table("State", "Sev", "Conf", "Rule", "Title")
    order = {"CONFIRMED": 0, "POTENTIAL": 1, "INFORMATIONAL": 2}
    for f in sorted(r["findings"], key=lambda f: (order.get(f["state"], 9), f["rule_id"])):
        t.add_row(f["state"], f["severity"], f["confidence"], f["rule_id"], f["title"][:80])
    console.print(t)
    tot = r["coverage"]["totals"]
    console.print(f"Coverage: executed {tot['executed']} of applicable implemented tests; not run {tot['not_run']}; N/A {tot['not_applicable']}; "
                  f"registered but unimplemented {tot['registered'] - tot['implemented']}. No findings does not mean secure.")
    if r.get("module_errors"):
        console.print(f"[yellow]Module errors: {r['module_errors']}[/yellow]")


def _run(target, scope, profile, options, db, out, fmt):
    from .scanner import run_scan
    from .db import make_engine
    from .reporting import render
    eng = make_engine(db) if db else None
    from .core.scope import OutOfScope
    try:
        r = asyncio.run(run_scan(target, scope, profile, options, engine=eng))
    except (OutOfScope, ValueError) as e:
        console.print(f"[red]Scan not started: {e}[/red]")
        raise typer.Exit(2)
    _print_scan(r)
    for ff in fmt:
        body, _ = render(r, ff)
        if out:
            Path(out).mkdir(parents=True, exist_ok=True)
            p = Path(out) / f"apex-{r['id']}.{ 'sarif' if ff == 'sarif' else ff}"
            if isinstance(body, bytes):
                p.write_bytes(body)
            else:
                p.write_text(body)
            console.print(f"wrote {p}")
    return r


@app.command()
def scan(target: Optional[str] = typer.Argument(None, help="Target URL, e.g. https://example.org (optional with --config)"),
         config: Optional[Path] = typer.Option(None, "--config", help="Scan-as-code YAML/JSON file; flags below then only fill gaps for --plan"),
         plan: bool = typer.Option(False, "--plan", help="Dry-run: show the exact plan. Sends no network traffic"),
         explain: bool = typer.Option(False, "--explain", help="Show every effective setting and the layer that set it (implies --plan output)"),
         as_json: bool = typer.Option(False, "--json", help="Machine-readable plan output"),
         profile: str = typer.Option("web", help="passive|recon|web|wordpress|active|nuclei|full|source|quick|standard|deep|comprehensive"),
         options_file: Optional[Path] = typer.Option(None, help="JSON file of extra options (identities, artifacts, expected_blocked, nuclei_custom_templates, ...)"),
         allow_domain: List[str] = typer.Option([], help="Allowed domain (repeatable)"),
         allow_cidr: List[str] = typer.Option([], help="Allowed CIDR (repeatable)"),
         exclude: List[str] = typer.Option([], help="Excluded domain or CIDR (repeatable)"),
         rps: float = typer.Option(5.0), mode: str = typer.Option("SAFE_ACTIVE", help="PASSIVE|READ_ONLY|SAFE_ACTIVE|AUTHENTICATED_AUDIT|LAB_ONLY"),
         authorized_by: str = typer.Option("", help="Name of the person/entity who authorized this test"),
         reference: str = typer.Option("", help="Authorization reference (ticket/contract)"),
         i_am_authorized: bool = typer.Option(False, "--i-am-authorized", help="Attest that you are authorized to test the target"),
         advisory_file: Optional[Path] = typer.Option(None, help="Local advisory JSON"), offline: bool = typer.Option(False, help="No outbound intel lookups"),
         ports: Optional[str] = typer.Option(None, help="Comma-separated TCP ports for the ports module"),
         max_pages: Optional[int] = typer.Option(None, help="Maximum HTML pages to observe"),
         max_depth: Optional[int] = typer.Option(None, help="Maximum crawl link depth"),
         max_requests: Optional[int] = typer.Option(None, help="Maximum requests issued by the crawler"),
         crawl_budget: Optional[float] = typer.Option(None, help="Crawl time budget in seconds"),
         crawl_concurrency: Optional[int] = typer.Option(None, help="Bounded parallel crawl requests (1-8)"),
         db: Optional[str] = typer.Option(None, help="Database URL (default sqlite:///./apex.db)"),
         out: Optional[Path] = typer.Option(None, help="Write reports into this directory"),
         fmt: List[str] = typer.Option(["md", "json"], help="Report formats: json|md|html|sarif|pdf")):
    """Run an assessment against an authorized target."""
    if config or plan or explain:
        from . import cli_config
        from .scanascode import loader as _ld
        if config:
            try:
                doc = _ld.load_file(config)
            except cli_config.ConfigError as e:
                cli_config._fail(e)
            base = config.resolve().parent
        else:
            if not target:
                console.print("[red]--plan without --config needs a target[/red]")
                raise typer.Exit(2)
            doc = {"metadata": {"id": "cli-adhoc"}, "policy": profile if profile in cli_config.presets.all_presets() else "standard",
                   "target": target, "scope": {"allow_domains": list(allow_domain), "allow_cidrs": list(allow_cidr),
                   "exclude_domains": [x for x in exclude if "/" not in x], "exclude_cidrs": [x for x in exclude if "/" in x],
                   "mode": mode.upper(), "max_rps": rps},
                   "authorization": {"authorized_by": authorized_by or "dry-run", "reference": reference, "confirmed": bool(i_am_authorized)}}
            base = Path.cwd()
        cli_config.plan_or_run(doc, base, plan, explain, target if config else None, db, as_json)
        return
    if not target:
        console.print("[red]Provide a target or --config[/red]")
        raise typer.Exit(2)
    scope = _scope(allow_domain, allow_cidr, exclude, rps, mode, authorized_by, reference, i_am_authorized)
    o: dict = {"offline": offline}
    if advisory_file:
        o["advisory_file"] = str(advisory_file)
    if ports:
        o["ports"] = [int(p) for p in ports.split(",")]
    for key, value in (("max_pages", max_pages), ("max_depth", max_depth), ("max_requests", max_requests),
                       ("crawl_budget_seconds", crawl_budget), ("crawl_concurrency", crawl_concurrency)):
        if value is not None:
            o[key] = value
    if options_file:
        o.update(json.loads(options_file.read_text()))
    _run(target, scope, profile, o, db, out, fmt)


@app.command("wp-scan")
def wp_scan(target: str, allow_domain: List[str] = typer.Option([]), allow_cidr: List[str] = typer.Option([]), exclude: List[str] = typer.Option([]),
            rps: float = 3.0, mode: str = "SAFE_ACTIVE", authorized_by: str = "", reference: str = "",
            i_am_authorized: bool = typer.Option(False, "--i-am-authorized"), advisory_file: Optional[Path] = None, offline: bool = False,
            db: Optional[str] = None, out: Optional[Path] = None, fmt: List[str] = typer.Option(["md", "json"])):
    """WordPress-focused assessment (remote, non-intrusive)."""
    scope = _scope(allow_domain, allow_cidr, exclude, rps, mode, authorized_by, reference, i_am_authorized)
    o: dict = {"offline": offline}
    if advisory_file:
        o["advisory_file"] = str(advisory_file)
    _run(target, scope, "wordpress", o, db, out, fmt)


@app.command()
def sast(path: Path, db: Optional[str] = None, out: Optional[Path] = None, fmt: List[str] = typer.Option(["md"]),
         research: bool = typer.Option(False, help="Also run semantic vulnerability research over the same source")):
    """Static analysis of local source (Python AST, PHP/WordPress, secrets, IaC). Never network."""
    scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY, authorization=AuthorizationProfile(authorized_by="local-user", reference="local source analysis", confirmed=True))
    _run(str(path), scope, "source", {"source_paths": [str(path)], "enable_research": research}, db, out, fmt)


@source_app.command("projects")
def source_projects(db: Optional[str] = typer.Option(None, help="Database containing source snapshots")):
    """List registered source projects and their latest persisted snapshot."""
    from .db import make_engine
    from .source_intel.persistence import list_projects
    rows = list_projects(make_engine(db))
    t = Table("Project", "Name", "Snapshots", "Last snapshot", "Status")
    for p in rows:
        t.add_row(p["id"], p["name"], str(p["snapshots"]), p.get("last_snapshot_id") or "-", p.get("snapshot_status") or "-")
    console.print(t)
    if not rows:
        console.print("No source projects recorded. Run `apex sast <path> --db <database>` first.")


@source_app.command("history")
def source_history(project: str = typer.Argument(...), db: Optional[str] = typer.Option(None)):
    """Show snapshot history and incremental counts for a source project."""
    from .db import make_engine
    from .source_intel.persistence import project_snapshots
    rows = project_snapshots(make_engine(db), project)
    t = Table("Snapshot", "Scan", "Trigger", "Status", "Created", "Files", "Findings")
    for s in rows:
        sm = s.get("summary") or {}
        t.add_row(s["id"], s.get("scan_id") or "-", s.get("trigger") or "-", s.get("status") or "-",
                  str(s.get("created_at")), str(sm.get("files", 0)), str(sm.get("findings", 0)))
    console.print(t)
    if not rows:
        console.print("No snapshots recorded for this project.")


@source_app.command("show")
def source_show(snapshot: str = typer.Argument(...), db: Optional[str] = typer.Option(None),
                json_out: bool = typer.Option(False, "--json", help="Emit the stored snapshot JSON")):
    """Show one persisted source snapshot."""
    from .db import make_engine
    from .source_intel.persistence import load_snapshot
    d = load_snapshot(make_engine(db), snapshot)
    if not d:
        console.print("unknown source snapshot")
        raise typer.Exit(1)
    if json_out:
        print(json.dumps(d, indent=2, default=str))
        return
    sm = d.get("summary") or {}
    console.print(f"Snapshot {d['id']} project {d.get('project_name') or d.get('project_id')} status {d.get('status')}")
    console.print(f"Files {sm.get('files', 0)} lines {sm.get('lines', 0)} defects {sm.get('defects', 0)} findings {sm.get('findings', 0)} flows {sm.get('flows', 0)}")
    p = d.get("data") or {}
    if p.get("findings"):
        t = Table("State", "Rule", "File", "Line", "Function", "Root cause")
        for f in p["findings"]:
            t.add_row(f.get("state", ""), f.get("rule_id", ""), f.get("file", ""), str(f.get("line")), f.get("function") or "-", f.get("root_cause_key") or "-")
        console.print(t)
    else:
        console.print("No source findings recorded in this snapshot. This does not mean the code is secure.")


@source_app.command("diff")
def source_diff(older: str = typer.Argument(...), newer: str = typer.Argument(...),
                db: Optional[str] = typer.Option(None)):
    """Compare recorded source findings between two snapshots without claiming resolution."""
    from .db import make_engine
    from .source_intel.persistence import load_snapshot
    eng = make_engine(db)
    a, b = load_snapshot(eng, older), load_snapshot(eng, newer)
    if not a or not b:
        console.print("unknown source snapshot")
        raise typer.Exit(1)
    def key(f):
        return (f.get("rule_id"), f.get("file"), f.get("line"), f.get("root_cause_key") or "")
    fa = {(key(f)): f for f in (a.get("data") or {}).get("findings") or []}
    fb = {(key(f)): f for f in (b.get("data") or {}).get("findings") or []}
    console.print(f"New {len(set(fb) - set(fa))}; unchanged {len(set(fa) & set(fb))}; not observed in newer {len(set(fa) - set(fb))}.")
    console.print("A finding absent from a later snapshot is NOT automatically resolved. Positive fix verification is required.")
    for label, keys, source in (("new", sorted(set(fb) - set(fa)), fb), ("not observed", sorted(set(fa) - set(fb)), fa)):
        if keys:
            t = Table("Group", "Rule", "File", "Line", "State")
            for k in keys:
                f = source[k]
                t.add_row(label, f.get("rule_id", ""), f.get("file", ""), str(f.get("line")), f.get("state", ""))
            console.print(t)


@source_app.command("reanalyze")
def source_reanalyze(project: str = typer.Argument(...), db: Optional[str] = typer.Option(None),
                     out: Optional[Path] = typer.Option(None), fmt: List[str] = typer.Option(["md"])):
    """Re-run a source scan for an already-registered project root."""
    from .db import make_engine
    from .source_intel.persistence import list_projects
    eng = make_engine(db)
    p = next((x for x in list_projects(eng) if x["id"] == project or x["name"] == project), None)
    if not p:
        console.print("unknown source project")
        raise typer.Exit(1)
    root = Path(p["root_path"])
    if not root.is_dir():
        console.print("registered source root is no longer available")
        raise typer.Exit(1)
    scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY,
                  authorization=AuthorizationProfile(authorized_by="local-user", reference="registered source re-analysis", confirmed=True))
    _run(str(root), scope, "source", {"source_paths": [str(root)]}, db, out, fmt)


@app.command()
def phpscan(path: Path, json_out: bool = False):
    """Analyze PHP plugin/theme source for WordPress-specific weaknesses (static, POTENTIAL only)."""
    from .wordpress import phpscan as P
    res = P.analyze_path(path)
    if json_out:
        print(json.dumps([{"path": r.path, "findings": [f.__dict__ for f in r.findings]} for r in res], indent=2, default=str))
        return
    t = Table("Rule", "Sev", "Where", "Title")
    for r in res:
        for f in r.findings:
            t.add_row(f.rule_id, f.severity, f"{r.path}:{f.line}", f.title)
    console.print(t)
    console.print("Findings are static and POTENTIAL; they require manual or lab verification.")


@app.command()
def iac(path: Path):
    """Review Dockerfile/Kubernetes/Terraform/GitHub Actions/IAM files."""
    from .domains import iac as I
    t = Table("Rule", "Sev", "Where", "Title")
    for f in I.analyze_path(path):
        t.add_row(f["rule_id"], f["severity"], f"{f['file']}:{f['line']}", f["title"])
    console.print(t)


@app.command()
def sca(path: Path, offline: bool = False):
    """List dependencies and query OSV (network) for known advisories."""
    from .domains import sca as S
    if offline:
        for e in S.collect(path):
            console.print(" ".join(e[:3]))
        console.print("offline: advisories not queried")
        return
    r = asyncio.run(S.query(path))
    console.print_json(json.dumps(r, default=str))
    if not r["complete"]:
        console.print("[yellow]Some lookups were unavailable; results are incomplete, not clean.[/yellow]")


@app.command()
def registry(domain: Optional[str] = None, implemented_only: bool = False):
    """Show the versioned security test registry."""
    catalogue.load()
    t = Table("ID", "Name", "Domain", "Implemented", "Pos/neg tests", "Mode")
    for x in REGISTRY.tests.values():
        if (domain and x.domain != domain) or (implemented_only and not x.implemented):
            continue
        t.add_row(x.id, x.name, x.domain, "yes" if x.implemented else "no", "yes" if x.has_positive_negative_tests else "no", x.mode.name)
    console.print(t)
    console.print(f"registry {REGISTRY_VERSION}")


@app.command()
def coverage(scan_id: str, db: Optional[str] = None):
    """Coverage report for a stored scan."""
    from .db import make_engine
    from . import store
    d = store.load_scan(make_engine(db), scan_id)
    if not d:
        console.print("unknown scan")
        raise typer.Exit(1)
    console.print_json(json.dumps(d["coverage"]))


@app.command()
def report(scan_id: str, fmt: str = "md", db: Optional[str] = None, out: Optional[Path] = None,
           template: str = typer.Option("technical", help=f"Report template: {', '.join(__import__('apex.reporting', fromlist=['TEMPLATES']).TEMPLATES)}"),
           finding: Optional[str] = typer.Option(None, help="Finding ID for the individual-finding template"),
           compare: Optional[str] = typer.Option(None, help="Baseline scan ID for historical comparison"),
           sections: Optional[str] = typer.Option(None, help="Comma-separated report section IDs"),
           brand: Optional[str] = typer.Option(None, help="Branding as JSON: organization, project, classification, footer, primary_color")):
    """Render a stored scan as json|md|html|sarif|pdf|csv|docx."""
    from .db import make_engine
    from . import store
    from .reporting import render, compare_scans
    from .reporting.model import TEMPLATES
    eng = make_engine(db)
    d = store.load_scan(eng, scan_id)
    if not d:
        console.print("unknown scan")
        raise typer.Exit(1)
    if template not in TEMPLATES:
        console.print(f"unknown template; choose from {', '.join(TEMPLATES)}")
        raise typer.Exit(2)
    comparison = None
    if compare:
        other = store.load_scan(eng, compare)
        if not other:
            console.print("unknown comparison scan")
            raise typer.Exit(1)
        comparison = compare_scans(other, d)
    selected_sections = [x.strip() for x in sections.split(",") if x.strip()] if sections else None
    branding = json.loads(brand) if brand else None
    try:
        body, _ = render(d, fmt, template, finding, comparison, None, True, selected_sections, branding)
    except ValueError as e:
        console.print(f"report error: {e}")
        raise typer.Exit(2)
    if out:
        if isinstance(body, bytes):
            out.write_bytes(body)
        else:
            out.write_text(body)
        console.print(f"wrote {out}")
    elif isinstance(body, bytes):
        console.print(f"{fmt.upper()} output is binary; pass --out <file.>")
        raise typer.Exit(2)
    else:
        print(body)


@app.command("report-templates")
def report_templates():
    """List report templates and output formats."""
    from .reporting import FORMATS, TEMPLATES
    from .reporting.model import SECTION_LABELS
    t = Table("Template", "Description")
    for k, v in TEMPLATES.items():
        t.add_row(k, v)
    console.print(t)
    console.print(f"formats: {', '.join(FORMATS)}")
    console.print(f"sections: {', '.join(SECTION_LABELS)}")


@app.command()
def research(path: List[str] = typer.Argument(..., help="Local source file or directory (repeatable)"),
             component: str = typer.Option("", help="Component name for hypotheses"),
             version: Optional[str] = typer.Option(None, help="Component version for advisory correlation"),
             advisory_file: Optional[Path] = typer.Option(None, help="Local advisory JSON for correlation"),
             wordpress: bool = typer.Option(True, help="Enable WordPress-specific research"),
             db: Optional[str] = typer.Option(None, help="Store candidates in this database"),
             json_out: bool = typer.Option(False, "--json", help="Emit JSON instead of a table")):
    """Semantic vulnerability research over authorized local source. Never network."""
    from .research.runner import run_research
    from .research.persistence import save_candidates
    advisories = None
    if advisory_file:
        raw = json.loads(Path(advisory_file).read_text())
        advisories = raw.get("advisories", raw) if isinstance(raw, dict) else raw
    run = run_research([str(p) for p in path], component=component, advisories=advisories, version=version, wordpress=wordpress)
    if json_out:
        print(json.dumps({"summary": run.summary(), "candidates": [c.to_dict() for c in run.candidates]}, indent=2, default=str))
    else:
        t = Table("Candidate", "Rule", "CWE", "Outcome", "Reachable", "Title")
        for c in run.candidates:
            h = c.hypothesis
            t.add_row(c.id, c.rule_id, ",".join(h.cwe), c.outcome.value, "yes" if h.reachable else "no", h.title[:70])
        console.print(t)
        console.print(f"{run.flows} source-to-sink flows, {len(run.candidates)} research candidates. "
                      "Candidates are hypotheses, not confirmed vulnerabilities.")
        if run.errors:
            console.print(f"[yellow]Errors: {run.errors}[/yellow]")
    if db:
        from .db import make_engine
        n = save_candidates(make_engine(db), None, [c.to_dict() for c in run.candidates])
        console.print(f"stored {n} candidates")


@app.command()
def fuzz(target: Path = typer.Argument(..., help="Local harness or binary to fuzz"),
         adapter_name: str = typer.Option("", "--adapter", help="AFL++|libFuzzer|Atheris|Jazzer|Jazzer.js"),
         seconds: int = typer.Option(30, help="Fuzzing time budget (max 900)"),
         memory_mb: int = typer.Option(1024, help="Address-space limit for the target"),
         corpus: Optional[Path] = typer.Option(None, help="Seed corpus directory"),
         out: Optional[Path] = typer.Option(None, help="Working directory for artifacts"),
         minimize: bool = typer.Option(True, help="Delta-debug reproducible crashes"),
         regressions: bool = typer.Option(False, help="Generate pytest regressions for crashes"),
         discover: bool = typer.Option(False, help="Only discover harnesses under the given directory"),
         db: Optional[str] = typer.Option(None, help="Store the run in this database"),
         i_am_authorized: bool = typer.Option(False, "--i-am-authorized", help="Attest this is an authorized local target")):
    """Run an installed fuzzer against an authorized local target under resource limits."""
    from .research.fuzzing import FuzzRunConfig, FuzzSafetyError, FuzzTarget, fuzz_plan, run_fuzz
    if discover:
        print(json.dumps(fuzz_plan(str(target)), indent=2, default=str))
        return
    if not i_am_authorized:
        console.print("[red]Refusing to fuzz: pass --i-am-authorized to confirm this is an authorized local target.[/red]")
        raise typer.Exit(2)
    try:
        t = FuzzTarget(path=str(target), adapter=adapter_name, corpus_dir=str(corpus) if corpus else "")
        cfg = FuzzRunConfig(target=t, max_seconds=seconds, memory_mb=memory_mb,
                            workdir=str(out) if out else "", )
        r = run_fuzz(cfg, minimize=minimize, generate_regressions=regressions,
                     regression_dir=str((out or Path('.') / 'regressions')))
    except (FuzzSafetyError, ValueError) as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"adapter {r.adapter}: {'ran' if r.available else 'unavailable'}")
    if not r.available or r.error:
        console.print(f"[yellow]{r.error or 'run failed'}[/yellow]")
        raise typer.Exit(1)
    console.print(f"exit {r.exit_code}, {r.duration:.1f}s, stats {r.stats}")
    console.print(f"crashes total {r.metadata.get('crashes_total', 0)}, deduplicated {r.metadata.get('crashes_deduped', 0)}, "
                  f"minimized {r.metadata.get('minimized', 0)}. A crash is not a vulnerability.")
    for c in r.crashes:
        console.print(f"  {c.kind} {c.sha256[:12]} size={c.size} {c.path}")
    if db:
        from .db import make_engine
        from .research.persistence import save_fuzz_result
        rid = save_fuzz_result(make_engine(db), r, target=str(target))
        console.print(f"stored run {rid}")


@app.command()
def property_test(spec_file: Path = typer.Argument(..., help="JSON file with a list of property specs"),
                  workdir: Optional[Path] = typer.Option(None, help="Working directory for isolated runs"),
                  json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
                  db: Optional[str] = typer.Option(None, help="Store results in this database")):
    """Run declared property/differential tests against local code in isolation."""
    from .research.property import PropertySpec, run_properties
    raw = json.loads(Path(spec_file).read_text())
    specs = [PropertySpec(**s) for s in (raw.get("properties", raw) if isinstance(raw, dict) else raw)]
    results = run_properties(specs, str(workdir or (Path(spec_file).parent / ".apex-property")))
    if json_out:
        print(json.dumps([r.to_dict() for r in results], indent=2, default=str))
    else:
        t = Table("Property", "Kind", "Status", "Runs", "Detail")
        for r in results:
            t.add_row(r.name, r.kind, r.status, str(r.runs), r.detail[:70])
        console.print(t)
        console.print("A falsified property is a robustness signal, not automatically a vulnerability.")
    if db:
        from .db import make_engine
        from .research.persistence import save_property_results
        save_property_results(make_engine(db), [r.to_dict() for r in results])


@app.command()
def disclosure(action: str = typer.Argument("list", help="list|metrics"),
               db: Optional[str] = typer.Option(None)):
    """Inspect disclosure records and research metrics. Nothing is sent or published."""
    from .db import make_engine
    from .research.persistence import list_cve_records, list_disclosures, research_metrics
    eng = make_engine(db)
    if action == "metrics":
        console.print_json(json.dumps(research_metrics(eng), default=str))
        return
    if action != "list":
        console.print("[red]action must be list or metrics[/red]")
        raise typer.Exit(2)
    t = Table("Record", "Candidate", "State", "Vendor", "Updated")
    for r in list_disclosures(eng):
        t.add_row(r["id"], r["candidate_id"], r["state"], r.get("vendor", ""), str(int(r.get("updated_at", 0))))
    console.print(t)
    cves = list_cve_records(eng)
    if cves:
        console.print(f"{len(cves)} CVE record(s); identifiers only appear after authoritative assignment.")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000, db: Optional[str] = None):
    """Run the API and dashboard (bind to localhost unless you add your own access control)."""
    import uvicorn
    from .api.app import create_app
    from .db import make_engine
    uvicorn.run(create_app(make_engine(db)), host=host, port=port)


@app.command()
def quality(json_out: bool = False):
    """Run the local lab ground-truth evaluation (precision/recall per rule)."""
    from .quality import evaluate, format_table
    r = asyncio.run(evaluate())
    if json_out:
        print(json.dumps(r, indent=2))
    else:
        console.print(format_table(r))


@lab_app.command("serve")
def lab_serve(kind: str = "vuln", port: int = 0):
    """Start one lab server (127.0.0.1 only). Kinds: vuln, clean, soft404, wp-vuln, wp-clean, map, map-clean, edge-vuln, edge-clean."""
    from .lab.apps import LabServer, KINDS
    if kind not in KINDS:
        raise typer.BadParameter(f"kind must be one of {KINDS}")
    if kind in ("edge-vuln", "edge-clean"):
        from .edgecases.lab import EdgeLabServer
        s = EdgeLabServer(kind, port=port).start()
    else:
        s = LabServer(kind, port=port).start()
    console.print(f"lab '{kind}' at {s.url} (Ctrl-C to stop)")
    try:
        s.thread.join()
    except KeyboardInterrupt:
        s.stop()


@intel_app.command("version-match")
def intel_match(component_type: str, component: str, version: str, advisory_file: Path):
    """Match a version against a local advisory file (offline)."""
    from .intel.providers import LocalAdvisoryProvider
    from .intel.correlate import correlate
    rep = asyncio.run(correlate(component_type, component, version, "exact", [LocalAdvisoryProvider(advisory_file)]))
    for m in rep.matches:
        console.print(f"{m.advisory.id}: {m.verdict.value} - {m.reason}")
    if not rep.matches:
        console.print("no matching advisories in the provided file (this is not proof of safety)")


@app.command("emergency-stop")
def emergency_stop(api: str = "http://127.0.0.1:8000", token: Optional[str] = None):
    """Ask a running APEX server to engage emergency stop."""
    import httpx
    h = {"Authorization": f"Bearer {token}"} if token else {}
    r = httpx.post(f"{api}/api/emergency-stop", headers=h, timeout=10)
    console.print(r.text)


@app.command()
def version():
    console.print(f"APEX {__version__} registry {REGISTRY_VERSION}")




@app.command()
def review(paths: List[Path] = typer.Argument(..., help="Files or directories to review"),
           test: str = typer.Option(..., "--test", help="Artifact reviewer test id, e.g. OS-SSH-001 (see `apex review-list`)"),
           db: Optional[str] = None, out: Optional[Path] = None, fmt: List[str] = typer.Option(["md"])):
    """Run one offline artifact reviewer over exported configs/manifests. Never touches the network."""
    scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY, authorization=AuthorizationProfile(authorized_by="local-user", reference="local artifact review", confirmed=True))
    _run(str(paths[0]), scope, "source", {"artifacts": {test: [str(p) for p in paths]}}, db, out, fmt)


@app.command("review-list")
def review_list():
    """List test ids that have an offline artifact reviewer."""
    from . import artifacts
    for t in artifacts.available():
        print(t)


nuclei_app = typer.Typer(help="Nuclei integration (needs the nuclei binary; see docs/NUCLEI.md)")
app.add_typer(nuclei_app, name="nuclei")


@nuclei_app.command("templates")
def nuclei_templates(templates: Optional[Path] = None):
    """Show binary and template directory detection."""
    from . import nuclei_adapter as N
    print("binary:", N.nuclei_bin() or "NOT FOUND")
    print("templates:", N.templates_dir({"nuclei_templates": str(templates) if templates else None}) or "NOT FOUND")
    print("default subdirs:", ", ".join(N.DEFAULT_SUBDIRS))
    print("excluded tags (non-lab):", ", ".join(sorted(N.DENY_TAGS)))


@nuclei_app.command("validate")
def nuclei_validate(paths: List[Path]):
    """Lint custom templates with the APEX safety linter."""
    from . import nuclei_adapter as N
    bad = 0
    for t in N.collect_templates(paths):
        probs = N.lint_template(t)
        print(("REJECT " if probs else "ok     ") + str(t) + ("  " + "; ".join(probs) if probs else ""))
        bad += bool(probs)
    raise typer.Exit(1 if bad else 0)


@nuclei_app.command("run")
def nuclei_run(target: str, custom: List[Path] = typer.Option([], help="Custom template file/dir (repeatable)"),
               templates: Optional[Path] = typer.Option(None, help="Default nuclei-templates directory"),
               allow_domain: List[str] = typer.Option([]), allow_cidr: List[str] = typer.Option([]), exclude: List[str] = typer.Option([]),
               rps: float = 3.0, mode: str = "SAFE_ACTIVE", authorized_by: str = "", reference: str = "",
               i_am_authorized: bool = typer.Option(False, "--i-am-authorized"), db: Optional[str] = None, out: Optional[Path] = None, fmt: List[str] = typer.Option(["md", "json"])):
    """Run the nuclei profile (default curated templates and/or custom templates) inside APEX scope."""
    scope = _scope(allow_domain, allow_cidr, exclude, rps, mode, authorized_by, reference, i_am_authorized)
    o: dict = {}
    if custom:
        o["nuclei_custom_templates"] = [str(c) for c in custom]
    if templates:
        o["nuclei_templates"] = str(templates)
    _run(target, scope, "nuclei", o, db, out, fmt)


@nuclei_app.command("install")
def nuclei_install():
    """Print how to install nuclei and fetch templates (APEX does not download binaries itself)."""
    print("Run: bash scripts/install_nuclei.sh   (downloads the official release and clones projectdiscovery/nuclei-templates)")


def _vpi_engine(db: Optional[str]):
    from .db import make_engine, migrate
    eng = make_engine(db) if db else make_engine()
    migrate(eng)
    return eng


@vpi_app.command("sources")
def vpi_sources(tenant: str = "default", db: Optional[str] = None) -> None:
    """List configured VPI public-intelligence sources and their terms metadata."""
    from .vpi import store
    rows = store.list_sources(_vpi_engine(db), tenant)
    t = Table("id", "kind", "enabled", "official", "last ingest", "attribution")
    for s in rows:
        t.add_row(s["id"], s["kind"], "yes" if s["enabled"] else "no", "yes" if s["official_api"] else "no",
                  str(int(s["last_ingested_at"])) if s.get("last_ingested_at") else "never", s.get("attribution") or "-")
    console.print(t)


@vpi_app.command("configure")
def vpi_configure(source_id: str, config: str = typer.Option("", "--config", help="JSON object merged into the source config, for example package or feed lists"),
                  enable: bool = typer.Option(False, "--enable"), disable: bool = typer.Option(False, "--disable"),
                  tenant: str = "default", db: Optional[str] = None) -> None:
    """Configure a source from the CLI. Arbitrary URLs are never accepted through the API."""
    from .vpi import store
    eng = _vpi_engine(db)
    src = store.get_source(eng, source_id, tenant)
    if not src:
        console.print(f"[red]Unknown VPI source {source_id!r}[/red]"); raise typer.Exit(2)
    if config:
        try:
            patch = json.loads(config)
            if not isinstance(patch, dict):
                raise ValueError("config must be a JSON object")
        except ValueError as e:
            console.print(f"[red]Invalid config: {e}[/red]"); raise typer.Exit(2)
        src["config"] = {**(src.get("config") or {}), **patch}
    if enable:
        src["enabled"] = True
    if disable:
        src["enabled"] = False
    saved = store.save_source(eng, src, tenant)
    console.print(f"Saved {saved['id']} enabled={saved['enabled']} config keys={sorted((saved.get('config') or {}).keys())}")


@vpi_app.command("ingest")
def vpi_ingest(source_id: str, limit: int = typer.Option(50, help="Maximum number of source records"), since: Optional[str] = None,
               tenant: str = "default", offline: bool = False, db: Optional[str] = None) -> None:
    """Fetch public records, store them as reported and normalize them into root-cause patterns."""
    from .vpi import pipeline
    from .vpi.connectors import ConnectorContext, ConnectorError, ConnectorUnavailable
    eng = _vpi_engine(db)
    try:
        res = pipeline.ingest_source(eng, source_id, tenant, limit=limit, since=since, ctx=ConnectorContext(offline=offline), actor="cli-operator")
    except (ConnectorUnavailable, ConnectorError, pipeline.PipelineError) as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)
    console.print_json(data=res)


@vpi_app.command("normalize")
def vpi_normalize(tenant: str = "default", db: Optional[str] = None) -> None:
    """Normalize discovered records that have not yet been processed."""
    from .vpi import pipeline
    console.print(f"normalized {pipeline.normalize_pending(_vpi_engine(db), tenant, actor='cli-operator')} record(s)")


@vpi_app.command("analyze")
def vpi_analyze(tenant: str = "default", validate: bool = True, submit: bool = True, db: Optional[str] = None) -> None:
    """Find coverage gaps, generate deterministic rule proposals and validate embedded fixtures. Never publishes."""
    from .vpi import pipeline
    try:
        console.print_json(data=pipeline.analyze(_vpi_engine(db), tenant, actor="cli-operator", validate=validate, submit=submit))
    except pipeline.PipelineError as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)


@vpi_app.command("proposals")
def vpi_proposals(tenant: str = "default", db: Optional[str] = None) -> None:
    """List rule proposals. Only a human review can approve and publish a rule."""
    from .vpi import store
    rows = store.list_proposals(_vpi_engine(db), tenant)
    t = Table("proposal", "rule", "status", "test", "TPR/FPR")
    for p in rows:
        lt = p.get("latest_test") or {}
        t.add_row(p["id"], p["rule_id"], p["status"], str(lt.get("status", "-")), f"{lt.get('tpr', '-')}/{lt.get('fpr', '-')}")
    console.print(t)


@vpi_app.command("validate")
def vpi_validate(proposal_id: str, tenant: str = "default", db: Optional[str] = None) -> None:
    """Run embedded positive/negative regression fixtures for a proposal."""
    from .vpi import pipeline
    from .vpi.rules import RuleValidationError
    try:
        console.print_json(data=pipeline.validate_proposal(_vpi_engine(db), tenant, proposal_id, actor="cli-operator"))
    except (pipeline.PipelineError, RuleValidationError) as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)


@vpi_app.command("submit")
def vpi_submit(proposal_id: str, tenant: str = "default", db: Optional[str] = None) -> None:
    """Submit a validated proposal for human review."""
    from .vpi import pipeline
    try:
        console.print_json(data=pipeline.submit_for_review(_vpi_engine(db), tenant, proposal_id, actor="cli-operator"))
    except pipeline.PipelineError as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)


@vpi_app.command("review")
def vpi_review(proposal_id: str, decision: str = typer.Option(..., help="approve|reject|request_changes"),
               reviewer: str = typer.Option(..., help="Human reviewer name (automated names are refused)"),
               note: str = typer.Option(..., help="Review note"), tenant: str = "default", db: Optional[str] = None) -> None:
    """Record a human decision. Approval publishes a new immutable rule version."""
    from .vpi import pipeline
    try:
        console.print_json(data=pipeline.review_proposal(_vpi_engine(db), tenant, proposal_id, decision=decision, reviewer=reviewer, note=note))
    except pipeline.PipelineError as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)


@vpi_app.command("tests")
def vpi_tests(proposal_id: Optional[str] = None, tenant: str = "default", db: Optional[str] = None) -> None:
    """Show recorded regression test measurements."""
    from .vpi import store
    rows = store.list_rule_tests(_vpi_engine(db), tenant, proposal_id=proposal_id)
    t = Table("test", "rule", "status", "TPR", "FPR", "FNR", "latency ms", "evidence")
    for r in rows:
        t.add_row(r["id"], r["rule_id"], r["status"], str(r["tpr"]), str(r["fpr"]), str(r["fnr"]), str(r["detection_latency_ms"]), str(r["evidence_completeness"]))
    console.print(t)


@vpi_app.command("run")
def vpi_run(cases_file: Path = typer.Argument(..., help="JSON list of safe observation bundles or {\"cases\": [...]}"),
            scan_id: Optional[str] = None, tenant: str = "default", db: Optional[str] = None) -> None:
    """Run active approved VPI rules against supplied safe observation bundles. No network I/O."""
    from .vpi import pipeline
    try:
        doc = json.loads(cases_file.read_text())
        cases = doc.get("cases", []) if isinstance(doc, dict) else doc
        res = pipeline.run_active_rules(_vpi_engine(db), tenant, cases, scan_id=scan_id, target=str(cases_file))
    except (OSError, ValueError, pipeline.PipelineError) as e:
        console.print(f"[red]{e}[/red]"); raise typer.Exit(2)
    console.print(f"cases={res['cases_total']} evaluations={res['evaluations']} matches={len(res['matches'])} rules={res['rules_active']} duration_ms={res['duration_ms']}")
    for m in res["matches"]:
        console.print(f"- {m['rule']['rule_id']} {m['rule']['name']}: {m['reason']}")


@vpi_app.command("priority")
def vpi_priority(scan_id: Optional[str] = None, tenant: str = "default", db: Optional[str] = None) -> None:
    """Rank stored intelligence with the transparent prioritization engine."""
    from . import store as scan_store
    from .vpi import pipeline
    eng = _vpi_engine(db)
    products = []
    if scan_id:
        scan = scan_store.load_scan(eng, scan_id)
        if not scan:
            console.print(f"[red]Unknown scan {scan_id}[/red]"); raise typer.Exit(2)
        products = [t["product"] for t in (scan.get("state") or {}).get("tech", []) if isinstance(t, dict) and t.get("product")]
    t = Table("score", "kind", "sev", "CVE", "class", "title")
    for r in pipeline.prioritized(eng, tenant, scanned_products=products):
        t.add_row(str(r["priority_score"]), r["evidence_label"], str(r["severity"]), str(r.get("cve_id") or "-"), str(r.get("vulnerability_class") or "-"), str(r["title"])[:70])
    console.print(t)


@vpi_app.command("monitor")
def vpi_monitor(tenant: str = "default", db: Optional[str] = None) -> None:
    """Show rule test and execution effectiveness from persisted records."""
    from .vpi import pipeline
    console.print_json(data=pipeline.monitor(_vpi_engine(db), tenant))


from . import cli_config as _cli_config  # noqa: E402
_cli_config.register(app)


if __name__ == "__main__":
    app()
