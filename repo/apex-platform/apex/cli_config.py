"""CLI for scan-as-code: init, config, module settings, manifests, run control, planning."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List, Optional

import typer
import yaml
from rich.console import Console
from rich.table import Table

from .scanascode import ConfigError, launch, loader, manifest as mf, modules as modreg, presets, resolve as rs, schema, store

console = Console()
config_app = typer.Typer(help="Scan-as-code configuration: validate, explain, schema, presets")
module_app = typer.Typer(help="Execution modules and their typed settings")


def _engine(db: Optional[str]):
    from .db import make_engine, migrate
    e = make_engine(db) if db else make_engine()
    migrate(e)
    return e


def _load(path: Path):
    try:
        return loader.load_file(path)
    except ConfigError as e:
        _fail(e)


def _fail(e: ConfigError):
    console.print("[red]Configuration invalid[/red]")
    for p in e.problems:
        console.print(f"  - {p}", markup=False, highlight=False)
    raise typer.Exit(2)


def _prepare_doc(doc: dict, base: Path, db: Optional[str], target: Optional[str] = None):
    try:
        eng = _engine(db)
        return launch.prepare(doc, eng, base, allow_files=True,
                              overrides={"target": target} if target else None), eng
    except ConfigError as e:
        _fail(e)


def _prepare(path: Path, db: Optional[str], target: Optional[str] = None):
    return _prepare_doc(_load(path), path.resolve().parent, db, target)


def init(path: Path = typer.Option(Path("apex.yaml"), help="File to create"),
         policy: str = typer.Option("standard", help="Built-in policy id (apex config presets)"),
         target: Optional[str] = typer.Option(None, help="Target URL"),
         allow_domain: List[str] = typer.Option([], help="Authorized domain (repeatable)"),
         authorized_by: str = typer.Option("", help="Who authorized the assessment"),
         reference: str = typer.Option("", help="Authorization reference"),
         interactive: bool = typer.Option(False, "--interactive", help="Prompt for missing values"),
         force: bool = typer.Option(False, help="Overwrite an existing file")):
    """Create a starter scan configuration."""
    if path.exists() and not force:
        console.print(f"[red]{path} exists; use --force to overwrite[/red]")
        raise typer.Exit(2)
    try:
        pr = presets.get(policy)
    except KeyError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    if interactive:
        target = target or typer.prompt("Target URL (blank for offline policies)", default="")
        if not allow_domain:
            d = typer.prompt("Authorized domain(s), comma separated", default="")
            allow_domain = [x.strip() for x in d.split(",") if x.strip()]
        authorized_by = authorized_by or typer.prompt("Authorized by", default="")
        reference = reference or typer.prompt("Authorization reference", default="")
    doc: dict = {"apiVersion": schema.API_VERSION, "kind": "ScanConfig",
                 "metadata": {"id": path.stem.lower().replace(" ", "-")[:63] or "scan", "name": f"{pr.name} assessment",
                              "owner": "", "version": "1.0.0", "level": "engagement"},
                 "policy": policy}
    if target:
        doc["target"] = target
    doc["scope"] = {"allow_domains": allow_domain, "mode": pr.required_mode}
    doc["authorization"] = {"authorized_by": authorized_by, "reference": reference, "confirmed": False}
    path.write_text("# APEX scan configuration (apex.scan/v1). Validate with: apex config validate " + path.name + "\n"
                    "# authorization.confirmed must be set to true by the accountable person before a scan can launch.\n"
                    + yaml.safe_dump(doc, sort_keys=False))
    console.print(f"wrote {path}. Next: apex config validate {path}  then  apex scan --config {path} --plan")


@config_app.command("validate")
def config_validate(file: Path, db: Optional[str] = typer.Option(None), as_json: bool = typer.Option(False, "--json")):
    """Validate a configuration and its ancestry (schema, inheritance ceilings, scope, rules)."""
    (r, plan), _ = _prepare(file, db)
    if as_json:
        console.print_json(json.dumps({"valid": True, "config_hash": r.config_hash, "policy": r.policy.id,
                                       "modules": r.modules, "notes": r.notes, "warnings": r.warnings}))
    else:
        console.print(f"[green]valid[/green] config_hash={r.config_hash[:16]} policy={r.policy.id} modules={','.join(r.modules)}")
        for n in r.notes:
            console.print(f"  note: {n}", markup=False)
        for w in r.warnings:
            console.print(f"  [yellow]warning:[/yellow] {w}")


@config_app.command("explain")
def config_explain(file: Path, db: Optional[str] = typer.Option(None), as_json: bool = typer.Option(False, "--json")):
    """Show the effective configuration and which layer set each value."""
    (r, _), _ = _prepare(file, db)
    rows = rs.explain(r)
    if as_json:
        console.print_json(json.dumps({"layers": r.layers, "effective": rows, "notes": r.notes}, default=str))
        return
    t = Table("Setting", "Effective value", "Set by")
    for row in rows:
        v = row["value"]
        t.add_row(row["path"], json.dumps(v) if not isinstance(v, str) else v, str(row["source"]))
    console.print(t)
    console.print("Layers (parent first): " + " -> ".join(l["id"] for l in r.layers))
    for n in r.notes:
        console.print(f"note: {n}", markup=False)


@config_app.command("schema")
def config_schema(out: Optional[Path] = typer.Option(None, help="Write the JSON Schema to a file")):
    """Print or write the JSON Schema for apex.scan/v1."""
    text = json.dumps(schema.json_schema(), indent=2)
    if out:
        out.write_text(text)
        console.print(f"wrote {out}")
    else:
        print(text)


@config_app.command("presets")
def config_presets():
    """List built-in scan policies."""
    t = Table("Policy", "Required mode", "Modules", "Description")
    for p in presets.all_presets().values():
        t.add_row(p.id, p.required_mode, ",".join(p.modules) or "(choose)", p.description)
    console.print(t)


@config_app.command("save")
def config_save(file: Path, db: Optional[str] = typer.Option(None)):
    """Save a configuration as an immutable, versioned record (usable via extends: saved:<id>)."""
    try:
        res = store.save_config(_engine(db), _load(file))
    except ConfigError as e:
        _fail(e)
    console.print(f"saved {res['id']}@{res['version']} sha256={res['sha256'][:16]}")


@config_app.command("migrate")
def config_migrate(file: Path,
                   to: str = typer.Option("apex.scan/v1", "--to", help="Target apiVersion"),
                   out: Optional[Path] = typer.Option(None, help="Write the migrated document here (default: print)"),
                   check: bool = typer.Option(False, "--check", help="Exit 1 if a migration is needed; write nothing")):
    """Migrate a scan configuration to a newer apiVersion. Never widens authorization."""
    from .scanascode import migrate as mig
    try:
        doc = _load(file)
        res = mig.migrate(doc, to)
    except ConfigError as e:
        _fail(e)
    if check:
        console.print("migration needed" if res.changed else "up to date")
        raise typer.Exit(1 if res.changed else 0)
    for s_ in res.steps:
        console.print(f"{s_['from']} -> {s_['to']}: {s_['description']}", markup=False)
    if not res.changed:
        console.print(f"already at {res.to_version}; no changes")
    text = json.dumps(res.document, indent=2) if file.suffix.lower() == ".json" else yaml.safe_dump(res.document, sort_keys=False)
    if out:
        out.write_text(text)
        console.print(f"wrote {out}")
    else:
        print(text)


@module_app.command("list")
def module_list():
    """List modules with implementation status."""
    t = Table("Module", "Status", "Kind", "Min mode", "Description")
    for m in modreg.MODULE_INFO.values():
        t.add_row(m.id, m.status, m.kind, m.min_mode, m.description)
    console.print(t)


@module_app.command("settings")
def module_settings(module_id: str, as_json: bool = typer.Option(False, "--json")):
    """Show a module's typed settings, ranges, defaults and safety restrictions."""
    try:
        d = modreg.describe(module_id)
    except KeyError as e:
        console.print(f"[red]{e}[/red]; choose from {', '.join(modreg.MODULE_INFO)}")
        raise typer.Exit(2)
    if as_json:
        console.print_json(json.dumps(d))
        return
    console.print(f"[bold]{d['id']}[/bold] - {d['name']} ({d['status']}, {d['kind']})\n{d['description']}")
    for k in ("inputs", "safety", "limitations"):
        for x in d[k]:
            console.print(f"  {k[:-1] if k != 'safety' else 'safety'}: {x}")
    if not d["settings"]:
        console.print("This module has no tunable settings.")
        return
    t = Table("Setting", "Type", "Range", "Default", "Narrowing", "Description")
    for s in d["settings"]:
        rng = "" if s["minimum"] is None else f"{s['minimum']}..{s['maximum']}"
        t.add_row(s["key"], s["type"], rng, str(s["default"]), s["narrowing"] + (" (local only)" if s["local_only"] else ""), s["description"])
    console.print(t)
    console.print("Use in a configuration under modules.settings." + module_id)


def register(app: typer.Typer) -> None:
    app.add_typer(config_app, name="config")
    from . import cli_rules
    cli_rules.register(app)
    app.add_typer(module_app, name="module")

    @app.command("init")
    def _init(path: Path = typer.Option(Path("apex.yaml")), policy: str = typer.Option("standard"),
              target: Optional[str] = typer.Option(None), allow_domain: List[str] = typer.Option([]),
              authorized_by: str = typer.Option(""), reference: str = typer.Option(""),
              interactive: bool = typer.Option(False, "--interactive"), force: bool = typer.Option(False)):
        """Create a starter scan configuration (apex.yaml)."""
        init(path, policy, target, allow_domain, authorized_by, reference, interactive, force)

    @app.command("manifest")
    def _manifest(scan_id: str, db: Optional[str] = typer.Option(None), verify: bool = typer.Option(False, help="Check for drift against this installation")):
        """Show the reproducibility manifest stored for a scan."""
        m = mf.load(_engine(db), scan_id)
        if not m:
            console.print("[red]No manifest stored for that scan (scans created before 0.12 have none).[/red]")
            raise typer.Exit(1)
        console.print_json(json.dumps(m, default=str))
        if verify:
            console.print_json(json.dumps(mf.verify(m)))

    @app.command("pause")
    def _pause(scan_id: str, db: Optional[str] = typer.Option(None)):
        """Pause a running scan (network requests wait; nothing is dropped)."""
        store.set_control(_engine(db), scan_id, "paused")
        console.print(f"pause requested for {scan_id}")

    @app.command("resume")
    def _resume(scan_id: str, db: Optional[str] = typer.Option(None)):
        """Resume a paused scan."""
        store.set_control(_engine(db), scan_id, "running")
        console.print(f"resume requested for {scan_id}")

    @app.command("throttle")
    def _throttle(scan_id: str, rps: float = typer.Argument(..., help="New request rate (cannot exceed scope max_rps)"), db: Optional[str] = typer.Option(None)):
        """Lower (or restore) a running scan's request rate."""
        if not 0 < rps <= 50:
            console.print("[red]rps must be in (0, 50][/red]")
            raise typer.Exit(2)
        store.set_control(_engine(db), scan_id, store.get_control(_engine(db), scan_id)["state"], rps)
        console.print(f"throttle to {rps} rps requested for {scan_id} (bounded by the scope ceiling)")


def plan_or_run(doc: dict, base: Path, plan: bool, explain: bool, target: Optional[str], db: Optional[str], as_json: bool):
    (r, pl), eng = _prepare_doc(doc, base, db, target)
    if explain:
        t = Table("Setting", "Effective value", "Set by")
        for row in rs.explain(r):
            v = row["value"]
            t.add_row(row["path"], json.dumps(v) if not isinstance(v, str) else v, str(row["source"]))
        console.print(t)
    if plan or explain:
        if as_json:
            console.print_json(json.dumps(pl, default=str))
        else:
            _print_plan(pl)
        return None
    from .core.scope import OutOfScope
    import asyncio
    try:
        res = asyncio.run(launch.launch(r, pl, eng))
    except (OutOfScope, ValueError) as e:
        console.print(f"[red]Scan not started: {e}[/red]")
        raise typer.Exit(2)
    from .cli import _print_scan
    _print_scan(res)
    console.print(f"manifest: apex manifest {res['id']}")
    return res


def _print_plan(pl: dict) -> None:
    console.print(f"[bold]Dry-run plan[/bold] (network traffic: {pl['network_traffic']}) policy={pl['policy']} target={pl['target']} "
                  f"config_hash={pl['config_hash'][:16]} plan_hash={pl['plan_hash'][:16]}")
    s = pl["scope"]
    console.print(f"Scope: mode={s['mode']} domains={s['allow_domains']} cidrs={s['allow_cidrs']} rps<={s['max_rps']} "
                  f"concurrency<={s['max_concurrency']} requests/target<={s['max_requests_per_target']}")
    if s["restrictions"]:
        console.print(f"Restrictions: {json.dumps(s['restrictions'])}")
    t = Table("#", "Module", "Status", "Request cap", "Candidate rules")
    for m in pl["modules"]:
        cap = m["requests"]["cap"]
        t.add_row(str(m["order"]), m["id"], m["status"], "n/a" if cap is None else str(cap), str(m["candidate_rules"]))
    console.print(t)
    rs_ = pl["rule_summary"]
    console.print("Rules: " + ", ".join(f"{k}={v}" for k, v in sorted(rs_["decisions"].items())))
    for x in pl["blocked_tests"][:15]:
        console.print(f"  blocked {x['id']}: {x['reasons'][0]}")
    er = pl["expected_requests"]
    console.print(f"Requests: hard ceiling {er['hard_ceiling']} ({er['note']})")
    r = pl["resources"]
    console.print(f"Resources: rps<={r['max_rps']}, min {r['min_seconds_to_exhaust_ceiling']}s to exhaust ceiling, duration budget {r['duration_budget_seconds']}")
    for n in pl["notes"]:
        console.print(f"note: {n}", markup=False)
    for w in pl["warnings"]:
        console.print(f"[yellow]warning:[/yellow] {w}")
