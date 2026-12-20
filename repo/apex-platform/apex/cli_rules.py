"""`apex rule lint|test` - custom detection rule tooling (hardened YAML loading)."""
from __future__ import annotations

import json
from pathlib import Path

import typer

from .rules import dsl
from .scanascode import loader
from .scanascode.loader import ConfigError

rule_app = typer.Typer(help="Custom detection rules", no_args_is_help=True)


def _load(path: Path) -> dict:
    try:
        return loader.load_file(path)
    except ConfigError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2)


@rule_app.command("lint")
def rule_lint(file: Path):
    """Validate structure, required fixtures and regex safety. Exit 1 on problems."""
    problems = dsl.lint_rule(_load(file))
    for p in problems:
        typer.echo(f"- {p}", err=True)
    typer.echo("OK" if not problems else f"{len(problems)} problem(s)")
    raise typer.Exit(1 if problems else 0)


@rule_app.command("test")
def rule_test(file: Path, as_json: bool = typer.Option(False, "--json")):
    """Run the rule's positive and negative fixtures. Exit 1 if any fixture fails."""
    doc = _load(file)
    try:
        res = dsl.run_fixtures(doc)
    except dsl.RuleError as e:
        for p in e.problems:
            typer.echo(f"- {p}", err=True)
        raise typer.Exit(1)
    if as_json:
        typer.echo(json.dumps(res, indent=2))
    else:
        for r in res["results"]:
            typer.echo(f"{'PASS' if r['passed'] else 'FAIL'} {r['side']}: {r['name']}")
    raise typer.Exit(0 if res["passed"] else 1)


def register(app: typer.Typer) -> None:
    app.add_typer(rule_app, name="rule")
