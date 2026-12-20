"""Resolve + plan + launch.  The only path from a configuration to a running scan."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy.engine import Engine

from .. import scanner
from ..core.scope import OutOfScope
from . import manifest as mf, plan as planner, resolve as rs, store, timewin
from .loader import ConfigError


def prepare(doc: dict, engine: Engine | None = None, base_dir: Path | None = None, allow_files: bool = False,
            overrides: dict | None = None) -> tuple[rs.Resolved, dict]:
    ref = store.saved_ref_loader(engine, allow_files) if engine is not None or allow_files else None
    if ref is None:
        def ref(r, b):  # noqa: ANN001
            raise ConfigError(f"extends {r!r} cannot be resolved without a database")
    r = rs.resolve(doc, ref, base_dir, overrides)
    return r, planner.build(r)


def check_launchable(r: rs.Resolved, now: datetime | None = None) -> None:
    ev = timewin.evaluate(r.schedule, now)
    if not ev["allowed"]:
        raise OutOfScope("launch refused: " + "; ".join(ev["reasons"]))
    r.build_scope().require_authorization()


async def launch(r: rs.Resolved, plan: dict, engine: Engine, scan_id: str | None = None, project_id: int | None = None,
                 transport=None) -> dict:
    check_launchable(r)
    m = mf.build(r, plan, scan_id)
    return await scanner.run_scan(r.target or "offline://local", r.build_scope(), r.policy.id, dict(r.options), engine=engine,
                                  scan_id=scan_id, transport=transport, project_id=project_id,
                                  modules=list(r.modules), manifest=m)
