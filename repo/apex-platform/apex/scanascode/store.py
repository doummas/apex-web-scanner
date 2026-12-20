"""Saved configurations (append-only, versioned) and run-control state."""
from __future__ import annotations

import json
import time

from sqlalchemy import text

from .loader import ConfigError
from .resolve import parse, sha256


def save_config(engine, doc: dict) -> dict:
    cfg = parse(doc)          # raises ConfigError
    m = cfg.metadata
    with engine.begin() as c:
        exists = c.execute(text("SELECT 1 FROM saved_configs WHERE id=:i AND version=:v"), {"i": m.id, "v": m.version}).first()
        if exists:
            raise ConfigError(f"configuration {m.id}@{m.version} already exists; versions are immutable, bump metadata.version")
        c.execute(text("INSERT INTO saved_configs(id,version,name,level,owner,document_json,sha256,created_at) VALUES (:i,:v,:n,:l,:o,:d,:h,:t)"),
                  {"i": m.id, "v": m.version, "n": m.name, "l": m.level, "o": m.owner, "d": json.dumps(doc), "h": sha256(doc), "t": time.time()})
    return {"id": m.id, "version": m.version, "sha256": sha256(doc)}


def list_configs(engine) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT id,version,name,level,owner,sha256,created_at FROM saved_configs ORDER BY id, created_at DESC")).mappings().all()
    return [dict(r) for r in rows]


def _vkey(v: str):
    return tuple(int(x) for x in v.split("."))


def get_config(engine, ref: str) -> dict:
    """ref: '<id>' (latest version) or '<id>@<version>'."""
    cid, _, ver = ref.partition("@")
    with engine.connect() as c:
        rows = c.execute(text("SELECT version,document_json FROM saved_configs WHERE id=:i"), {"i": cid}).all()
    if not rows:
        raise ConfigError(f"saved configuration {ref!r} not found")
    if ver:
        for v, d in rows:
            if v == ver:
                return json.loads(d)
        raise ConfigError(f"saved configuration {ref!r} not found")
    return json.loads(max(rows, key=lambda r: _vkey(r[0]))[1])


def saved_ref_loader(engine, allow_files: bool = False):
    from pathlib import Path
    from . import loader

    def _load(ref: str, base: Path | None) -> dict:
        if ref.startswith("saved:"):
            return get_config(engine, ref[6:])
        if ref.startswith("file:"):
            if not allow_files:
                raise ConfigError("file: references are not permitted here")
            p = Path(ref[5:])
            if not p.is_absolute() and base is not None:
                p = base / p
            return loader.load_file(p)
        raise ConfigError(f"cannot resolve {ref!r}")
    return _load


# ---- run control ------------------------------------------------------
def set_control(engine, scan_id: str, state: str, rps: float | None = None) -> None:
    with engine.begin() as c:
        c.execute(text("INSERT INTO scan_control(scan_id,state,rps,updated_at) VALUES (:s,:st,:r,:t) "
                       "ON CONFLICT(scan_id) DO UPDATE SET state=:st, rps=COALESCE(:r, rps), updated_at=:t"),
                  {"s": scan_id, "st": state, "r": rps, "t": time.time()})


def get_control(engine, scan_id: str) -> dict:
    with engine.connect() as c:
        row = c.execute(text("SELECT state,rps,updated_at FROM scan_control WHERE scan_id=:s"), {"s": scan_id}).mappings().first()
    return dict(row) if row else {"state": "running", "rps": None, "updated_at": None}
