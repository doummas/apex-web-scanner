"""SQLite/PostgreSQL access via SQLAlchemy Core + a small versioned migration runner."""
from __future__ import annotations
import json, re, time
from pathlib import Path
from sqlalchemy import create_engine, text, event
from sqlalchemy.engine import Engine
from .config import get_settings

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_pkg_migrations = Path(__file__).resolve().parent / "migrations"


def make_engine(url: str | None = None) -> Engine:
    url = url or get_settings().database_url
    kw = {}
    if url.startswith("sqlite"):
        kw["connect_args"] = {"check_same_thread": False}
    eng = create_engine(url, future=True, **kw)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _pragma(dbapi_con, _):  # noqa
            cur = dbapi_con.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    return eng


def _migration_files() -> list[Path]:
    d = MIGRATIONS_DIR if MIGRATIONS_DIR.exists() else _pkg_migrations
    return sorted(d.glob("*.sql"))


def migrate(engine: Engine) -> list[str]:
    """Apply pending migrations in order, each inside a transaction. Returns applied names."""
    applied: list[str] = []
    with engine.begin() as c:
        c.execute(text("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at REAL NOT NULL)"))
    for f in _migration_files():
        with engine.begin() as c:
            done = c.execute(text("SELECT 1 FROM schema_migrations WHERE name=:n"), {"n": f.name}).first()
            if done:
                continue
            raw = f.read_text()
            for stmt in [s.strip() for s in raw.split(";") if s.strip()]:
                if engine.dialect.name == "postgresql":
                    stmt = stmt.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
                c.execute(text(stmt))
            c.execute(text("INSERT INTO schema_migrations(name, applied_at) VALUES (:n,:t)"), {"n": f.name, "t": time.time()})
            applied.append(f.name)
    return applied


def audit(engine: Engine, scan_id: str | None, event_name: str, detail: dict) -> None:
    with engine.begin() as c:
        c.execute(text("INSERT INTO audit_logs(scan_id, at, event, detail_json) VALUES (:s,:t,:e,:d)"),
                  {"s": scan_id, "t": time.time(), "e": event_name, "d": json.dumps(detail, default=str)})


def purge_older_than(engine: Engine, days: int) -> int:
    """Retention: securely delete scans (cascade) older than N days. Returns scans removed."""
    cutoff = time.time() - days * 86400
    with engine.begin() as c:
        if engine.dialect.name == "sqlite":
            c.execute(text("PRAGMA secure_delete=ON"))
        ids = [r[0] for r in c.execute(text("SELECT id FROM scans WHERE COALESCE(finished_at, started_at, 0) < :c AND status IN ('completed','completed_with_errors','cancelled','failed')"), {"c": cutoff})]
        for i in ids:
            c.execute(text("DELETE FROM scans WHERE id=:i"), {"i": i})
    return len(ids)
