"""Scan manifests: everything needed to understand and repeat a scan."""
from __future__ import annotations

import json
import platform
import sys
import time
from importlib import metadata

from sqlalchemy import text

from .. import __version__
from ..core.registry import REGISTRY, REGISTRY_VERSION
from .resolve import Resolved, sha256

SCHEMA = "apex-manifest/1"
TRACKED = ("httpx", "pydantic", "PyYAML", "SQLAlchemy", "fastapi", "jinja2", "dnspython", "cryptography")


def rule_fingerprint(tid: str) -> dict:
    t = REGISTRY.tests[tid]
    return {"version": t.rule_version, "sha256": sha256(t.model_dump(mode="json"))}


def _versions() -> dict:
    out = {}
    for n in TRACKED:
        try:
            out[n] = metadata.version(n)
        except metadata.PackageNotFoundError:
            out[n] = None
    return out


def build(r: Resolved, plan: dict, scan_id: str | None = None) -> dict:
    auth = (r.scope.get("authorization") or {})
    return {
        "schema": SCHEMA,
        "scan_id": scan_id,
        "created_at": time.time(),
        "tool": {"apex": __version__, "python": sys.version.split()[0], "platform": platform.platform(),
                 "dependencies": _versions()},
        "registry": {"version": REGISTRY_VERSION,
                     "selected_rules": {tid: rule_fingerprint(tid) for tid in r.selected_rules}},
        "config": {"hash": r.config_hash, "layers": r.layers, "effective": r.document, "policy": r.policy.id,
                   "policy_version": r.policy.version},
        "scope": {k: v for k, v in r.scope.items() if k != "authorization"},
        "authorization": {"authorized_by": auth.get("authorized_by"), "reference": auth.get("reference"),
                          "confirmed": auth.get("confirmed")},
        "seeds": {"target": r.target,
                  "crawl_seeds": r.document.get("target_control", {}).get("crawl_seeds", []),
                  "sitemap_paths": r.options.get("sitemap_paths", [])},
        "modules": r.modules,
        "plan_hash": plan.get("plan_hash"),
        "plan_summary": plan.get("rule_summary"),
    }


def save(engine, scan_id: str, manifest: dict) -> None:
    manifest = dict(manifest, scan_id=scan_id)
    with engine.begin() as c:
        c.execute(text("INSERT INTO scan_manifests(scan_id,config_hash,manifest_json,created_at) VALUES (:s,:h,:m,:t)"),
                  {"s": scan_id, "h": manifest["config"]["hash"], "m": json.dumps(manifest, default=str), "t": time.time()})


def load(engine, scan_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT manifest_json FROM scan_manifests WHERE scan_id=:s"), {"s": scan_id}).first()
    return json.loads(row[0]) if row else None


def verify(manifest: dict) -> dict:
    """Compare a stored manifest with the running installation (drift report)."""
    from .. import catalogue
    catalogue.load()
    drift: list[str] = []
    if manifest["tool"]["apex"] != __version__:
        drift.append(f"APEX version differs: manifest {manifest['tool']['apex']}, installed {__version__}")
    if manifest["registry"]["version"] != REGISTRY_VERSION:
        drift.append(f"registry version differs: manifest {manifest['registry']['version']}, installed {REGISTRY_VERSION}")
    for tid, fp in manifest["registry"]["selected_rules"].items():
        if tid not in REGISTRY.tests:
            drift.append(f"rule {tid} no longer exists")
        elif rule_fingerprint(tid)["sha256"] != fp["sha256"]:
            drift.append(f"rule {tid} definition changed since the scan")
    return {"reproducible_with_current_install": not drift, "drift": drift}
