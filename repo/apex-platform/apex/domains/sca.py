"""Software composition analysis: parse manifests and query OSV by exact version."""
from __future__ import annotations
import json, re
from pathlib import Path
from ..intel.providers import OSVProvider


def parse_requirements(text: str) -> list[tuple[str, str, str]]:
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][\w.\-]*)", line)
        if m:
            out.append(("PyPI", m.group(1).lower(), m.group(2)))
    return out


def parse_package_lock(text: str) -> list[tuple[str, str, str]]:
    out = []
    try:
        d = json.loads(text)
    except ValueError:
        return out
    for p, meta in (d.get("packages") or {}).items():
        if p.startswith("node_modules/") and meta.get("version"):
            out.append(("npm", p.split("node_modules/")[-1], meta["version"]))
    for n, meta in (d.get("dependencies") or {}).items():
        if isinstance(meta, dict) and meta.get("version"):
            out.append(("npm", n, meta["version"]))
    return out


def parse_composer_lock(text: str) -> list[tuple[str, str, str]]:
    try:
        d = json.loads(text)
    except ValueError:
        return []
    return [("Packagist", p["name"], p["version"].lstrip("v")) for p in d.get("packages", []) + d.get("packages-dev", []) if "name" in p and "version" in p]


def collect(path: str | Path) -> list[tuple[str, str, str, str]]:
    root = Path(path)
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.name in ("requirements.txt", "package-lock.json", "composer.lock") and "node_modules" not in p.parts]
    out = []
    for f in files:
        t = f.read_text(errors="replace")
        pk = parse_requirements(t) if f.name == "requirements.txt" else parse_package_lock(t) if f.name == "package-lock.json" else parse_composer_lock(t) if f.name == "composer.lock" else []
        out += [(*x, str(f)) for x in pk]
    return out


async def query(path: str | Path, osv: OSVProvider | None = None) -> dict:
    osv = osv or OSVProvider()
    pkgs = collect(path)
    results, unavailable = [], 0
    for eco, name, ver, f in pkgs:
        r = await osv.package(eco, name, ver)
        if not r.usable:
            unavailable += 1
            continue
        for a in r.advisories:
            results.append({"ecosystem": eco, "package": name, "version": ver, "file": f, "advisory": a.id, "cves": a.cves, "fixed_in": a.fixed_in, "title": a.title})
    return {"packages": len(pkgs), "vulnerable": results, "lookups_unavailable": unavailable, "complete": unavailable == 0}
