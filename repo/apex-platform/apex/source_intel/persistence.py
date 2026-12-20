"""Persistence for source inventory, snapshots and lineage.

Findings and evidence are intentionally absent from this module: they live in
the shared APEX findings database.  These tables store inventory and graph
artefacts plus the parent snapshot needed for incremental analysis.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Engine


def load_previous(engine: Engine | None, roots: list[str]) -> dict[str, dict]:
    """Return {absolute root: {relative path: cached file metadata}}.

    Only the most recent completed or partial snapshot for the same root is
    used.  A missing snapshot simply means a full analysis.
    """
    if engine is None:
        return {}
    out: dict[str, dict] = {}
    with engine.connect() as c:
        for root in roots:
            try:
                resolved = str(Path(root).resolve())
            except OSError:
                continue
            row = c.execute(text("""
                SELECT s.id FROM source_snapshots s
                JOIN source_projects p ON p.id=s.project_id
                WHERE p.root_path=:r AND s.status IN ('complete','partial')
                ORDER BY s.created_at DESC LIMIT 1
            """), {"r": resolved}).mappings().first()
            if not row:
                continue
            files: dict[str, dict] = {}
            for f in c.execute(text("SELECT path,metadata_json,sha256 FROM source_files WHERE snapshot_id=:s"), {"s": row["id"]}).mappings():
                try:
                    meta = json.loads(f["metadata_json"] or "{}")
                except ValueError:
                    meta = {}
                files[f["path"]] = {"sha256": f["sha256"], "metadata": meta}
            out[resolved] = files
    return out


def _file_metadata(project: dict) -> dict[str, dict]:
    # public file rows already carry parse facts except defects; recover defects
    defects_by_file: dict[str, list] = {}
    for d in project.get("defects", []):
        defects_by_file.setdefault(d.get("file"), []).append(d)
    out: dict[str, dict] = {}
    for f in project.get("files", []):
        out[f["path"]] = {
            "sha256": f.get("sha256"),
            "metadata": {
                "parse_status": f.get("parse_status"),
                "parse_error": f.get("parse_error") or "",
                "imports": f.get("imports") or [],
                "symbols": f.get("symbols") or [],
                "calls": f.get("calls") or [],
                "defects": defects_by_file.get(f["path"], []),
                "manifest": (f.get("metadata") or {}).get("manifest", False),
            },
        }
    return out


def persist_source_map(c, source_map: dict | None, scan_id: str, *, trigger: str = "scan") -> None:
    if not source_map:
        return
    now = time.time()
    for project in source_map.get("projects", []):
        pid = str(project.get("project_key") or "")
        if not pid:
            continue
        root = ""
        # The engine deliberately keeps absolute roots out of report data.  The
        # scan config has the authorized root; context supplies it separately
        # below where available.
        existing = c.execute(text("SELECT root_path,last_snapshot_id FROM source_projects WHERE id=:i"), {"i": pid}).mappings().first()
        root_path = project.get("_root_path") or (existing["root_path"] if existing else "")
        if not root_path:
            # Without a root, do not invent one; skip lineage rather than store
            # a misleading project row.
            continue
        parent = existing["last_snapshot_id"] if existing else None
        if existing:
            c.execute(text("UPDATE source_projects SET name=:n,root_path=:r,updated_at=:t WHERE id=:i"),
                      {"i": pid, "n": project.get("root_label") or Path(root_path).name, "r": root_path, "t": now})
        else:
            c.execute(text("INSERT INTO source_projects(id,root_path,name,created_at,updated_at) VALUES (:i,:r,:n,:c,:t)"),
                      {"i": pid, "r": root_path, "n": project.get("root_label") or Path(root_path).name, "c": now, "t": now})
        snap_id = f"{pid}-{scan_id}"
        public = {k: v for k, v in project.items() if not k.startswith("_")}
        status = "complete" if project.get("complete") else "partial"
        c.execute(text("DELETE FROM source_files WHERE snapshot_id=:s"), {"s": snap_id})
        c.execute(text("DELETE FROM source_snapshots WHERE id=:s"), {"s": snap_id})
        c.execute(text("""INSERT INTO source_snapshots(id,project_id,scan_id,parent_snapshot_id,trigger,status,created_at,summary_json,data_json)
                          VALUES (:i,:p,:sc,:pa,:tr,:st,:c,:su,:d)"""),
                  {"i": snap_id, "p": pid, "sc": scan_id, "pa": parent, "tr": trigger, "st": status,
                   "c": now, "su": json.dumps(project.get("summary") or {}, default=str),
                   "d": json.dumps(public, default=str)})
        meta_by_file = _file_metadata(project)
        for f in project.get("files", []):
            c.execute(text("""INSERT INTO source_files(snapshot_id,path,language,sha256,size,lines,parse_status,metadata_json)
                              VALUES (:s,:p,:l,:h,:z,:n,:ps,:m)"""),
                      {"s": snap_id, "p": f["path"], "l": f["language"], "h": f["sha256"],
                       "z": f["size"], "n": f["lines"], "ps": f["parse_status"],
                       "m": json.dumps(meta_by_file.get(f["path"], {}).get("metadata") or {}, default=str)})
        c.execute(text("UPDATE source_projects SET last_snapshot_id=:s,updated_at=:t WHERE id=:i"),
                  {"s": snap_id, "t": now, "i": pid})


def attach_roots(source_map: dict, paths: list[str]) -> dict:
    """Attach the authorized root path only for persistence, never for reports."""
    by_key = {}
    for p in paths:
        try:
            key = __import__("hashlib").sha256(str(Path(p).resolve()).encode()).hexdigest()[:16]
            by_key[key] = str(Path(p).resolve())
        except OSError:
            continue
    for project in source_map.get("projects", []):
        root = by_key.get(str(project.get("project_key")))
        if root:
            project["_root_path"] = root
    return source_map


def list_projects(engine: Engine) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("""
            SELECT p.id,p.name,p.root_path,p.created_at,p.updated_at,p.last_snapshot_id,
                   s.created_at AS snapshot_at,s.status AS snapshot_status
            FROM source_projects p LEFT JOIN source_snapshots s ON s.id=p.last_snapshot_id
            ORDER BY p.updated_at DESC
        """)).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["snapshots"] = c.execute(text("SELECT COUNT(*) FROM source_snapshots WHERE project_id=:p"), {"p": r["id"]}).scalar()
            out.append(d)
        return out


def project_snapshots(engine: Engine, project_id: str) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("""SELECT id,scan_id,parent_snapshot_id,trigger,status,created_at,summary_json
                                 FROM source_snapshots WHERE project_id=:p ORDER BY created_at DESC"""),
                         {"p": project_id}).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["summary"] = json.loads(d.pop("summary_json") or "{}")
            out.append(d)
        return out


def load_snapshot(engine: Engine, snapshot_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("""SELECT s.*,p.name AS project_name,p.root_path
                                FROM source_snapshots s JOIN source_projects p ON p.id=s.project_id
                                WHERE s.id=:i"""), {"i": snapshot_id}).mappings().first()
        if not row:
            return None
        d = dict(row)
        d["summary"] = json.loads(d.pop("summary_json") or "{}")
        d["data"] = json.loads(d.pop("data_json") or "{}")
        return d


def load_scan_source(engine: Engine, scan_id: str) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("""SELECT s.id FROM source_snapshots s WHERE s.scan_id=:s ORDER BY s.created_at"""), {"s": scan_id}).mappings().all()
    return [x for r in rows if (x := load_snapshot(engine, r["id"]))]


def project_latest(engine: Engine, project_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT last_snapshot_id FROM source_projects WHERE id=:p"), {"p": project_id}).mappings().first()
    if not row or not row["last_snapshot_id"]:
        return None
    return load_snapshot(engine, row["last_snapshot_id"])


def combine_snapshots(snaps: list[dict]) -> dict | None:
    if not snaps:
        return None
    projects = [s["data"] for s in snaps if s.get("data")]
    from .engine import merge_projects
    out = merge_projects(projects)
    # Preserve snapshot lineage next to the project data.
    for project, snap in zip(projects, snaps):
        project["snapshot"] = {"id": snap["id"], "scan_id": snap.get("scan_id"),
                               "trigger": snap.get("trigger"), "status": snap.get("status"),
                               "created_at": snap.get("created_at"),
                               "parent_snapshot_id": snap.get("parent_snapshot_id")}
    return out
