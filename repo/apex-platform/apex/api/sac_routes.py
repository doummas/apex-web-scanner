"""Scan-as-code API: validate, explain, dry-run plan, saved configs, launch, run control, manifests, module detail.

Everything funnels through scanascode.launch so the dashboard, API and CLI share one resolver, planner and launcher.
Server file references (file: parents, source_paths, artifacts) are refused here: the API never reads arbitrary server paths.
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, Field

from .. import store
from ..core.scope import OutOfScope
from ..db import audit
from ..scanascode import launch, manifest as mf, modules as modmeta, presets, resolve as rs, schema, store as sstore
from ..scanascode import loader
from ..scanascode.loader import ConfigError


class ConfigDoc(BaseModel):
    document: dict[str, Any] | None = None
    text: str | None = Field(default=None, max_length=2_000_000, description="YAML or JSON text, parsed by the hardened loader")
    target: str | None = None

    def doc(self) -> dict:
        if (self.document is None) == (self.text is None):
            raise HTTPException(422, {"valid": False, "problems": ["provide exactly one of document or text"]})
        if self.text is not None:
            try:
                return loader.loads(self.text)
            except ConfigError as e:
                raise HTTPException(422, {"valid": False, "problems": _problems(e)})
        return self.document


class LaunchReq(ConfigDoc):
    saved: str | None = Field(default=None, description="id or id@version of a saved configuration")
    project_id: int | None = None


class ThrottleReq(BaseModel):
    rps: float = Field(gt=0, le=50)


def _problems(e: ConfigError) -> list[str]:
    ps = getattr(e, "problems", None)
    return [str(p) for p in ps] if ps else [str(e)]


def _guard_document(doc: dict) -> None:
    for ref in doc.get("extends") or []:
        if isinstance(ref, str) and ref.startswith("file:"):
            raise HTTPException(422, {"valid": False, "problems": ["extends 'file:' references are not permitted through the API; use builtin: or saved:"]})
    for mid, st in ((doc.get("modules") or {}).get("settings") or {}).items():
        try:
            idx = modmeta.setting_index(mid)
        except KeyError:
            continue  # the resolver reports unknown modules precisely
        for k in (st or {}):
            if k in idx and idx[k].local_only:
                raise HTTPException(422, {"valid": False, "problems": [f"modules.settings.{mid}.{k} needs server-side paths and can only be set from the CLI"]})


def register(app, eng, dep) -> None:
    def _prepare(doc: dict, target: str | None):
        _guard_document(doc)
        try:
            return launch.prepare(doc, eng, None, allow_files=False, overrides={"target": target} if target else None)
        except ConfigError as e:
            raise HTTPException(422, {"valid": False, "problems": _problems(e)})

    @app.get("/api/config/schema", dependencies=dep)
    def config_schema() -> dict:
        return schema.json_schema()

    @app.get("/api/config/presets", dependencies=dep)
    def config_presets() -> list[dict]:
        return [{"id": p.id, "name": p.name, "description": p.description, "modules": list(p.modules),
                 "required_mode": p.required_mode} for p in presets.all_presets().values()]

    @app.post("/api/config/validate", dependencies=dep)
    def config_validate(req: ConfigDoc) -> dict:
        r, _ = _prepare(req.doc(), req.target)
        return {"valid": True, "config_hash": r.config_hash, "policy": r.policy.id, "modules": r.modules,
                "notes": r.notes, "warnings": r.warnings, "layers": r.layers}

    @app.post("/api/config/explain", dependencies=dep)
    def config_explain(req: ConfigDoc) -> dict:
        r, _ = _prepare(req.doc(), req.target)
        return {"layers": r.layers, "effective": rs.explain(r), "notes": r.notes}

    @app.post("/api/config/plan", dependencies=dep)
    def config_plan(req: ConfigDoc) -> dict:
        """Dry-run.  Sends no network traffic (enforced by test)."""
        _, pl = _prepare(req.doc(), req.target)
        return pl

    @app.get("/api/configs", dependencies=dep)
    def configs() -> list[dict]:
        return sstore.list_configs(eng)

    @app.post("/api/configs", dependencies=dep, status_code=201)
    def save_config(req: ConfigDoc) -> dict:
        _guard_document(req.doc())
        if req.doc().get("target") or req.target:
            _prepare(req.doc(), req.target)   # full resolve for launchable configs; layers are parse-validated on save
        try:
            return sstore.save_config(eng, req.doc())
        except ConfigError as e:
            raise HTTPException(409, {"problems": _problems(e)})

    @app.get("/api/configs/{ref:path}", dependencies=dep)
    def get_config(ref: str) -> dict:
        try:
            return sstore.get_config(eng, ref)
        except ConfigError as e:
            raise HTTPException(404, str(e))

    @app.post("/api/scans/from-config", dependencies=dep, status_code=202)
    async def scan_from_config(req: LaunchReq) -> dict:
        if (req.document is None and req.text is None) == (req.saved is None):
            raise HTTPException(422, "provide exactly one of document/text or saved")
        doc = None if req.saved else req.doc()
        if req.saved:
            try:
                doc = sstore.get_config(eng, req.saved)
            except ConfigError as e:
                raise HTTPException(404, str(e))
            doc = doc.get("document", doc)
        r, pl = _prepare(doc, req.target)
        try:
            launch.check_launchable(r)
        except OutOfScope as e:
            raise HTTPException(403, f"launch refused: {e}")
        sid = uuid.uuid4().hex[:12]
        task = asyncio.create_task(launch.launch(r, pl, eng, scan_id=sid, project_id=req.project_id))
        app.state.tasks[sid] = task
        for _ in range(100):
            if store.load_scan(eng, sid):
                break
            await asyncio.sleep(0.02)
        return {"id": sid, "status": "running", "config_hash": r.config_hash, "plan_hash": pl.get("plan_hash")}

    # ---- run control
    def _known(sid: str) -> None:
        if not store.load_scan(eng, sid):
            raise HTTPException(404, "unknown scan")

    @app.get("/api/scans/{sid}/control", dependencies=dep)
    def get_control(sid: str) -> dict:
        _known(sid)
        return sstore.get_control(eng, sid)

    @app.post("/api/scans/{sid}/pause", dependencies=dep)
    def pause(sid: str) -> dict:
        _known(sid)
        sstore.set_control(eng, sid, "paused")
        audit(eng, sid, "pause_requested", {})
        return sstore.get_control(eng, sid)

    @app.post("/api/scans/{sid}/resume", dependencies=dep)
    def resume(sid: str) -> dict:
        _known(sid)
        sstore.set_control(eng, sid, "running")
        audit(eng, sid, "resume_requested", {})
        return sstore.get_control(eng, sid)

    @app.post("/api/scans/{sid}/throttle", dependencies=dep)
    def throttle(sid: str, req: ThrottleReq) -> dict:
        _known(sid)
        sstore.set_control(eng, sid, sstore.get_control(eng, sid)["state"], req.rps)
        audit(eng, sid, "throttle_requested", {"rps": req.rps})
        return sstore.get_control(eng, sid)

    @app.get("/api/scans/{sid}/manifest", dependencies=dep)
    def manifest(sid: str, verify: bool = False) -> dict:
        _known(sid)
        m = mf.load(eng, sid)
        if not m:
            raise HTTPException(404, "no manifest stored for this scan (scans created before 0.12 have none)")
        return {"manifest": m, "verification": mf.verify(m) if verify else None}

    # ---- module control centre detail
    @app.get("/api/modules/{mid}/settings", dependencies=dep)
    def module_settings(mid: str) -> dict:
        try:
            return modmeta.describe(mid)
        except KeyError:
            raise HTTPException(404, "unknown module")

    @app.get("/api/module-control", dependencies=dep)
    def module_control() -> dict:
        """Module Control Centre data: declared status class plus runtime availability measured now."""
        import importlib.util, shutil
        from ..scanner import PROFILES
        from ..core.registry import REGISTRY
        from . import sac_routes as _self  # noqa: F401
        from ..scanascode import modmap
        mr = modmap.module_rules()
        runtime = {
            "browser": ("available" if importlib.util.find_spec("playwright") else "unavailable",
                        "Playwright is importable" if importlib.util.find_spec("playwright") else "Playwright is not installed; the module reports unavailable and skips"),
            "nuclei": ("available" if shutil.which("nuclei") else "unavailable",
                       "nuclei binary found on PATH" if shutil.which("nuclei") else "nuclei binary not found; the module reports unavailable"),
        }
        out = []
        for mid, info in modmeta.MODULE_INFO.items():
            d = modmeta.describe(mid)
            av = runtime.get(mid, ("available", "no external dependency"))
            d["runtime"] = {"state": av[0], "detail": av[1]}
            d["profiles"] = sorted(p for p, mods in PROFILES.items() if mid in mods)
            d["rules"] = len(mr.get(mid, ()))
            d["rules_implemented"] = sum(1 for r in mr.get(mid, ()) if REGISTRY.tests[r].implemented)
            out.append(d)
        return {"modules": out, "status_classes": ["implemented_tested", "partial", "offline_artifact_reviewer",
                                                    "external_integration", "lab_only", "unavailable", "not_implemented"]}
