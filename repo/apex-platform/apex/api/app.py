"""FastAPI backend. Every scan requires an explicit authorization attestation and is audit-logged.
Optional bearer token: set APEX_API_TOKEN to require 'Authorization: Bearer <token>' on /api/*.
By default the API is meant to bind to localhost only."""
from __future__ import annotations
import asyncio, json, os, time, uuid
from pathlib import Path
from typing import Any
from fastapi import Depends, FastAPI, HTTPException, Header, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.engine import Engine

from .. import __version__, catalogue, store
from ..config import get_settings
from ..core.registry import REGISTRY, REGISTRY_VERSION
from ..core.scope import Scope, Mode, AuthorizationProfile, trigger_emergency_stop, clear_emergency_stop, OutOfScope
from ..db import make_engine, migrate, audit
from ..reporting import render, FORMATS, TEMPLATES, compare_scans
from ..reporting.model import filter_timeline
from ..review import add_review, list_reviews, ReviewError
from ..scanner import PROFILES, MODULES, run_scan, cancel_scan, ACTIVE_RUNNING
from .. import appmap_export

STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    target: str
    profile: str = "web"
    scope: dict[str, Any]
    options: dict[str, Any] = Field(default_factory=dict)
    project_id: int | None = None


class ProjectRequest(BaseModel):
    name: str
    description: str = ""
    retention_days: int = 365


class LookupRequest(BaseModel):
    component_type: str
    component: str
    version: str


class ReviewRequest(BaseModel):
    reviewer: str = Field(min_length=2, max_length=120)
    disposition: str
    reason: str = Field(min_length=3, max_length=2000)
    scope: str = "instance"


class ReportProfileRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    template: str = "technical"
    format: str = "html"
    sections: list[str] = Field(default_factory=list)
    filters: dict[str, Any] = Field(default_factory=dict)
    branding: dict[str, Any] = Field(default_factory=dict)
    include_evidence: bool = True


_ALLOWED_OPTIONS = {"ports", "expected_ports", "max_pages", "offline", "latest_core", "advisory_file", "audit_requests",
                    "expected_blocked", "bola_objects", "privileged_endpoints", "data_urls", "ws_paths", "grpc_targets", "service_ports", "udp_ports",
                    "nuclei_ids", "nuclei_subdirs", "nuclei_timeout", "exclude_tests",
                    "max_depth", "max_endpoints", "max_forms", "max_scripts", "max_resources",
                    "max_browser_states", "max_api_operations", "max_requests", "request_timeout",
                    "max_response_size", "crawl_budget_seconds", "crawl_concurrency", "sitemap_paths",
                    "max_sitemaps"}
# Deliberately not API-settable: identities (credentials), artifacts/nuclei_custom_templates/nuclei_templates/openapi_file/saml_metadata_files (server file paths).


def create_app(engine: Engine | None = None) -> FastAPI:
    catalogue.load()
    eng = engine or make_engine()
    migrate(eng)
    app = FastAPI(title="APEX", version=__version__, description="Authorized security assessment platform")
    app.state.engine = eng
    app.state.tasks = {}
    token = os.environ.get("APEX_API_TOKEN")

    def auth(authorization: str | None = Header(default=None)) -> None:
        if token and authorization != f"Bearer {token}":
            raise HTTPException(401, "missing or invalid bearer token")

    dep = [Depends(auth)]

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "registry_version": REGISTRY_VERSION, "auth_required": bool(token)}

    @app.get("/api/projects", dependencies=dep)
    def projects() -> list[dict]:
        with eng.connect() as c:
            return [dict(r) for r in c.execute(text("SELECT id,name,description,retention_days,created_at FROM projects")).mappings()]

    @app.post("/api/projects", dependencies=dep, status_code=201)
    def create_project(p: ProjectRequest) -> dict:
        with eng.begin() as c:
            try:
                r = c.execute(text("INSERT INTO projects(name,description,retention_days,created_at) VALUES (:n,:d,:r,:t)"), {"n": p.name, "d": p.description, "r": p.retention_days, "t": time.time()})
            except Exception:
                raise HTTPException(409, "project name already exists")
            pid = r.lastrowid
        audit(eng, None, "project_created", {"id": pid, "name": p.name})
        return {"id": pid, **p.model_dump()}

    @app.get("/api/scans", dependencies=dep)
    def scans() -> list[dict]:
        return store.list_scans(eng)

    @app.post("/api/scans", dependencies=dep, status_code=202)
    async def start_scan(req: ScanRequest) -> dict:
        if req.profile not in PROFILES:
            raise HTTPException(422, f"unknown profile; choose from {sorted(PROFILES)}")
        if req.profile == "source":
            raise HTTPException(422, "source profile is only available through the CLI (the API never reads arbitrary server paths)")
        bad = set(req.options) - _ALLOWED_OPTIONS
        if bad:
            raise HTTPException(422, f"options not permitted via API: {sorted(bad)}")
        try:
            scope = Scope(**req.scope)
            scope.require_authorization()
            scope.check_url(req.target)
        except OutOfScope as e:
            raise HTTPException(403, f"scope/authorization refused: {e}")
        except Exception as e:
            raise HTTPException(422, f"invalid scope: {e}")
        sid = uuid.uuid4().hex[:12]
        # the scan row is created by run_scan; register task
        task = asyncio.create_task(run_scan(req.target, scope, req.profile, req.options, engine=eng, scan_id=sid, project_id=req.project_id))
        app.state.tasks[sid] = task
        # wait briefly so the row exists for immediate GETs
        for _ in range(50):
            if store.load_scan(eng, sid):
                break
            await asyncio.sleep(0.02)
        return {"id": sid, "status": "running"}

    def _scan(sid: str) -> dict:
        d = store.load_scan(eng, sid)
        if not d:
            raise HTTPException(404, "unknown scan")
        return d

    @app.get("/api/scans/{sid}", dependencies=dep)
    def get_scan(sid: str) -> dict:
        d = _scan(sid)
        return {k: d[k] for k in ("id", "target", "profile", "status", "started_at", "finished_at", "progress", "error", "tool_version", "modules")} | {"finding_count": len(d["findings"])}

    @app.post("/api/scans/{sid}/cancel", dependencies=dep)
    def cancel(sid: str) -> dict:
        _scan(sid)
        ok = cancel_scan(sid)
        audit(eng, sid, "cancel_requested", {"active": ok})
        return {"id": sid, "cancel_requested": ok}

    @app.get("/api/scans/{sid}/assets", dependencies=dep)
    def assets(sid: str, asset_type: str | None = None) -> list[dict]:
        n = _scan(sid)["graph"]["nodes"]
        return [a for a in n if not asset_type or a["asset_type"] == asset_type]

    @app.get("/api/scans/{sid}/graph", dependencies=dep)
    def graph(sid: str) -> dict:
        return _scan(sid)["graph"]

    @app.get("/api/scans/{sid}/findings", dependencies=dep)
    def findings(sid: str, state: str | None = None, severity: str | None = None, domain: str | None = None, rule_id: str | None = None, q: str | None = None) -> list[dict]:
        out = _scan(sid)["findings"]
        for key, val in (("state", state), ("severity", severity), ("domain", domain), ("rule_id", rule_id)):
            if val:
                out = [f for f in out if f.get(key) == val]
        if q:
            out = [f for f in out if q.lower() in (f["title"] + f["observation"]).lower()]
        return out

    @app.post("/api/scans/{sid}/findings/{fid}/review", dependencies=dep, status_code=201)
    def review_finding(sid: str, fid: str, req: ReviewRequest) -> dict:
        _scan(sid)
        try:
            return add_review(eng, sid, fid, req.reviewer, req.disposition, req.reason, req.scope)
        except ReviewError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/scans/{sid}/findings/{fid}/reviews", dependencies=dep)
    def finding_reviews(sid: str, fid: str) -> list[dict]:
        _scan(sid)
        return list_reviews(eng, sid, fid)

    @app.get("/api/scans/{sid}/reviews", dependencies=dep)
    def scan_reviews(sid: str) -> list[dict]:
        _scan(sid)
        return list_reviews(eng, sid)

    @app.get("/api/scans/{sid}/coverage", dependencies=dep)
    def scan_coverage(sid: str) -> dict:
        return _scan(sid)["coverage"]

    @app.get("/api/scans/{sid}/application", dependencies=dep)
    def application(sid: str) -> dict:
        d = _scan(sid)
        app = (d.get("state") or {}).get("application_map")
        if not app:
            raise HTTPException(404, "application inventory not available for this scan; run a profile that includes the appmap module")
        return app

    @app.get("/api/scans/{sid}/application/export", dependencies=dep)
    def application_export(sid: str, fmt: str = "json", view: str = "architecture") -> Response:
        d = _scan(sid)
        app = (d.get("state") or {}).get("application_map")
        if not app:
            raise HTTPException(404, "application inventory not available for this scan")
        if fmt == "json":
            return Response(json.dumps(app, indent=2, default=str), media_type="application/json")
        if view not in ("sitemap", "architecture", "rtig"):
            raise HTTPException(422, "view must be sitemap, architecture or rtig")
        if fmt == "mermaid":
            return Response(appmap_export.mermaid(app, view), media_type="text/plain")
        if fmt == "svg":
            return Response(appmap_export.svg(app, view), media_type="image/svg+xml")
        raise HTTPException(422, "format must be json, mermaid or svg")

    @app.get("/api/scans/{sid}/wordpress", dependencies=dep)
    def wordpress(sid: str) -> list[dict]:
        return _scan(sid)["wordpress"]

    @app.get("/api/scans/{sid}/source", dependencies=dep)
    def scan_source(sid: str) -> dict:
        d = _scan(sid)
        si = d.get("source_intelligence")
        if not si:
            raise HTTPException(404, "source intelligence not recorded for this scan")
        return si

    @app.get("/api/source/projects", dependencies=dep)
    def source_projects() -> list[dict]:
        from ..source_intel.persistence import list_projects
        out = []
        for p in list_projects(eng):
            p = dict(p)
            # Absolute roots remain server-side. The label is the recorded name.
            p.pop("root_path", None)
            out.append(p)
        return out

    @app.get("/api/source/projects/{pid}", dependencies=dep)
    def source_project(pid: str) -> dict:
        from ..source_intel.persistence import project_latest, project_snapshots
        latest = project_latest(eng, pid)
        if not latest:
            raise HTTPException(404, "unknown source project or no completed snapshot")
        latest.pop("root_path", None)
        return {"project": {k: latest.get(k) for k in ("project_id", "project_name", "scan_id", "trigger", "status", "created_at", "parent_snapshot_id")},
                "snapshots": project_snapshots(eng, pid), "latest": latest}

    @app.get("/api/source/projects/{pid}/snapshots", dependencies=dep)
    def source_project_snapshots(pid: str) -> list[dict]:
        from ..source_intel.persistence import project_snapshots
        return project_snapshots(eng, pid)

    @app.get("/api/source/projects/{pid}/latest", dependencies=dep)
    def source_project_latest(pid: str) -> dict:
        from ..source_intel.persistence import project_latest
        latest = project_latest(eng, pid)
        if not latest:
            raise HTTPException(404, "unknown source project or no completed snapshot")
        latest.pop("root_path", None)
        return latest

    @app.get("/api/source/snapshots/{snapshot_id}", dependencies=dep)
    def source_snapshot(snapshot_id: str) -> dict:
        from ..source_intel.persistence import load_snapshot
        snap = load_snapshot(eng, snapshot_id)
        if not snap:
            raise HTTPException(404, "unknown source snapshot")
        snap.pop("root_path", None)
        return snap

    @app.get("/api/source/projects/{pid}/file", dependencies=dep)
    def source_file(pid: str, path: str, snapshot_id: str | None = None) -> Response:
        """Read one file from a registered APEX source root for source navigation.

        The API never accepts a server path directly: the root comes from the
        stored source-project record, and the requested relative path must stay
        inside it.
        """
        from ..source_intel.persistence import load_snapshot, project_latest
        with eng.connect() as c:
            row = c.execute(text("SELECT root_path,last_snapshot_id FROM source_projects WHERE id=:p"), {"p": pid}).mappings().first()
        if not row:
            raise HTTPException(404, "unknown source project")
        sid = snapshot_id or row["last_snapshot_id"]
        snap = load_snapshot(eng, sid) if sid else None
        if not snap or snap.get("project_id") != pid:
            raise HTTPException(404, "unknown source snapshot for project")
        known = {f.get("path") for f in (snap.get("data") or {}).get("files", [])}
        if path not in known:
            raise HTTPException(404, "file is not part of the recorded source snapshot")
        root = Path(row["root_path"]).resolve()
        target = (root / path).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            raise HTTPException(403, "path escapes the registered source root")
        if not target.is_file():
            raise HTTPException(404, "source file is no longer present on disk; the snapshot record remains")
        if target.stat().st_size > 2_000_000:
            raise HTTPException(413, "source file exceeds the 2 MB viewing limit")
        body = target.read_text(errors="replace")
        return Response(body, media_type="text/plain")

    @app.post("/api/source/projects/{pid}/reanalyze", dependencies=dep, status_code=202)
    async def source_reanalyze(pid: str) -> dict:
        """Re-run the existing source scan for an already-registered root."""
        with eng.connect() as c:
            row = c.execute(text("SELECT root_path,name FROM source_projects WHERE id=:p"), {"p": pid}).mappings().first()
        if not row:
            raise HTTPException(404, "unknown source project")
        root = Path(row["root_path"])
        if not root.is_dir():
            raise HTTPException(409, "registered source root is no longer available")
        scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY,
                      authorization=AuthorizationProfile(authorized_by="apex-local-api",
                                                         reference="registered source root re-analysis", confirmed=True))
        sid = uuid.uuid4().hex[:12]
        task = asyncio.create_task(run_scan(str(root), scope, "source", {"source_paths": [str(root)]},
                                            engine=eng, scan_id=sid))
        app.state.tasks[sid] = task
        audit(eng, sid, "source_reanalysis_started", {"project_id": pid, "root_name": row["name"]})
        for _ in range(50):
            if store.load_scan(eng, sid):
                break
            await asyncio.sleep(0.02)
        return {"id": sid, "status": "running", "project_id": pid}

    @app.get("/api/scans/{sid}/audit", dependencies=dep)
    def audit_log(sid: str) -> list[dict]:
        _scan(sid)
        with eng.connect() as c:
            return [{"at": r[0], "event": r[1], "detail": json.loads(r[2])} for r in c.execute(text("SELECT at,event,detail_json FROM audit_logs WHERE scan_id=:s ORDER BY id"), {"s": sid})]

    @app.get("/api/scans/{sid}/report/{fmt}", dependencies=dep)
    def report(sid: str, fmt: str, template: str | None = None, finding_id: str | None = None,
               compare_to: str | None = None, asset: str | None = None, state: str | None = None,
               severity: str | None = None, confidence: str | None = None, since: str | None = None,
               until: str | None = None, include_evidence: bool | None = None,
               sections: str | None = None, profile_id: str | None = None,
               branding: str | None = None) -> Response:
        if fmt not in FORMATS:
            raise HTTPException(422, f"format must be one of {FORMATS}")
        scan = _scan(sid)
        profile = None
        if profile_id:
            with eng.connect() as c:
                row = c.execute(text("SELECT * FROM report_profiles WHERE id=:i"), {"i": profile_id}).mappings().first()
            if not row:
                raise HTTPException(404, "unknown report profile")
            profile = dict(row)
            if profile["template"] not in TEMPLATES:
                raise HTTPException(422, "invalid profile template")
            # A saved profile supplies its template unless the caller explicitly
            # names one. Presentation selection never changes stored findings.
            if template is None:
                template = profile["template"]
        if template is None:
            template = "technical"
        if template not in TEMPLATES:
            raise HTTPException(422, f"template must be one of {sorted(TEMPLATES)}")
        comparison = None
        if compare_to:
            other = store.load_scan(eng, compare_to)
            if not other:
                raise HTTPException(404, "unknown comparison scan")
            comparison = compare_scans(other, scan)
        filters = {k: v for k, v in {"asset": asset, "state": state, "severity": severity,
                                     "confidence": confidence, "since": since, "until": until}.items() if v}
        selected_sections: list[str] | None = None
        branding_data: dict | None = None
        if branding:
            try:
                branding_data = json.loads(branding)
            except Exception:
                raise HTTPException(422, "branding must be a JSON object")
            if not isinstance(branding_data, dict):
                raise HTTPException(422, "branding must be a JSON object")
            allowed_brand = {"organization", "project", "classification", "footer", "primary_color"}
            if any(k not in allowed_brand for k in branding_data):
                raise HTTPException(422, "unsupported branding field")
            branding_data = {k: str(v)[:300] for k, v in branding_data.items() if v}
            color = branding_data.get("primary_color")
            if color and not (color.startswith("#") and len(color) in (4, 7)):
                raise HTTPException(422, "branding primary_color must be a hex colour")
        if sections is not None:
            selected_sections = [x.strip() for x in sections.split(",") if x.strip()]
        if profile:
            if selected_sections is None:
                selected_sections = json.loads(profile.get("sections_json") or "[]") or None
            if branding_data is None:
                branding_data = json.loads(profile.get("branding_json") or "{}")
            if not filters:
                filters = json.loads(profile.get("filters_json") or "{}")
            if include_evidence is None:
                include_evidence = bool(profile.get("include_evidence"))
        if include_evidence is None:
            include_evidence = True
        try:
            body, media = render(scan, fmt, template, finding_id, comparison, filters,
                                 include_evidence, selected_sections, branding_data)
        except ValueError as e:
            raise HTTPException(422, str(e))
        except RuntimeError as e:
            raise HTTPException(501, str(e))
        return Response(body, media_type=media)

    from .sac_routes import register as _register_sac
    _register_sac(app, eng, dep)
    from ..vpi.routes import register as _register_vpi
    _register_vpi(app, eng, dep)

    @app.get("/api/modules", dependencies=dep)
    def module_catalog() -> dict:
        """Execution transparency: what each module does and what it does not do."""
        from collections import Counter
        domain_tests = Counter(t.domain for t in REGISTRY.tests.values())
        info = {
            "dns": ("live reconnaissance", "DNS records, DNSSEC and email-authentication posture.", []),
            "http": ("live reconnaissance", "HTTP metadata, headers and response observations.", []),
            "tls": ("live network", "TLS configuration and certificate observations.", []),
            "ports": ("live network", "Bounded service-port observations on authorized targets.", ["Not a high-volume port sweep."]),
            "crawl": ("live web", "Scope-validated page and endpoint discovery.", []),
            "browser": ("optional live web", "Scope-validated browser rendering using the shared request budget when Playwright and Chromium are available.", ["Reports unavailable rather than success when the browser dependency cannot launch."]),
            "web_checks": ("live web", "Evidence-based web security checks.", []),
            "js": ("live web", "JavaScript and client-side asset analysis.", []),
            "api": ("live web", "API surface discovery and evidence-based API checks.", []),
            "wordpress": ("live web", "WordPress inventory and vulnerability-intelligence correlation.", []),
            "source": ("local source analysis", "Source-code inventory, parsing and static security rules.", ["Does not prove exploitability."]),
            "research": ("local research", "Hypothesis generation and advisory correlation.", ["Hypotheses remain unconfirmed until independently verified."]),
            "web_active": ("live active verification", "Bounded non-destructive verification probes.", ["No exploitation, credential attacks or denial-of-service testing."]),
            "api_authz": ("live authorization testing", "Identity-based authorization comparisons using explicitly supplied test identities.", ["Does not guess credentials."]),
            "services": ("live network", "Service and database exposure observations.", []),
            "appmap": ("derived analysis", "Application map from persisted crawl, API and source records.", ["Inferred relationships are labelled; they are not executed."]),
            "artifacts": ("offline configuration review", "Read-only review of explicitly supplied cloud, container, Kubernetes, mobile, IAM and related configuration artifacts.", ["Not a live cloud or network scanner.", "Tests without an artifact mapping are skipped."]),
            "nuclei": ("optional live web", "Adapter for an explicitly configured Nuclei installation.", ["Reports unavailable when the external dependency is absent."]),
            "edge_research": ("lab-only active research", "Isolated loopback-only edge-case and business-logic experiments.", ["Cannot be pointed at a production system."]),
            "vpi": ("offline pattern intelligence", "Active human-approved VPI rules evaluated against safe observation bundles supplied by the scan or by authorization observations.", ["VPI rules make no network requests.", "A rule match is a potential issue until analyst review."]),
        }
        modules = []
        for name, mod in MODULES.items():
            kind, capability, limitations = info.get(name, ("module", "", []))
            modules.append({"id": name, "kind": kind, "capability": capability,
                            "limitations": limitations,
                            "depends_on": list(getattr(mod, "depends_on", []) or []),
                            "optional_deps": list(getattr(mod, "optional_deps", []) or []),
                            "profiles": sorted(p for p, names in PROFILES.items() if name in names)})
        return {"modules": modules,
                "profiles": [{"id": k, "modules": v, "distinct": True} for k, v in PROFILES.items()],
                "registry_tests_by_domain": dict(domain_tests),
                "note": "Catalogue tests are not functional scanners. Module kind distinguishes live, optional, offline and lab-only execution."}

    @app.get("/api/reports/templates", dependencies=dep)
    def report_templates() -> dict:
        from ..reporting import model as report_model
        return {"templates": [{"id": k, "name": v,
                               "domains": list(report_model.TEMPLATE_DOMAINS.get(k) or []),
                               "default_sections": list(report_model.TEMPLATE_DEFAULT_SECTIONS[k])}
                              for k, v in TEMPLATES.items()],
                "formats": list(FORMATS),
                "sections": [{"id": k, "name": v} for k, v in report_model.SECTION_LABELS.items()],
                "app_version": __version__,
                "sensitive_evidence": "Reports display only sealed, redacted evidence; raw sensitive evidence is not exposed through the report API."}

    def _profile_payload(req: ReportProfileRequest) -> dict:
        from ..reporting.model import SECTION_LABELS
        if req.template not in TEMPLATES:
            raise HTTPException(422, f"template must be one of {sorted(TEMPLATES)}")
        if req.format not in FORMATS:
            raise HTTPException(422, f"format must be one of {FORMATS}")
        unknown = [x for x in req.sections if x not in SECTION_LABELS]
        if unknown:
            raise HTTPException(422, f"unknown report section(s): {', '.join(unknown)}")
        allowed_filters = {"asset", "state", "severity", "confidence", "since", "until"}
        bad_filters = [x for x in req.filters if x not in allowed_filters]
        if bad_filters:
            raise HTTPException(422, f"unsupported report filter(s): {', '.join(bad_filters)}")
        filters = {k: str(v)[:300] for k, v in req.filters.items() if v not in (None, "")}
        brand = {}
        for k in ("organization", "project", "classification", "footer", "primary_color"):
            if req.branding.get(k):
                brand[k] = str(req.branding[k])[:300]
        color = brand.get("primary_color")
        if color and not (color.startswith("#") and len(color) in (4, 7)):
            raise HTTPException(422, "branding primary_color must be a 3- or 6-digit hex colour")
        return {"name": req.name.strip(), "template": req.template, "format": req.format,
                "sections": req.sections, "filters": filters, "branding": brand,
                "include_evidence": bool(req.include_evidence)}

    @app.get("/api/report-profiles", dependencies=dep)
    def list_report_profiles() -> list[dict]:
        with eng.connect() as c:
            rows = c.execute(text("SELECT * FROM report_profiles ORDER BY updated_at DESC")).mappings().all()
        return [{"id": r["id"], "name": r["name"], "template": r["template"], "format": r["format"],
                 "sections": json.loads(r["sections_json"] or "[]"),
                 "filters": json.loads(r["filters_json"] or "{}"),
                 "branding": json.loads(r["branding_json"] or "{}"),
                 "include_evidence": bool(r["include_evidence"]),
                 "created_at": r["created_at"], "updated_at": r["updated_at"]} for r in rows]

    @app.post("/api/report-profiles", dependencies=dep, status_code=201)
    def create_report_profile(req: ReportProfileRequest) -> dict:
        p = _profile_payload(req)
        pid = uuid.uuid4().hex[:12]
        now = time.time()
        try:
            with eng.begin() as c:
                c.execute(text("INSERT INTO report_profiles(id,name,template,format,sections_json,filters_json,branding_json,include_evidence,created_at,updated_at) "
                               "VALUES (:i,:n,:t,:f,:s,:fl,:b,:e,:c,:u)"),
                          {"i": pid, "n": p["name"], "t": p["template"], "f": p["format"],
                           "s": json.dumps(p["sections"]), "fl": json.dumps(p["filters"]),
                           "b": json.dumps(p["branding"]), "e": int(p["include_evidence"]), "c": now, "u": now})
        except Exception as e:
            if "UNIQUE" in str(e).upper() or "unique" in str(e):
                raise HTTPException(409, "a report profile with this name already exists")
            raise
        audit(eng, None, "report_profile_created", {"profile_id": pid, "template": p["template"], "format": p["format"]})
        return {"id": pid, **p, "created_at": now, "updated_at": now}

    @app.put("/api/report-profiles/{profile_id}", dependencies=dep)
    def update_report_profile(profile_id: str, req: ReportProfileRequest) -> dict:
        p = _profile_payload(req)
        now = time.time()
        with eng.begin() as c:
            exists = c.execute(text("SELECT 1 FROM report_profiles WHERE id=:i"), {"i": profile_id}).first()
            if not exists:
                raise HTTPException(404, "unknown report profile")
            try:
                c.execute(text("UPDATE report_profiles SET name=:n,template=:t,format=:f,sections_json=:s,filters_json=:fl,"
                               "branding_json=:b,include_evidence=:e,updated_at=:u WHERE id=:i"),
                          {"i": profile_id, "n": p["name"], "t": p["template"], "f": p["format"],
                           "s": json.dumps(p["sections"]), "fl": json.dumps(p["filters"]),
                           "b": json.dumps(p["branding"]), "e": int(p["include_evidence"]), "u": now})
            except Exception as e:
                if "UNIQUE" in str(e).upper() or "unique" in str(e):
                    raise HTTPException(409, "a report profile with this name already exists")
                raise
        audit(eng, None, "report_profile_updated", {"profile_id": profile_id, "template": p["template"], "format": p["format"]})
        return {"id": profile_id, **p, "updated_at": now}

    @app.delete("/api/report-profiles/{profile_id}", dependencies=dep, status_code=204)
    def delete_report_profile(profile_id: str) -> Response:
        with eng.begin() as c:
            result = c.execute(text("DELETE FROM report_profiles WHERE id=:i"), {"i": profile_id})
            if result.rowcount == 0:
                raise HTTPException(404, "unknown report profile")
        audit(eng, None, "report_profile_deleted", {"profile_id": profile_id})
        return Response(status_code=204)

    @app.get("/api/scans/{sid}/timeline", dependencies=dep)
    def scan_timeline(sid: str, module: str | None = None, asset: str | None = None,
                      finding_id: str | None = None, q: str | None = None) -> list[dict]:
        from ..reporting.model import build_timeline
        events = build_timeline(_scan(sid), _scan(sid).get("findings", []))
        return filter_timeline(events, module=module, asset=asset, finding_id=finding_id, q=q)

    @app.get("/api/scans/{sid}/compare/{other}", dependencies=dep)
    def compare(sid: str, other: str) -> dict:
        baseline = _scan(other)
        current = _scan(sid)
        return compare_scans(baseline, current)

    @app.get("/api/registry", dependencies=dep)
    def registry(domain: str | None = None, implemented: bool | None = None) -> dict:
        ts = [t for t in REGISTRY.tests.values() if (not domain or t.domain == domain) and (implemented is None or t.implemented == implemented)]
        return {"version": REGISTRY_VERSION, "summary": REGISTRY.summary(),
                "tests": [t.model_dump(mode="json", exclude={"policy"}) | {"mode": t.mode.name} for t in ts]}

    @app.get("/api/research/candidates", dependencies=dep)
    def research_candidates(scan_id: str | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict]:
        from ..research.persistence import load_candidates
        return load_candidates(eng, scan_id, limit)

    @app.get("/api/research/metrics", dependencies=dep)
    def research_metrics() -> dict:
        from ..research.persistence import research_metrics as metrics
        return metrics(eng)

    @app.get("/api/research/adapters", dependencies=dep)
    def research_adapters() -> list[dict]:
        from ..research.fuzzing.adapters import ADAPTERS
        return [{"name": a.name, "language": a.language, "available": a.available()} for a in ADAPTERS.values()]

    @app.get("/api/research/fuzz-runs", dependencies=dep)
    def fuzz_runs(limit: int = Query(100, ge=1, le=500)) -> list[dict]:
        from ..research.persistence import list_fuzz_runs
        return list_fuzz_runs(eng, limit)

    @app.get("/api/research/fuzz-runs/{run_id}", dependencies=dep)
    def fuzz_run(run_id: str) -> dict:
        from ..research.persistence import fuzz_run_detail
        d = fuzz_run_detail(eng, run_id)
        if not d:
            raise HTTPException(404, "unknown fuzz run")
        return d

    @app.get("/api/research/properties", dependencies=dep)
    def property_results(scan_id: str | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict]:
        q = "SELECT * FROM property_results"
        params: dict = {"l": limit}
        if scan_id:
            q += " WHERE scan_id=:s"
            params["s"] = scan_id
        q += " ORDER BY created_at DESC LIMIT :l"
        with eng.connect() as c:
            return [dict(r) for r in c.execute(text(q), params).mappings()]

    @app.get("/api/research/disclosures", dependencies=dep)
    def disclosures() -> list[dict]:
        from ..research.persistence import list_disclosures
        return list_disclosures(eng)

    @app.get("/api/research/cve-records", dependencies=dep)
    def cve_records() -> list[dict]:
        from ..research.persistence import list_cve_records
        return list_cve_records(eng)

    @app.post("/api/intel/version-match", dependencies=dep)
    async def intel_lookup(req: LookupRequest) -> dict:
        """Offline match against the configured local advisory file only (no network)."""
        from ..intel.providers import LocalAdvisoryProvider
        from ..intel.correlate import correlate
        s = get_settings()
        if not s.local_advisory_file:
            raise HTTPException(409, "no local advisory file configured (APEX_LOCAL_ADVISORY_FILE)")
        rep = await correlate(req.component_type, req.component, req.version, "exact", [LocalAdvisoryProvider(str(s.local_advisory_file))])
        return {"complete": rep.complete, "provider_status": rep.provider_status,
                "matches": [{"advisory": m.advisory.redacted(), "verdict": m.verdict.value, "reason": m.reason} for m in rep.matches]}

    @app.post("/api/emergency-stop", dependencies=dep)
    def emergency_stop() -> dict:
        trigger_emergency_stop()
        for o in list(ACTIVE_RUNNING.values()):
            o.cancel()
        audit(eng, None, "emergency_stop", {})
        return {"status": "emergency stop engaged; all scoped requests are refused until reset"}

    @app.post("/api/emergency-stop/reset", dependencies=dep)
    def emergency_reset() -> dict:
        clear_emergency_stop()
        audit(eng, None, "emergency_reset", {})
        return {"status": "cleared"}

    if STATIC.exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

    return app
