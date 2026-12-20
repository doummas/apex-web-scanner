"""FastAPI routes for the Vulnerability Intelligence workspace.

All rows are tenant-scoped. The single-token deployment accepts the operator's
``X-VPI-Tenant`` header (validated identifier, default ``default``); a
multi-user deployment must derive that value from the authenticated principal
before calling the same service functions.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.engine import Engine

from .. import store as scan_store
from ..db import audit
from . import pipeline, store
from .connectors import ConnectorContext, ConnectorError, ConnectorUnavailable
from .rules import RuleValidationError

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class IngestRequest(BaseModel):
    source_id: str = Field(min_length=1, max_length=80)
    limit: int = Field(default=50, ge=1, le=500)
    since: str | None = Field(default=None, max_length=40)
    offline: bool = False


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    validate_fixtures: bool = Field(default=True, alias="validate")
    submit: bool = True


class ReviewBody(BaseModel):
    decision: str = Field(pattern="^(approve|reject|request_changes)$")
    reviewer: str = Field(min_length=2, max_length=120)
    note: str = Field(min_length=3, max_length=2000)


class RunBody(BaseModel):
    cases: list[dict[str, Any]] = Field(default_factory=list, max_length=500)
    scan_id: str | None = None


def register(app, eng: Engine, dep) -> None:
    # Reviewed seed rules are available immediately; proposals remain separate.
    store.ensure_builtin_rules(eng)
    prepared: set[str] = set()

    def tenant_of(x_vpi_tenant: str | None) -> str:
        t = (x_vpi_tenant or "default").strip()
        if not _TENANT_RE.match(t):
            raise HTTPException(422, "X-VPI-Tenant must be a short identifier (letters, digits, underscore, hyphen)")
        if t not in prepared:
            store.ensure_builtin_rules(eng, t)
            store.seed_sources(eng, t)
            prepared.add(t)
        return t

    def _audit(event: str, detail: dict) -> None:
        audit(eng, None, event, detail)

    def _guard(fn):
        try:
            return fn()
        except (ConnectorUnavailable, ConnectorError) as exc:
            raise HTTPException(409 if isinstance(exc, ConnectorUnavailable) else 502, str(exc))
        except RuleValidationError as exc:
            raise HTTPException(422, {"problems": exc.problems})
        except pipeline.PipelineError as exc:
            raise HTTPException(409, str(exc))

    @app.get("/api/vpi/overview", dependencies=dep)
    def vpi_overview(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        return store.overview(eng, tenant_of(x_vpi_tenant))

    @app.get("/api/vpi/reports", dependencies=dep)
    def vpi_reports(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant"),
                    q: str | None = None, cwe: str | None = None, technology: str | None = None,
                    severity: str | None = None, source: str | None = None, confidence: str | None = None,
                    vuln_type: str | None = None, date_from: str | None = None, date_to: str | None = None,
                    limit: int = 200, offset: int = 0) -> dict:
        if limit < 1 or limit > 500 or offset < 0:
            raise HTTPException(422, "limit must be 1..500 and offset must be >= 0")
        t = tenant_of(x_vpi_tenant)
        items = store.list_reports(eng, t, q=q, cwe=cwe, technology=technology, severity=severity, source=source,
                                   confidence=confidence, vuln_type=vuln_type, date_from=date_from, date_to=date_to,
                                   limit=limit, offset=offset)
        return {"tenant_id": t, "count": len(items), "reports": items,
                "note": "Disclosure summaries are stored as reported and carry fact_status=reported_summary_unverified."}

    @app.get("/api/vpi/reports/{report_id}", dependencies=dep)
    def vpi_report(report_id: str, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        r = store.get_report(eng, tenant_of(x_vpi_tenant), report_id)
        if not r:
            raise HTTPException(404, "unknown VPI report")
        return r

    @app.get("/api/vpi/patterns", dependencies=dep)
    def vpi_patterns(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant"), engine: str | None = None) -> dict:
        t = tenant_of(x_vpi_tenant)
        items = store.list_patterns(eng, t, engine_id=engine)
        return {"tenant_id": t, "count": len(items), "patterns": items}

    @app.get("/api/vpi/graph", dependencies=dep)
    def vpi_graph(focus: str | None = None, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        return store.graph(eng, tenant_of(x_vpi_tenant), focus=(focus or "").strip() or None)

    @app.get("/api/vpi/sources", dependencies=dep)
    def vpi_sources(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        out = []
        for s in store.list_sources(eng, tenant_of(x_vpi_tenant)):
            out.append({k: v for k, v in s.items() if k != "config"})
        return out

    @app.post("/api/vpi/ingest", dependencies=dep)
    def vpi_ingest(req: IngestRequest, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        res = _guard(lambda: pipeline.ingest_source(eng, req.source_id, t, limit=req.limit, since=req.since,
                                                    ctx=ConnectorContext(offline=req.offline), actor="api-operator"))
        _audit("vpi_ingest", {"tenant_id": t, "source_id": req.source_id, "new": res.get("new"), "fetched": res.get("fetched")})
        return res

    @app.post("/api/vpi/analyze", dependencies=dep)
    def vpi_analyze(req: AnalyzeRequest | None = None, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        body = req or AnalyzeRequest()
        res = _guard(lambda: pipeline.analyze(eng, t, actor="api-operator", validate=body.validate_fixtures, submit=body.submit))
        _audit("vpi_analyze", {"tenant_id": t, "proposals": len(res.get("proposal_ids") or []), "submitted": len(res.get("submitted") or [])})
        return res

    @app.get("/api/vpi/proposals", dependencies=dep)
    def vpi_proposals(status: str | None = None, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        return store.list_proposals(eng, tenant_of(x_vpi_tenant), status=status)

    @app.get("/api/vpi/proposals/{proposal_id}", dependencies=dep)
    def vpi_proposal(proposal_id: str, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        p = store.get_proposal(eng, tenant_of(x_vpi_tenant), proposal_id)
        if not p:
            raise HTTPException(404, "unknown VPI proposal")
        return p

    @app.post("/api/vpi/proposals/{proposal_id}/validate", dependencies=dep)
    def vpi_validate(proposal_id: str, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        res = _guard(lambda: pipeline.validate_proposal(eng, t, proposal_id, actor="api-operator"))
        _audit("vpi_rule_validated", {"tenant_id": t, "proposal_id": proposal_id, "status": res.get("status"), "test_id": res.get("test", {}).get("id")})
        return res

    @app.post("/api/vpi/proposals/{proposal_id}/submit", dependencies=dep)
    def vpi_submit(proposal_id: str, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        res = _guard(lambda: pipeline.submit_for_review(eng, t, proposal_id, actor="api-operator"))
        _audit("vpi_rule_submitted", {"tenant_id": t, "proposal_id": proposal_id})
        return res

    @app.post("/api/vpi/proposals/{proposal_id}/review", dependencies=dep)
    def vpi_review(proposal_id: str, req: ReviewBody, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        res = _guard(lambda: pipeline.review_proposal(eng, t, proposal_id, decision=req.decision, reviewer=req.reviewer, note=req.note))
        _audit("vpi_rule_review", {"tenant_id": t, "proposal_id": proposal_id, "decision": req.decision, "reviewer": req.reviewer, "status": res.get("status")})
        return res

    @app.get("/api/vpi/rules", dependencies=dep)
    def vpi_rules(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        t = tenant_of(x_vpi_tenant)
        out = []
        for r in store.active_rules(eng, t):
            views = store.list_rule_versions(eng, t, r["rule_id"])
            out.append({"rule_id": r["rule_id"], "version": r["version"], "name": r["rule"].get("name"), "engine": r["rule"].get("engine"),
                        "pattern": r["rule"].get("pattern"), "category": r["rule"].get("category"), "cwe": r["rule"].get("cwe"),
                        "severity": r["rule"].get("severity"), "approved_by": r.get("approved_by"), "approved_at": r.get("approved_at"),
                        "active": r.get("active"), "versions": [{"version": v["version"], "status": v["status"], "active": v["active"],
                                                                  "approved_by": v.get("approved_by"), "approved_at": v.get("approved_at"),
                                                                  "created_at": v.get("created_at")} for v in views]})
        return out

    @app.get("/api/vpi/rules/{rule_id}", dependencies=dep)
    def vpi_rule(rule_id: str, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        versions = store.list_rule_versions(eng, t, rule_id)
        if not versions:
            raise HTTPException(404, "unknown VPI rule")
        return {"rule_id": rule_id, "active": next((v for v in versions if v["active"]), None), "versions": versions}

    @app.get("/api/vpi/tests", dependencies=dep)
    def vpi_tests(rule_id: str | None = None, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        return store.list_rule_tests(eng, tenant_of(x_vpi_tenant), rule_id=rule_id)

    @app.get("/api/vpi/runs", dependencies=dep)
    def vpi_runs(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        return store.list_rule_runs(eng, tenant_of(x_vpi_tenant))

    @app.get("/api/vpi/monitor", dependencies=dep)
    def vpi_monitor(x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        return pipeline.monitor(eng, tenant_of(x_vpi_tenant))

    @app.get("/api/vpi/findings", dependencies=dep)
    def vpi_linked_findings(limit: int = 200, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        if limit < 1 or limit > 500:
            raise HTTPException(422, "limit must be 1..500")
        return store.list_linked_findings(eng, tenant_of(x_vpi_tenant), limit)

    @app.get("/api/vpi/history", dependencies=dep)
    def vpi_history(limit: int = 200, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> list[dict]:
        if limit < 1 or limit > 500:
            raise HTTPException(422, "limit must be 1..500")
        return store.list_events(eng, tenant_of(x_vpi_tenant), limit)

    @app.get("/api/vpi/prioritized", dependencies=dep)
    def vpi_prioritized(scan_id: str | None = None, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        products: list[str] = []
        if scan_id:
            scan = scan_store.load_scan(eng, scan_id)
            if not scan:
                raise HTTPException(404, "unknown scan")
            for tech in (scan.get("state") or {}).get("tech") or []:
                if isinstance(tech, dict) and tech.get("product"):
                    products.append(str(tech["product"]))
        return {"tenant_id": t, "scanned_products": products, "items": pipeline.prioritized(eng, t, scanned_products=products),
                "note": "The priority score is a transparent ordering aid, not a probability. Bounty and popularity are not inputs."}

    @app.post("/api/vpi/rules/run", dependencies=dep)
    def vpi_run_rules(req: RunBody, x_vpi_tenant: str | None = Header(default=None, alias="X-VPI-Tenant")) -> dict:
        t = tenant_of(x_vpi_tenant)
        res = _guard(lambda: pipeline.run_active_rules(eng, t, req.cases, scan_id=req.scan_id, target="api-supplied-observations"))
        _audit("vpi_rules_run", {"tenant_id": t, "cases": len(req.cases), "matches": len(res.get("matches") or [])})
        return res
