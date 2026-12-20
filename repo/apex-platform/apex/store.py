"""Persistence of scan results (idempotent checkpoint writes) and loading."""
from __future__ import annotations
import json, time
from sqlalchemy import text
from sqlalchemy.engine import Engine
from .core.context import ScanContext
from .core.findings import Finding
from .core.graph import AssetGraph
from .core.registry import TestRun


def create_scan(engine: Engine, scan_id: str, target: str, profile: str, scope_json: str, config: dict, tool_version: str, project_id: int | None = None, tenant_id: str | None = None) -> None:
    if tenant_id is None and project_id is not None:
        # Derive tenancy from the owning project so authenticated scans are always
        # tenant-attributable for object-level authorization checks.
        with engine.connect() as c:
            tenant_id = c.execute(text("SELECT tenant_id FROM projects WHERE id=:p"), {"p": project_id}).scalar()
    with engine.begin() as c:
        c.execute(text("INSERT INTO scans(id,project_id,tenant_id,target,profile,status,config_json,scope_json,started_at,tool_version,state_json) VALUES (:i,:p,:ti,:t,:pr,'running',:c,:s,:n,:v,'{}')"),
                  {"i": scan_id, "p": project_id, "ti": tenant_id, "t": target, "pr": profile, "c": json.dumps(config, default=str), "s": scope_json, "n": time.time(), "v": tool_version})


def finish_scan(engine: Engine, scan_id: str, status: str, error: str | None = None) -> None:
    with engine.begin() as c:
        c.execute(text("UPDATE scans SET status=:s, finished_at=:t, error=:e, progress=1 WHERE id=:i"), {"s": status, "t": time.time(), "e": error, "i": scan_id})


def checkpoint(engine: Engine, ctx: ScanContext) -> None:
    sid = ctx.scan_id
    g = ctx.graph
    with engine.begin() as c:
        for tbl in ("assets", "asset_relations", "findings", "evidence", "verification_attempts", "test_results", "wordpress_installs", "endpoints", "tech_fingerprints"):
            c.execute(text(f"DELETE FROM {tbl} WHERE scan_id=:s"), {"s": sid})
        for a in g.assets.values():
            c.execute(text("INSERT INTO assets(id,scan_id,asset_type,key,parent_id,discovery_source,first_seen,last_seen,confidence,in_scope,attrs_json) VALUES (:i,:s,:t,:k,:p,:d,:f,:l,:c,:in,:a)"),
                      {"i": a.id, "s": sid, "t": a.asset_type, "k": a.key, "p": a.parent_id, "d": a.discovery_source, "f": a.first_seen, "l": a.last_seen, "c": a.confidence, "in": int(a.in_scope),
                       "a": json.dumps({"attrs": a.attrs, "technologies": a.technologies, "findings": a.findings}, default=str)})
        for r in g.relations.values():
            c.execute(text("INSERT INTO asset_relations(scan_id,src,dst,rel,source) VALUES (:s,:a,:b,:r,:o)"), {"s": sid, "a": r.src, "b": r.dst, "r": r.rel, "o": r.source})
        for f in ctx.store.all():
            body = f.model_dump(mode="json")
            c.execute(text("INSERT INTO findings(id,scan_id,rule_id,domain,state,severity,confidence,asset,title,body_json) VALUES (:i,:s,:r,:d,:st,:sv,:cf,:a,:t,:b)"),
                      {"i": f.id, "s": sid, "r": f.rule_id, "d": f.domain, "st": f.state.value, "sv": f.severity.value, "cf": f.confidence.value, "a": f.asset, "t": f.title, "b": json.dumps(body)})
            for e in f.evidence:
                c.execute(text("INSERT OR REPLACE INTO evidence(id,scan_id,finding_id,kind,summary,detail,source,sha256,collected_at) VALUES (:i,:s,:f,:k,:su,:d,:so,:h,:t)") if c.dialect.name == "sqlite" else
                          text("INSERT INTO evidence(id,scan_id,finding_id,kind,summary,detail,source,sha256,collected_at) VALUES (:i,:s,:f,:k,:su,:d,:so,:h,:t) ON CONFLICT (scan_id,id) DO NOTHING"),
                          {"i": e.id, "s": sid, "f": f.id, "k": e.kind, "su": e.summary, "d": e.detail, "so": e.source, "h": e.sha256, "t": e.collected_at})
        for v in ctx.verifications:
            c.execute(text("INSERT INTO verification_attempts(scan_id,finding_id,from_state,to_state,reason,at) VALUES (:s,:f,:a,:b,:r,:t)"),
                      {"s": sid, "f": v.finding_id, "a": v.from_state.value, "b": v.to_state.value, "r": v.reason, "t": time.time()})
        latest: dict[str, TestRun] = {}
        for r in ctx.runs:
            latest[r.test_id] = r
        for r in latest.values():
            c.execute(text("INSERT INTO test_results(scan_id,test_id,status,detail,findings,at) VALUES (:s,:t,:st,:d,:f,:a)"), {"s": sid, "t": r.test_id, "st": r.status, "d": r.detail, "f": r.findings, "a": r.at})
        for wp in ctx.shared.get("wordpress", []):
            c.execute(text("INSERT OR REPLACE INTO wordpress_installs(scan_id,site,data_json) VALUES (:s,:u,:d)") if c.dialect.name == "sqlite" else
                      text("INSERT INTO wordpress_installs(scan_id,site,data_json) VALUES (:s,:u,:d)"), {"s": sid, "u": wp["site"], "d": json.dumps(wp, default=str)})
        for e in ctx.shared.get("endpoints", []):
            c.execute(text("INSERT INTO endpoints(scan_id,url,method,kind,params_json,status,source) VALUES (:s,:u,:m,:k,:p,:st,'crawler')"),
                      {"s": sid, "u": e["url"], "m": e["method"], "k": e["kind"], "p": json.dumps(e["params"]), "st": e.get("status")})
        for t in ctx.shared.get("tech", []):
            c.execute(text("INSERT INTO tech_fingerprints(scan_id,asset,product,version,version_status,confidence,evidence_json) VALUES (:s,:a,:p,:v,:vs,:c,:e)"),
                      {"s": sid, "a": t["asset"], "p": t["product"], "v": t["version"], "vs": t["version_status"], "c": t["confidence"], "e": json.dumps(t["indicators"])})
        if ctx.shared.get("research_candidates"):
            from .research.persistence import persist_candidates
            c.execute(text("DELETE FROM research_candidates WHERE scan_id=:s"), {"s": sid})
            persist_candidates(c, sid, ctx.shared["research_candidates"])
        if ctx.shared.get("source_intelligence"):
            from .source_intel.persistence import persist_source_map
            persist_source_map(c, ctx.shared["source_intelligence"], sid)
        if ctx.budget is not None:
            ctx.shared["resource_budget"] = ctx.budget.snapshot()
        light = {k: v for k, v in ctx.shared.items() if k in ("pages", "discovered_pages", "crawl", "crawl_failures", "sitemap_refs", "endpoints", "scripts", "js_endpoints", "robots_disallow", "dns", "api_inventory", "api_documents", "tls", "open_ports", "tech", "authorization_observations", "application_map", "resource_budget")}
        if ctx.shared.get("source_intelligence"):
            si = ctx.shared["source_intelligence"]
            light["source_intelligence_summary"] = {
                "schema": si.get("schema"), "summary": si.get("summary") or {},
                "projects": [{"project_key": p.get("project_key"), "root_label": p.get("root_label"),
                              "summary": (p.get("summary") or {})} for p in si.get("projects", [])],
                "note": "Full inventory, graphs and genealogy are stored in the native source snapshot tables.",
            }
        c.execute(text("UPDATE scans SET state_json=:j WHERE id=:i"), {"j": json.dumps(light, default=str), "i": sid})


def load_scan(engine: Engine, scan_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM scans WHERE id=:i"), {"i": scan_id}).mappings().first()
        if not row:
            return None
        d = dict(row)
        d["config"] = json.loads(d.pop("config_json") or "{}")
        d["scope"] = json.loads(d.pop("scope_json") or "{}")
        d["state"] = json.loads(d.pop("state_json") or "{}")
        d["modules"] = [dict(r) for r in c.execute(text("SELECT module,status,detail,started_at,finished_at FROM scan_modules WHERE scan_id=:i"), {"i": scan_id}).mappings()]
        fr = c.execute(text("SELECT body_json FROM findings WHERE scan_id=:i"), {"i": scan_id}).all()
        d["findings"] = [json.loads(r[0]) for r in fr]
        # Review dispositions are append-only.  Merge the latest instance
        # disposition at load time so a checkpoint cannot erase review context.
        latest_reviews: dict[str, dict] = {}
        for r in c.execute(text("""SELECT finding_id,reviewer,disposition,reason,scope,created_at
                                   FROM finding_reviews WHERE scan_id=:i ORDER BY id"""), {"i": scan_id}).mappings():
            latest_reviews[r["finding_id"]] = dict(r)
        for f in d["findings"]:
            rev = latest_reviews.get(str(f.get("id")))
            if rev:
                f["review_disposition"] = rev["disposition"]
                f["latest_review"] = rev
        d["reviews"] = list(latest_reviews.values())
        ev = c.execute(text("SELECT test_id,status,detail,findings,at FROM test_results WHERE scan_id=:i"), {"i": scan_id}).mappings().all()
        d["test_runs"] = [dict(r) for r in ev]
        gr = {"nodes": [], "edges": []}
        for r in c.execute(text("SELECT * FROM assets WHERE scan_id=:i"), {"i": scan_id}).mappings():
            extra = json.loads(r["attrs_json"])
            gr["nodes"].append({"id": r["id"], "asset_type": r["asset_type"], "key": r["key"], "parent_id": r["parent_id"], "discovery_source": r["discovery_source"],
                                "first_seen": r["first_seen"], "last_seen": r["last_seen"], "confidence": r["confidence"], "in_scope": bool(r["in_scope"]),
                                "attrs": extra.get("attrs", {}), "technologies": extra.get("technologies", []), "findings": extra.get("findings", [])})
        for r in c.execute(text("SELECT src,dst,rel,source FROM asset_relations WHERE scan_id=:i"), {"i": scan_id}).mappings():
            gr["edges"].append(dict(r))
        d["graph"] = gr
        d["wordpress"] = [json.loads(r[0]) for r in c.execute(text("SELECT data_json FROM wordpress_installs WHERE scan_id=:i"), {"i": scan_id})]
        try:
            from .source_intel.persistence import combine_snapshots, load_scan_source
            d["source_intelligence"] = combine_snapshots(load_scan_source(engine, scan_id))
        except Exception:
            d["source_intelligence"] = None
        from . import catalogue
        from .core.registry import REGISTRY, coverage as _cov
        catalogue.load()
        d["coverage"] = _cov(REGISTRY, [TestRun(test_id=r["test_id"], status=r["status"], detail=r["detail"], findings=r["findings"]) for r in d["test_runs"]])
        d["verifications"] = [dict(r) for r in c.execute(text("SELECT finding_id,from_state,to_state,reason,at FROM verification_attempts WHERE scan_id=:i"), {"i": scan_id}).mappings()]
        return d


def list_scans(engine: Engine) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT id,target,profile,status,started_at,finished_at,progress,tool_version FROM scans ORDER BY started_at DESC")).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["findings"] = c.execute(text("SELECT COUNT(*) FROM findings WHERE scan_id=:i"), {"i": r["id"]}).scalar()
            out.append(d)
        return out
