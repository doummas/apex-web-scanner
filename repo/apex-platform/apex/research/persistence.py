"""Persistence for research candidates, fuzzing, disclosure and CVE records.

Findings stay in the shared ``findings`` table; these tables hold the extra
research record (classification, fuzz artifacts, disclosure timeline). Every
write takes real data from a completed operation; nothing is seeded.
"""
from __future__ import annotations
import hashlib
import json
import time
from sqlalchemy import text
from sqlalchemy.engine import Engine


def _upsert(c, table: str, keys: dict, values: dict) -> None:
    cols = list(values)
    if c.dialect.name == "sqlite":
        sql = f"INSERT OR REPLACE INTO {table}({','.join(cols)}) VALUES ({','.join(':' + k for k in cols)})"
    else:
        sets = ",".join(f"{k}=EXCLUDED.{k}" for k in cols if k not in keys)
        conflict = ",".join(keys)
        sql = (f"INSERT INTO {table}({','.join(cols)}) VALUES ({','.join(':' + k for k in cols)}) "
               f"ON CONFLICT ({conflict}) DO UPDATE SET {sets}" if sets else
               f"INSERT INTO {table}({','.join(cols)}) VALUES ({','.join(':' + k for k in cols)}) ON CONFLICT ({conflict}) DO NOTHING")
    c.execute(text(sql), values)


def persist_candidates(c, scan_id: str | None, candidates: list[dict]) -> int:
    """Write candidate records on an open connection (used inside checkpoint)."""
    n = 0
    for cand in candidates:
        cid = cand.get("id")
        if not cid:
            continue
        h = cand.get("hypothesis") or {}
        _upsert(c, "research_candidates", {"id": cid}, {
            "id": cid, "scan_id": scan_id, "rule_id": cand.get("rule_id", ""),
            "outcome": cand.get("outcome", "potential_security_weakness"),
            "novelty": cand.get("novelty", "unassessed"), "status": cand.get("status", "open"),
            "verified": int(bool(cand.get("verified"))), "asset": h.get("file", ""),
            "title": h.get("title", ""), "created_at": cand.get("created_at", time.time()),
            "body_json": json.dumps(cand, default=str),
        })
        n += 1
    return n


def save_candidates(engine: Engine, scan_id: str | None, candidates: list[dict]) -> int:
    with engine.begin() as c:
        if scan_id:
            c.execute(text("DELETE FROM research_candidates WHERE scan_id=:s"), {"s": scan_id})
        return persist_candidates(c, scan_id, candidates)


def load_candidates(engine: Engine, scan_id: str | None = None, limit: int = 500) -> list[dict]:
    q = "SELECT body_json FROM research_candidates"
    params: dict = {"l": limit}
    if scan_id:
        q += " WHERE scan_id=:s"
        params["s"] = scan_id
    q += " ORDER BY created_at DESC LIMIT :l"
    with engine.connect() as c:
        return [json.loads(r[0]) for r in c.execute(text(q), params)]


def save_fuzz_result(engine: Engine, result, *, target: str, scan_id: str | None = None,
                     run_id: str = "") -> str:
    """Persist a completed FuzzResult, its deduplicated crashes and regressions."""
    rid = run_id or "FR-" + hashlib.sha256(f"{target}|{time.time()}|{result.adapter}".encode()).hexdigest()[:14].upper()
    meta = getattr(result, "metadata", {}) or {}
    with engine.begin() as c:
        _upsert(c, "fuzz_runs", {"id": rid}, {
            "id": rid, "scan_id": scan_id, "target": target, "adapter": result.adapter,
            "available": int(result.available), "exit_code": result.exit_code,
            "duration": result.duration, "crashes_total": int(meta.get("crashes_total", len(result.crashes))),
            "crashes_deduped": int(meta.get("crashes_deduped", len(result.crashes))),
            "stats_json": json.dumps(result.stats, default=str),
            "report_path": meta.get("report_path", ""),
            "note": "" if result.available else result.error,
            "created_at": time.time(),
        })
        for crash in result.crashes:
            cid = "FC-" + crash.sha256[:14].upper()
            tri = crash.__dict__.get("triage") if hasattr(crash, "__dict__") else None
            _upsert(c, "fuzz_crashes", {"id": cid}, {
                "id": cid, "run_id": rid, "sha256": crash.sha256, "path": crash.path,
                "size": crash.size, "kind": crash.kind,
                "bucket": (tri or {}).get("bucket", ""), "security_relevant": (tri or {}).get("security_relevant", ""),
                "dedup_key": (tri or {}).get("dedup_key", ""), "minimized_path": getattr(crash, "minimized_path", ""),
                "stack": crash.stack[:6000], "created_at": time.time(),
            })
        for i, path in enumerate(meta.get("regressions", [])):
            tid = "RT-" + hashlib.sha256(f"{rid}|{path}|{i}".encode()).hexdigest()[:14].upper()
            _upsert(c, "regression_tests", {"id": tid}, {
                "id": tid, "run_id": rid, "crash_id": "", "path": path, "created_at": time.time(),
            })
    return rid


def list_fuzz_runs(engine: Engine, limit: int = 100) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM fuzz_runs ORDER BY created_at DESC LIMIT :l"), {"l": limit}).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["stats"] = json.loads(d.pop("stats_json") or "{}")
            out.append(d)
        return out


def fuzz_run_detail(engine: Engine, run_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM fuzz_runs WHERE id=:i"), {"i": run_id}).mappings().first()
        if not row:
            return None
        d = dict(row)
        d["stats"] = json.loads(d.pop("stats_json") or "{}")
        d["crashes"] = [dict(r) for r in c.execute(text("SELECT * FROM fuzz_crashes WHERE run_id=:i"), {"i": run_id}).mappings()]
        return d


def save_property_results(engine: Engine, results: list[dict], scan_id: str | None = None) -> int:
    n = 0
    with engine.begin() as c:
        for r in results:
            pid = r.get("id") or "PR-" + hashlib.sha256(json.dumps(r, sort_keys=True, default=str).encode()).hexdigest()[:14].upper()
            _upsert(c, "property_results", {"id": pid}, {
                "id": pid, "scan_id": scan_id, "candidate_id": r.get("candidate_id", ""),
                "property_name": r.get("property", r.get("property_name", "")),
                "status": r.get("status", "unknown"), "input_json": json.dumps(r.get("input"), default=str),
                "seed": r.get("seed", 0), "runs": r.get("runs", 0), "detail": r.get("detail", ""),
                "created_at": time.time(),
            })
            n += 1
    return n


def save_disclosure(engine: Engine, record: dict) -> str:
    rid = record.get("id") or "DR-" + hashlib.sha256(f"{record.get('candidate_id')}|{time.time()}".encode()).hexdigest()[:14].upper()
    now = time.time()
    with engine.begin() as c:
        _upsert(c, "disclosure_records", {"id": rid}, {
            "id": rid, "candidate_id": record.get("candidate_id", ""), "state": record.get("state", "draft"),
            "vendor": record.get("vendor", ""), "contact": record.get("contact", ""), "summary": record.get("summary", ""),
            "timeline_json": json.dumps(record.get("timeline", []), default=str),
            "created_at": record.get("created_at", now), "updated_at": now,
        })
    return rid


def list_disclosures(engine: Engine, limit: int = 200) -> list[dict]:
    with engine.connect() as c:
        out = []
        for r in c.execute(text("SELECT * FROM disclosure_records ORDER BY updated_at DESC LIMIT :l"), {"l": limit}).mappings():
            d = dict(r)
            d["timeline"] = json.loads(d.pop("timeline_json") or "[]")
            out.append(d)
        return out


def save_cve_record(engine: Engine, record: dict) -> str:
    rid = record.get("id") or "CV-" + hashlib.sha256(f"{record.get('candidate_id')}|{time.time()}".encode()).hexdigest()[:14].upper()
    with engine.begin() as c:
        _upsert(c, "cve_records", {"id": rid}, {
            "id": rid, "candidate_id": record.get("candidate_id", ""), "state": record.get("state", "requested"),
            "cve_id": record.get("cve_id") or None, "cna": record.get("cna", ""),
            "requested_at": record.get("requested_at"), "assigned_at": record.get("assigned_at"),
            "notes": record.get("notes", ""),
        })
    return rid


def list_cve_records(engine: Engine, limit: int = 200) -> list[dict]:
    with engine.connect() as c:
        return [dict(r) for r in c.execute(text("SELECT * FROM cve_records ORDER BY requested_at DESC LIMIT :l"), {"l": limit}).mappings()]


def research_metrics(engine: Engine) -> dict:
    """Counts derived only from stored records; candidates are never called confirmed."""
    with engine.connect() as c:
        cand = c.execute(text("SELECT outcome, novelty, status, verified, COUNT(*) AS n FROM research_candidates GROUP BY outcome, novelty, status, verified")).mappings().all()
        runs = c.execute(text("SELECT COUNT(*) FROM fuzz_runs")).scalar() or 0
        crashes = c.execute(text("SELECT COUNT(*) FROM fuzz_crashes")).scalar() or 0
        disclosures = c.execute(text("SELECT state, COUNT(*) AS n FROM disclosure_records GROUP BY state")).mappings().all()
        cves = c.execute(text("SELECT COUNT(*) FROM cve_records WHERE cve_id IS NOT NULL")).scalar() or 0
    by_outcome: dict[str, int] = {}
    for r in cand:
        by_outcome[r["outcome"]] = by_outcome.get(r["outcome"], 0) + r["n"]
    return {
        "candidates_total": sum(by_outcome.values()),
        "candidates_by_outcome": by_outcome,
        "fuzz_runs": runs, "fuzz_crashes": crashes,
        "disclosures_by_state": {r["state"]: r["n"] for r in disclosures},
        "cve_ids_assigned": cves,
        "note": "Counts come from stored records. Candidate totals are not confirmed vulnerabilities.",
    }
