"""Persistence and read models for VPI. All access is scoped by tenant_id."""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

from .catalog import PATTERNS
from .normalize import normalize_record, pattern_id_for_family
from .rules import builtin_rules

DEFAULT_TENANT = "default"


def _loads(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


def _report_id(tenant: str, source_id: str, external_id: str) -> str:
    return "VPI-RPT-" + hashlib.sha1(f"{tenant}|{source_id}|{external_id}".encode()).hexdigest()[:12].upper()


def event(c, tenant: str, stage: str, subject_type: str, subject_id: str, detail: dict | None = None, actor: str = "system") -> None:
    c.execute(text("INSERT INTO vpi_pipeline_events(tenant_id,stage,subject_type,subject_id,detail_json,actor,created_at) "
                   "VALUES (:t,:s,:st,:si,:d,:a,:n)"),
              {"t": tenant, "s": stage, "st": subject_type, "si": subject_id, "d": json.dumps(detail or {}, default=str), "a": actor, "n": time.time()})


def event_standalone(engine: Engine, tenant: str, stage: str, subject_type: str, subject_id: str, detail: dict | None = None, actor: str = "system") -> None:
    with engine.begin() as c:
        event(c, tenant, stage, subject_type, subject_id, detail, actor)


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
_CATALOG_SOURCES = [
    ('nvd', 'NVD CVE API 2.0', 'cve', 'https://services.nvd.nist.gov/rest/json/cves/2.0', 1, 1, 'https://nvd.nist.gov/developers/terms-of-use', 'Public domain (NVD data)', 'NVD / NIST'),
    ('cisa-kev', 'CISA Known Exploited Vulnerabilities', 'kev', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 1, 1, 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'Public domain (US Government)', 'CISA'),
    ('osv', 'OSV.dev vulnerability API', 'osv', 'https://api.osv.dev/v1/query', 1, 1, 'https://google.github.io/osv.dev/faq/', 'Apache-2.0 / OSV data licenses vary by ecosystem', 'OSV.dev'),
    ('github-advisories', 'GitHub Global Security Advisories', 'github_advisory', 'https://api.github.com/advisories', 1, 1, 'https://docs.github.com/en/site-policy/github-terms/github-terms-of-service', 'GitHub Advisory Database licenses vary', 'GitHub, Inc.'),
    ('hackerone', 'HackerOne Hacktivity (official API)', 'hackerone', 'https://api.hackerone.com/v1/hackers/hacktivity', 0, 1, 'https://www.hackerone.com/terms', 'HackerOne terms, public disclosed reports only', 'HackerOne reporters and programs'),
    ('cert-cc', 'CERT/CC Vulnerability Notes (Atom)', 'cert_rss', 'https://www.kb.cert.org/vuls/atomfeed/', 1, 1, 'https://www.kb.cert.org/vuls/', 'Public advisory feed, retain attribution', 'CERT/CC'),
    ('research-rss', 'Public security research feeds (operator configured)', 'research_rss', '', 0, 1, '', 'Respect each feed license and robots policy', 'Original publishers'),
    ('vendor-rss', 'Vendor security advisories (operator configured Atom/RSS feeds)', 'vendor_rss', '', 0, 1, '', 'Respect each vendor advisory licence', 'Original vendors'),
    ('sample', 'Synthetic VPI research sample (offline)', 'sample', '', 1, 1, '', 'Synthetic test data (CC0)', 'APEX test fixtures'),
]


def seed_sources(engine: Engine, tenant: str = DEFAULT_TENANT) -> None:
    """Insert the built-in source catalogue for a tenant if it has no rows."""
    now = time.time()
    with engine.begin() as c:
        for src in _CATALOG_SOURCES:
            if c.execute(text("SELECT 1 FROM vpi_sources WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": src[0]}).first():
                continue
            c.execute(text("""INSERT INTO vpi_sources(id,name,kind,base_url,enabled,official_api,terms_url,license,attribution,config_json,tenant_id,created_at,updated_at)
                              VALUES (:i,:n,:k,:b,:e,:oa,:tu,:l,:a,'{}',:t,:at,:at)"""),
                      {"i": src[0], "n": src[1], "k": src[2], "b": src[3], "e": src[4], "oa": src[5],
                       "tu": src[6], "l": src[7], "a": src[8], "t": tenant, "at": now})


def list_sources(engine: Engine, tenant: str = DEFAULT_TENANT) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM vpi_sources WHERE tenant_id=:t ORDER BY id"), {"t": tenant}).mappings().all()
    out = []
    for r in rows:
        d = dict(r)
        d["config"] = _loads(d.pop("config_json", "{}"), {})
        d["enabled"] = bool(d.get("enabled"))
        d["official_api"] = bool(d.get("official_api"))
        out.append(d)
    return out


def get_source(engine: Engine, source_id: str, tenant: str = DEFAULT_TENANT) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM vpi_sources WHERE tenant_id=:t AND (id=:s OR kind=:s) ORDER BY CASE WHEN id=:s THEN 0 ELSE 1 END LIMIT 1"),
                         {"t": tenant, "s": source_id}).mappings().first()
    if not row:
        return None
    d = dict(row)
    d["config"] = _loads(d.pop("config_json", "{}"), {})
    d["enabled"] = bool(d.get("enabled"))
    d["official_api"] = bool(d.get("official_api"))
    return d


def save_source(engine: Engine, source: dict, tenant: str = DEFAULT_TENANT) -> dict:
    now = time.time()
    with engine.begin() as c:
        existing = c.execute(text("SELECT * FROM vpi_sources WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": source["id"]}).mappings().first()
        if existing:
            c.execute(text("UPDATE vpi_sources SET name=:n,kind=:k,base_url=:b,enabled=:e,terms_url=:tu,license=:l,attribution=:a,config_json=:c,updated_at=:u "
                           "WHERE tenant_id=:t AND id=:i"),
                      {"n": source.get("name", existing["name"]), "k": source.get("kind", existing["kind"]), "b": source.get("base_url", existing["base_url"]),
                       "e": int(source.get("enabled", existing["enabled"])), "tu": source.get("terms_url", existing["terms_url"]),
                       "l": source.get("license", existing["license"]), "a": source.get("attribution", existing["attribution"]),
                       "c": json.dumps(source.get("config", _loads(existing["config_json"], {})), default=str), "u": now, "t": tenant, "i": source["id"]})
        else:
            c.execute(text("INSERT INTO vpi_sources(id,name,kind,base_url,enabled,official_api,terms_url,license,attribution,config_json,tenant_id,created_at,updated_at) "
                           "VALUES (:i,:n,:k,:b,:e,:oa,:tu,:l,:a,:c,:t,:cr,:u)"),
                      {"i": source["id"], "n": source.get("name", source["id"]), "k": source.get("kind", source["id"]), "b": source.get("base_url", ""),
                       "e": int(source.get("enabled", 0)), "oa": int(source.get("official_api", 1)), "tu": source.get("terms_url", ""),
                       "l": source.get("license", ""), "a": source.get("attribution", ""), "c": json.dumps(source.get("config", {}), default=str),
                       "t": tenant, "cr": now, "u": now})
    return get_source(engine, source["id"], tenant) or source


# ---------------------------------------------------------------------------
# Reports and patterns
# ---------------------------------------------------------------------------
def _report_row(row: Any, full: bool = True) -> dict:
    d = dict(row)
    d["cwe"] = _loads(d.pop("cwe_json", "[]"), [])
    d["products"] = _loads(d.pop("products_json", "[]"), [])
    d["references"] = _loads(d.pop("references_json", "[]"), [])
    raw = _loads(d.pop("raw_json", "{}"), {})
    norm = _loads(d.pop("normalized_json", "{}"), {})
    if full:
        d["raw"] = raw
    d["normalized"] = norm
    d["vulnerability_class"] = norm.get("vulnerability_class")
    d["root_cause_family"] = norm.get("root_cause_family")
    d["suggested_rule_id"] = norm.get("suggested_rule_id")
    d["severity"] = _raw_severity(raw, d.get("id", ""))
    d["kev"] = bool(raw.get("kev"))
    d["cvss"] = raw.get("cvss")
    d["has_active_rule"] = False
    d["confidence"] = d.get("confidence") or "low"
    d["synthetic"] = bool(d.get("synthetic"))
    return d


def insert_discovered(engine: Engine, tenant: str, raw: dict) -> tuple[str, bool]:
    """Store a new source record as discovered. Existing records are idempotent."""
    source_id = str(raw.get("source_id") or "unknown")
    ext = str(raw.get("external_id") or raw.get("cve_id") or raw.get("id") or hashlib.sha1(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()[:16])
    rid = _report_id(tenant, source_id, ext)
    title = str(raw.get("title") or raw.get("summary") or ext)[:500]
    summary = str(raw.get("summary") or "")[:8000]
    cwe = [str(x) for x in (raw.get("cwe") or [])]
    products = [str(x) for x in (raw.get("products") or raw.get("affected_products") or [])][:30]
    refs = [str(x) for x in (raw.get("references") or [])][:40]
    now = time.time()
    with engine.begin() as c:
        existing = c.execute(text("SELECT id FROM vpi_reports WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": rid}).first()
        if existing:
            return rid, False
        c.execute(text("""INSERT INTO vpi_reports(id,tenant_id,source_id,external_id,cve_id,title,summary,disclosure_date,cwe_json,products_json,
                          references_json,raw_json,confidence,fact_status,evidence_level,processing_status,synthetic,ingested_at)
                          VALUES (:i,:t,:s,:e,:cve,:ti,:su,:d,:cw,:pr,:rf,:raw,:cf,:fs,:el,'discovered',:sy,:n)"""),
                  {"i": rid, "t": tenant, "s": source_id, "e": ext[:300], "cve": (str(raw.get("cve_id"))[:40] if raw.get("cve_id") else None),
                   "ti": title, "su": summary, "d": (str(raw.get("disclosure_date"))[:40] if raw.get("disclosure_date") else None),
                   "cw": json.dumps(cwe), "pr": json.dumps(products), "rf": json.dumps(refs),
                   "raw": json.dumps(raw, default=str)[:2_000_000], "cf": str(raw.get("confidence") or "medium") if raw.get("confidence") in ("high", "medium", "low") else "medium",
                   "fs": "reported_summary_unverified", "el": raw.get("evidence_level") or "research_hypothesis",
                   "sy": int(bool(raw.get("synthetic"))), "n": now})
        event(c, tenant, "discovered", "report", rid, {"source_id": source_id, "external_id": ext})
    return rid, True


def pending_normalization(engine: Engine, tenant: str) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM vpi_reports WHERE tenant_id=:t AND processing_status='discovered' ORDER BY ingested_at"), {"t": tenant}).mappings().all()
    return [dict(r) for r in rows]


def persist_normalized(engine: Engine, tenant: str, report_row: dict) -> dict:
    raw = _loads(report_row.get("raw_json", "{}"), {})
    raw.setdefault("source_id", report_row.get("source_id"))
    raw.setdefault("external_id", report_row.get("external_id"))
    raw.setdefault("cve_id", report_row.get("cve_id"))
    raw.setdefault("title", report_row.get("title"))
    raw.setdefault("summary", report_row.get("summary"))
    raw.setdefault("disclosure_date", report_row.get("disclosure_date"))
    raw.setdefault("cwe", _loads(report_row.get("cwe_json", "[]"), []))
    raw.setdefault("products", _loads(report_row.get("products_json", "[]"), []))
    raw.setdefault("references", _loads(report_row.get("references_json", "[]"), []))
    raw.setdefault("evidence_level", report_row.get("evidence_level"))
    raw.setdefault("official", bool(_loads(report_row.get("raw_json", "{}"), {}).get("official")))
    norm = normalize_record(raw)
    now = time.time()
    rid = report_row["id"]
    with engine.begin() as c:
        c.execute(text("UPDATE vpi_reports SET normalized_json=:n,pattern_id=:p,confidence=:cf,evidence_level=:el,fact_status=:fs,processing_status='normalized',normalized_at=:na "
                       "WHERE tenant_id=:t AND id=:i"),
                  {"n": json.dumps(norm, default=str), "p": norm["pattern_id"], "cf": norm["confidence"], "el": norm["evidence_level"],
                   "fs": norm["fact_status"], "na": now, "t": tenant, "i": rid})
        _upsert_pattern(c, tenant, norm)
        # deterministic graph links
        _rel(c, tenant, "report", rid, "instance_of", "pattern", norm["pattern_id"], "same normalized root-cause family")
        _rel(c, tenant, "pattern", norm["pattern_id"], "detected_by_engine", "detection_engine", norm["engine"], "pattern-to-engine mapping")
        _rel(c, tenant, "pattern", norm["pattern_id"], "maps_to_rule", "rule", norm["suggested_rule_id"], "built-in detection rule for this manifestation")
        if raw.get("cve_id"):
            _rel(c, tenant, "report", rid, "has_cve", "cve", str(raw["cve_id"]), "CVE identifier from the source record")
            _rel(c, tenant, "pattern", norm["pattern_id"], "has_cve", "cve", str(raw["cve_id"]), "CVE identifier linked through a pattern member")
        for cwe in norm.get("cwe") or []:
            _rel(c, tenant, "report", rid, "has_cwe", "cwe", cwe, "CWE classification")
            _rel(c, tenant, "pattern", norm["pattern_id"], "has_cwe", "cwe", cwe, "CWE classification")
        for product in norm.get("affected_products") or []:
            _rel(c, tenant, "report", rid, "affects", "product", product, "affected product")
        for ref in norm.get("references") or []:
            _rel(c, tenant, "report", rid, "references", "reference", ref, "advisory reference")
        # Reports in the same root-cause family are correlated even when the
        # vulnerability classifications (patterns) differ.
        siblings = c.execute(text("SELECT id FROM vpi_reports WHERE tenant_id=:t AND pattern_id=:p AND id<>:i"), {"t": tenant, "p": norm["pattern_id"], "i": rid}).all()
        for (other,) in siblings:
            _rel(c, tenant, "report", rid, "same_root_cause", "report", other, norm["root_cause_signature"])
            _rel(c, tenant, "report", other, "same_root_cause", "report", rid, norm["root_cause_signature"])
        c.execute(text("UPDATE vpi_reports SET processing_status='grouped' WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": rid})
        event(c, tenant, "normalized", "report", rid, {"pattern_id": norm["pattern_id"], "class": norm["vulnerability_class"],
                                                        "fact_status": norm["fact_status"], "basis": norm["extraction_basis"]})
    return norm


def _upsert_pattern(c, tenant: str, norm: dict) -> None:
    pid = norm["pattern_id"]
    now = time.time()
    row = c.execute(text("SELECT * FROM vpi_patterns WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": pid}).mappings().first()
    count = c.execute(text("SELECT COUNT(*) FROM vpi_reports WHERE tenant_id=:t AND pattern_id=:i"), {"t": tenant, "i": pid}).scalar() or 0
    values = {"i": pid, "t": tenant, "sig": norm["root_cause_signature"], "n": norm["pattern_name"], "vc": norm["vulnerability_class"],
              "fam": norm["root_cause_family"], "rc": norm["root_cause"], "ac": norm["affected_component"], "tb": norm["trust_boundary"],
              "is": norm["input_source"], "vw": norm["validation_weakness"], "ax": norm["authorization_context"],
              "cond": json.dumps(norm["required_conditions"]), "im": norm["impact"], "rp": norm["remediation_pattern"],
              "do": norm["detection_opportunity"], "fp": json.dumps(norm["false_positive_conditions"]),
              "en": norm["engine"], "det": norm["detector"], "el": "potential_pattern", "cf": norm["confidence"],
              "cnt": count, "u": now}
    if row:
        c.execute(text("""UPDATE vpi_patterns SET name=:n,vulnerability_class=:vc,root_cause=:rc,affected_component=:ac,trust_boundary=:tb,
                          input_source=:is,validation_weakness=:vw,authorization_context=:ax,required_conditions_json=:cond,impact=:im,
                          remediation_pattern=:rp,detection_opportunity=:do,false_positive_conditions_json=:fp,engine=:en,detector=:det,
                          confidence=:cf,report_count=:cnt,updated_at=:u WHERE tenant_id=:t AND id=:i"""), values)
    else:
        c.execute(text("""INSERT INTO vpi_patterns(id,tenant_id,signature,name,vulnerability_class,root_cause_family,root_cause,affected_component,
                          trust_boundary,input_source,validation_weakness,authorization_context,required_conditions_json,impact,remediation_pattern,
                          detection_opportunity,false_positive_conditions_json,engine,detector,evidence_level,confidence,report_count,created_at,updated_at)
                          VALUES (:i,:t,:sig,:n,:vc,:fam,:rc,:ac,:tb,:is,:vw,:ax,:cond,:im,:rp,:do,:fp,:en,:det,:el,:cf,:cnt,:u,:u)"""), values)


def _rel(c, tenant: str, src_type: str, src_id: str, rel: str, dst_type: str, dst_id: str, reason: str = "") -> None:
    if not src_id or not dst_id:
        return
    exists = c.execute(text("SELECT 1 FROM vpi_relationships WHERE tenant_id=:t AND src_type=:st AND src_id=:si AND rel=:r AND dst_type=:dt AND dst_id=:di"),
                       {"t": tenant, "st": src_type, "si": str(src_id)[:500], "r": rel, "dt": dst_type, "di": str(dst_id)[:500]}).first()
    if exists:
        return
    c.execute(text("INSERT INTO vpi_relationships(tenant_id,src_type,src_id,rel,dst_type,dst_id,reason,created_at) VALUES (:t,:st,:si,:r,:dt,:di,:re,:n)"),
              {"t": tenant, "st": src_type, "si": str(src_id)[:500], "r": rel, "dt": dst_type, "di": str(dst_id)[:500], "re": reason[:300], "n": time.time()})


def list_reports(engine: Engine, tenant: str = DEFAULT_TENANT, *, q: str | None = None, cwe: str | None = None,
                 technology: str | None = None, severity: str | None = None, source: str | None = None,
                 confidence: str | None = None, vuln_type: str | None = None, date_from: str | None = None,
                 date_to: str | None = None, limit: int = 200, offset: int = 0) -> list[dict]:
    query = "SELECT * FROM vpi_reports WHERE tenant_id=:t"
    params: dict[str, Any] = {"t": tenant, "l": limit, "o": offset}
    if source:
        query += " AND source_id=:src"; params["src"] = source
    if confidence:
        query += " AND confidence=:cf"; params["cf"] = confidence
    if date_from:
        query += " AND disclosure_date >= :df"; params["df"] = date_from
    if date_to:
        query += " AND disclosure_date <= :dt"; params["dt"] = date_to + ("T23:59:59" if len(date_to) == 10 else "")
    if cwe:
        query += " AND cwe_json LIKE :cwe"; params["cwe"] = f'%"{cwe}"%'
    if technology:
        query += " AND products_json LIKE :tech"; params["tech"] = f"%{technology}%"
    if q:
        query += " AND (lower(title) LIKE :q OR lower(summary) LIKE :q OR lower(COALESCE(cve_id,'')) LIKE :q OR lower(external_id) LIKE :q)"
        params["q"] = f"%{q.lower()}%"
    query += " ORDER BY COALESCE(disclosure_date,'') DESC, ingested_at DESC LIMIT :l OFFSET :o"
    with engine.connect() as c:
        rows = [_report_row(r, full=False) for r in c.execute(text(query), params).mappings()]
    if vuln_type:
        rows = [r for r in rows if (r["normalized"].get("vulnerability_class") == vuln_type or r["normalized"].get("root_cause_family") == vuln_type)]
    if severity:
        rows = [r for r in rows if r.get("severity") == severity]
    active = {r["rule_id"] for r in active_rules(engine, tenant)}
    for r in rows:
        r["has_active_rule"] = bool(r.get("suggested_rule_id") and r["suggested_rule_id"] in active)
    return rows


def _raw_severity(raw: dict, report_id: str = "") -> str:
    if raw.get("severity") in ("critical", "high", "medium", "low", "info"):
        return raw["severity"]
    cvss = raw.get("cvss")
    try:
        cvss = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss = None
    if cvss is not None:
        return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
    return "unknown"


def _report_severity(raw: dict, report_id: str = "") -> str:
    return _raw_severity(raw, report_id)


def pattern_for_pattern(pattern: str) -> str | None:
    meta = PATTERNS.get(pattern)
    return pattern_id_for_family(meta["family"]) if meta else None


def _severity_for_row(row: dict) -> str:
    # normalized rows do not store raw; derive from normalized class metadata.
    p = (row.get("normalized") or {}).get("vulnerability_class")
    return PATTERNS.get(p, {}).get("severity", "unknown") if p else "unknown"


def get_report(engine: Engine, tenant: str, report_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM vpi_reports WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": report_id}).mappings().first()
    if not row:
        return None
    d = _report_row(row)
    d["has_active_rule"] = bool(d.get("suggested_rule_id") in {r["rule_id"] for r in active_rules(engine, tenant)})
    with engine.connect() as c:
        d["relationships"] = [dict(r) for r in c.execute(text("SELECT src_type,src_id,rel,dst_type,dst_id,reason FROM vpi_relationships WHERE tenant_id=:t AND ((src_type='report' AND src_id=:i) OR (dst_type='report' AND dst_id=:i)) ORDER BY rel,dst_id"),
                                                     {"t": tenant, "i": report_id}).mappings()]
        d["linked_findings"] = [dict(r) for r in c.execute(text("SELECT scan_id,finding_id,rule_id,rule_version,pattern_id,created_at FROM vpi_finding_links WHERE tenant_id=:t AND pattern_id=:p ORDER BY created_at DESC LIMIT 50"),
                                                          {"t": tenant, "p": d.get("pattern_id")}).mappings()]
    return d


def list_patterns(engine: Engine, tenant: str = DEFAULT_TENANT, *, engine_id: str | None = None) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM vpi_patterns WHERE tenant_id=:t ORDER BY report_count DESC, updated_at DESC"), {"t": tenant}).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            if engine_id and d["engine"] != engine_id:
                continue
            d["required_conditions"] = _loads(d.pop("required_conditions_json", "[]"), [])
            d["false_positive_conditions"] = _loads(d.pop("false_positive_conditions_json", "[]"), [])
            d["manifestations"] = [dict(x) for x in c.execute(text("SELECT id, external_id, cve_id, title, normalized_json, disclosure_date, source_id, evidence_level, confidence FROM vpi_reports WHERE tenant_id=:t AND pattern_id=:p ORDER BY COALESCE(disclosure_date,'') DESC"),
                                                                          {"t": tenant, "p": d["id"]}).mappings()]
            for m in d["manifestations"]:
                norm = _loads(m.pop("normalized_json", "{}"), {})
                m["vulnerability_class"] = norm.get("vulnerability_class")
                m["suggested_rule_id"] = norm.get("suggested_rule_id")
                m["severity"] = PATTERNS.get(norm.get("vulnerability_class", ""), {}).get("severity", "unknown")
            d["rule_ids"] = sorted({m["suggested_rule_id"] for m in d["manifestations"] if m.get("suggested_rule_id")})
            out.append(d)
    return out


# ---------------------------------------------------------------------------
# Rules, proposals, tests, reviews, runs
# ---------------------------------------------------------------------------
def ensure_builtin_rules(engine: Engine, tenant: str = DEFAULT_TENANT) -> int:
    """Register reviewed seed rules once. Existing versions are never overwritten."""
    n = 0
    with engine.begin() as c:
        for rule in builtin_rules():
            exists = c.execute(text("SELECT 1 FROM vpi_rule_versions WHERE tenant_id=:t AND rule_id=:r AND version=:v"),
                               {"t": tenant, "r": rule["rule_id"], "v": rule["version"]}).first()
            if exists:
                continue
            now = time.time()
            c.execute(text("INSERT INTO vpi_rule_versions(tenant_id,rule_id,version,proposal_id,status,active,rule_json,approved_by,approved_at,review_note,created_at) "
                           "VALUES (:t,:r,:v,NULL,'approved',1,:j,'builtin-catalogue-review',:n,:note,:n)"),
                      {"t": tenant, "r": rule["rule_id"], "v": rule["version"], "j": json.dumps(rule, default=str), "n": now,
                       "note": "Seed rule reviewed with the VPI implementation; positive and negative fixtures embedded."})
            # Mirror into the existing APEX detection_rules table for cross-subsystem visibility.
            dr = c.execute(text("SELECT 1 FROM detection_rules WHERE id=:i"), {"i": f"{rule['rule_id']}@{rule['version']}"}).first()
            if not dr:
                c.execute(text("INSERT INTO detection_rules(id,version,domain,data_json,updated_at) VALUES (:i,:v,'vpi',:j,:n)"),
                          {"i": f"{rule['rule_id']}@{rule['version']}", "v": rule["version"], "j": json.dumps(rule, default=str), "n": now})
            n += 1
        if n:
            event(c, tenant, "seed_rules", "rule_catalogue", "builtin", {"added": n, "total": len(builtin_rules())})
    return n


def _version_row(row: Any) -> dict:
    d = dict(row)
    d["rule"] = _loads(d.pop("rule_json", "{}"), {})
    d["active"] = bool(d.get("active"))
    return d


def active_rules(engine: Engine, tenant: str = DEFAULT_TENANT) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM vpi_rule_versions WHERE tenant_id=:t AND active=1 ORDER BY rule_id, id"), {"t": tenant}).mappings().all()
    latest: dict[str, dict] = {}
    for r in rows:
        d = _version_row(r)
        latest[d["rule_id"]] = d
    return sorted(latest.values(), key=lambda x: x["rule_id"])


def rule_version(engine: Engine, tenant: str, rule_id: str, version: str | None = None) -> dict | None:
    with engine.connect() as c:
        if version:
            row = c.execute(text("SELECT * FROM vpi_rule_versions WHERE tenant_id=:t AND rule_id=:r AND version=:v"), {"t": tenant, "r": rule_id, "v": version}).mappings().first()
        else:
            row = c.execute(text("SELECT * FROM vpi_rule_versions WHERE tenant_id=:t AND rule_id=:r ORDER BY active DESC, id DESC LIMIT 1"), {"t": tenant, "r": rule_id}).mappings().first()
    return _version_row(row) if row else None


def list_rule_versions(engine: Engine, tenant: str = DEFAULT_TENANT, rule_id: str | None = None) -> list[dict]:
    q = "SELECT * FROM vpi_rule_versions WHERE tenant_id=:t"
    p: dict[str, Any] = {"t": tenant}
    if rule_id:
        q += " AND rule_id=:r"; p["r"] = rule_id
    q += " ORDER BY rule_id, id DESC"
    with engine.connect() as c:
        return [_version_row(r) for r in c.execute(text(q), p).mappings()]


def create_proposal(engine: Engine, tenant: str, rule: dict, pattern_id: str | None, rationale: str, source_refs: list[str], generated_by: str = "deterministic-template") -> dict:
    pid = "VPI-PROP-" + uuid.uuid4().hex[:10].upper()
    now = time.time()
    with engine.begin() as c:
        c.execute(text("""INSERT INTO vpi_rule_proposals(id,tenant_id,pattern_id,rule_id,name,status,engine,detector,rule_json,rationale,
                          source_refs_json,generated_by,created_at,updated_at) VALUES (:i,:t,:p,:r,:n,'proposed',:e,:d,:j,:ra,:s,:g,:c,:u)"""),
                  {"i": pid, "t": tenant, "p": pattern_id, "r": rule["rule_id"], "n": rule["name"], "e": rule["engine"], "d": rule["detector"],
                   "j": json.dumps(rule, default=str), "ra": rationale[:4000], "s": json.dumps(source_refs), "g": generated_by, "c": now, "u": now})
        _rel(c, tenant, "proposal", pid, "proposes_rule", "rule", rule["rule_id"], "AI/template proposal awaiting validation and human review")
        event(c, tenant, "proposed", "proposal", pid, {"rule_id": rule["rule_id"], "pattern_id": pattern_id, "generated_by": generated_by})
    return get_proposal(engine, tenant, pid) or {}


def _proposal_row(row: Any) -> dict:
    d = dict(row)
    d["rule"] = _loads(d.pop("rule_json", "{}"), {})
    d["source_refs"] = _loads(d.pop("source_refs_json", "[]"), [])
    return d


def get_proposal(engine: Engine, tenant: str, proposal_id: str) -> dict | None:
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM vpi_rule_proposals WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": proposal_id}).mappings().first()
        if not row:
            return None
        d = _proposal_row(row)
        d["reviews"] = [dict(r) for r in c.execute(text("SELECT decision,reviewer,note,created_at FROM vpi_rule_reviews WHERE tenant_id=:t AND proposal_id=:i ORDER BY id"), {"t": tenant, "i": proposal_id}).mappings()]
        d["tests"] = list_rule_tests(engine, tenant, rule_id=d["rule_id"], proposal_id=proposal_id)
        d["latest_test"] = d["tests"][0] if d["tests"] else None
    return d


def list_proposals(engine: Engine, tenant: str = DEFAULT_TENANT, status: str | None = None) -> list[dict]:
    q = "SELECT * FROM vpi_rule_proposals WHERE tenant_id=:t"
    p: dict[str, Any] = {"t": tenant}
    if status:
        q += " AND status=:s"; p["s"] = status
    q += " ORDER BY created_at DESC"
    with engine.connect() as c:
        out = []
        for r in c.execute(text(q), p).mappings():
            d = _proposal_row(r)
            tests = c.execute(text("SELECT * FROM vpi_rule_tests WHERE tenant_id=:t AND proposal_id=:i ORDER BY created_at DESC LIMIT 1"), {"t": tenant, "i": d["id"]}).mappings().first()
            d["latest_test"] = _test_row(tests) if tests else None
            d["reviews"] = [dict(x) for x in c.execute(text("SELECT decision,reviewer,note,created_at FROM vpi_rule_reviews WHERE tenant_id=:t AND proposal_id=:i ORDER BY id"), {"t": tenant, "i": d["id"]}).mappings()]
            out.append(d)
    return out


def update_proposal(engine: Engine, tenant: str, proposal_id: str, *, status: str | None = None, rule: dict | None = None, rationale: str | None = None) -> None:
    with engine.begin() as c:
        row = c.execute(text("SELECT * FROM vpi_rule_proposals WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": proposal_id}).mappings().first()
        if not row:
            return
        c.execute(text("UPDATE vpi_rule_proposals SET status=:s,rule_json=:j,rationale=:ra,updated_at=:u WHERE tenant_id=:t AND id=:i"),
                  {"s": status or row["status"], "j": json.dumps(rule, default=str) if rule is not None else row["rule_json"],
                   "ra": rationale if rationale is not None else row["rationale"], "u": time.time(), "t": tenant, "i": proposal_id})


def add_review(engine: Engine, tenant: str, proposal_id: str, rule_id: str, decision: str, reviewer: str, note: str) -> None:
    with engine.begin() as c:
        c.execute(text("INSERT INTO vpi_rule_reviews(tenant_id,proposal_id,rule_id,decision,reviewer,note,created_at) VALUES (:t,:p,:r,:d,:rv,:n,:at)"),
                  {"t": tenant, "p": proposal_id, "r": rule_id, "d": decision, "rv": reviewer, "n": note[:2000], "at": time.time()})
        event(c, tenant, f"review_{decision}", "proposal", proposal_id, {"rule_id": rule_id, "reviewer": reviewer, "note": note[:500]}, actor=reviewer)


def _test_row(row: Any) -> dict:
    d = dict(row)
    d["details"] = _loads(d.pop("details_json", "{}"), {})
    return d


def save_rule_test(engine: Engine, tenant: str, rule_id: str, result: dict, *, proposal_id: str | None = None, rule_version: str = "", suite: str = "embedded") -> dict:
    tid = "VPI-TEST-" + uuid.uuid4().hex[:10].upper()
    with engine.begin() as c:
        c.execute(text("""INSERT INTO vpi_rule_tests(id,tenant_id,proposal_id,rule_id,rule_version,suite,positive_total,negative_total,true_positive,
                          false_negative,false_positive,true_negative,tpr,fpr,fnr,detection_latency_ms,evidence_completeness,execution_cost_ms,
                          status,details_json,created_at) VALUES (:i,:t,:p,:r,:v,:su,:pt,:nt,:tp,:fn,:fp,:tn,:tpr,:fpr,:fnr,:lat,:ec,:cost,:st,:d,:at)"""),
                  {"i": tid, "t": tenant, "p": proposal_id, "r": rule_id, "v": rule_version, "su": suite,
                   "pt": result.get("positive_total", 0), "nt": result.get("negative_total", 0), "tp": result.get("true_positive", 0),
                   "fn": result.get("false_negative", 0), "fp": result.get("false_positive", 0), "tn": result.get("true_negative", 0),
                   "tpr": result.get("tpr", 0), "fpr": result.get("fpr", 0), "fnr": result.get("fnr", 0),
                   "lat": result.get("detection_latency_ms", 0), "ec": result.get("evidence_completeness", 0),
                   "cost": result.get("execution_cost_ms", 0), "st": result.get("status", "unknown"),
                   "d": json.dumps(result.get("details") or [], default=str), "at": time.time()})
        event(c, tenant, "rule_validated", "rule", rule_id, {"proposal_id": proposal_id, "test_id": tid, "status": result.get("status"),
                                                              "tpr": result.get("tpr"), "fpr": result.get("fpr")})
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM vpi_rule_tests WHERE tenant_id=:t AND id=:i"), {"t": tenant, "i": tid}).mappings().first()
    return _test_row(row) if row else {}


def list_rule_tests(engine: Engine, tenant: str = DEFAULT_TENANT, *, rule_id: str | None = None, proposal_id: str | None = None, limit: int = 200) -> list[dict]:
    q = "SELECT * FROM vpi_rule_tests WHERE tenant_id=:t"
    p: dict[str, Any] = {"t": tenant, "l": limit}
    if rule_id:
        q += " AND rule_id=:r"; p["r"] = rule_id
    if proposal_id:
        q += " AND proposal_id=:p"; p["p"] = proposal_id
    q += " ORDER BY created_at DESC LIMIT :l"
    with engine.connect() as c:
        return [_test_row(r) for r in c.execute(text(q), p).mappings()]


def publish_version(engine: Engine, tenant: str, rule: dict, proposal_id: str, reviewer: str, note: str) -> dict:
    """Publish a reviewed version. Deactivates older versions atomically."""
    with engine.begin() as c:
        c.execute(text("UPDATE vpi_rule_versions SET active=0 WHERE tenant_id=:t AND rule_id=:r"), {"t": tenant, "r": rule["rule_id"]})
        now = time.time()
        c.execute(text("INSERT INTO vpi_rule_versions(tenant_id,rule_id,version,proposal_id,status,active,rule_json,approved_by,approved_at,review_note,created_at) "
                       "VALUES (:t,:r,:v,:p,'approved',1,:j,:by,:n,:note,:n)"),
                  {"t": tenant, "r": rule["rule_id"], "v": rule["version"], "p": proposal_id, "j": json.dumps(rule, default=str),
                   "by": reviewer, "n": now, "note": note[:2000]})
        dr_id = f"{rule['rule_id']}@{rule['version']}"
        if not c.execute(text("SELECT 1 FROM detection_rules WHERE id=:i"), {"i": dr_id}).first():
            c.execute(text("INSERT INTO detection_rules(id,version,domain,data_json,updated_at) VALUES (:i,:v,'vpi',:j,:n)"),
                      {"i": dr_id, "v": rule["version"], "j": json.dumps(rule, default=str), "n": now})
        event(c, tenant, "published", "rule", rule["rule_id"], {"version": rule["version"], "proposal_id": proposal_id, "reviewer": reviewer}, actor=reviewer)
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM vpi_rule_versions WHERE tenant_id=:t AND rule_id=:r AND version=:v"), {"t": tenant, "r": rule["rule_id"], "v": rule["version"]}).mappings().first()
    return _version_row(row) if row else {}


def record_rule_run(engine: Engine, tenant: str, rule_id: str, rule_version: str, scan_id: str | None, target: str,
                    findings: int, cases_total: int, duration_ms: float, status: str = "executed") -> None:
    with engine.begin() as c:
        c.execute(text("INSERT INTO vpi_rule_runs(tenant_id,rule_id,rule_version,scan_id,target,findings,cases_total,duration_ms,status,created_at) "
                       "VALUES (:t,:r,:v,:s,:tg,:f,:c,:d,:st,:n)"),
                  {"t": tenant, "r": rule_id, "v": rule_version, "s": scan_id, "tg": target[:500], "f": findings, "c": cases_total,
                   "d": duration_ms, "st": status, "n": time.time()})


def link_finding(engine: Engine, tenant: str, scan_id: str, finding_id: str, rule_id: str, rule_version: str, pattern_id: str | None, evidence_sha256: str) -> None:
    with engine.begin() as c:
        exists = c.execute(text("SELECT 1 FROM vpi_finding_links WHERE tenant_id=:t AND scan_id=:s AND finding_id=:f AND rule_id=:r"),
                           {"t": tenant, "s": scan_id, "f": finding_id, "r": rule_id}).first()
        if exists:
            return
        c.execute(text("INSERT INTO vpi_finding_links(tenant_id,scan_id,finding_id,rule_id,rule_version,pattern_id,evidence_sha256,created_at) "
                       "VALUES (:t,:s,:f,:r,:v,:p,:e,:n)"),
                  {"t": tenant, "s": scan_id, "f": finding_id, "r": rule_id, "v": rule_version, "p": pattern_id, "e": evidence_sha256[:64], "n": time.time()})
        if pattern_id:
            _rel(c, tenant, "finding", f"{scan_id}:{finding_id}", "finding_of_pattern", "pattern", pattern_id, "VPI rule finding")
            _rel(c, tenant, "finding", f"{scan_id}:{finding_id}", "detected_by_rule", "rule", rule_id, "VPI rule finding")


def list_rule_runs(engine: Engine, tenant: str = DEFAULT_TENANT, limit: int = 200) -> list[dict]:
    with engine.connect() as c:
        return [dict(r) for r in c.execute(text("SELECT * FROM vpi_rule_runs WHERE tenant_id=:t ORDER BY created_at DESC LIMIT :l"), {"t": tenant, "l": limit}).mappings()]


def list_events(engine: Engine, tenant: str = DEFAULT_TENANT, limit: int = 200) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("SELECT * FROM vpi_pipeline_events WHERE tenant_id=:t ORDER BY id DESC LIMIT :l"), {"t": tenant, "l": limit}).mappings().all()
    out = []
    for r in rows:
        d = dict(r)
        d["detail"] = _loads(d.pop("detail_json", "{}"), {})
        out.append(d)
    return out


# ---------------------------------------------------------------------------
# Graph, overview and prioritization inputs
# ---------------------------------------------------------------------------
def graph(engine: Engine, tenant: str = DEFAULT_TENANT, focus: str | None = None) -> dict:
    with engine.connect() as c:
        rels = [dict(r) for r in c.execute(text("SELECT src_type,src_id,rel,dst_type,dst_id,reason FROM vpi_relationships WHERE tenant_id=:t ORDER BY id"), {"t": tenant}).mappings()]
        for r in c.execute(text("""SELECT f.scan_id, f.id, f.title, f.rule_id, f.severity, l.pattern_id FROM vpi_finding_links l
                                   JOIN findings f ON f.scan_id=l.scan_id AND f.id=l.finding_id WHERE l.tenant_id=:t"""), {"t": tenant}):
            rels.append({"src_type": "findings", "src_id": f"{r[0]}:{r[1]}", "rel": "found_by_rule", "dst_type": "rule", "dst_id": r[3], "reason": "VPI rule executed in a scan"})
    seen: set[tuple] = set()
    uniq = []
    for r in rels:
        k = (r["src_type"], r["src_id"], r["rel"], r["dst_type"], r["dst_id"])
        if k not in seen:
            seen.add(k); uniq.append(r)
    nodes: dict[str, dict] = {}
    for r in uniq:
        for side in ("src", "dst"):
            key = f"{r[side + '_type']}:{r[side + '_id']}"
            nodes.setdefault(key, {"id": key, "type": r[side + "_type"], "label": str(r[side + "_id"])[:180]})
    # Put human-readable labels on graph nodes where a persisted record exists.
    with engine.connect() as c:
        for row in c.execute(text("SELECT id,title FROM vpi_reports WHERE tenant_id=:t"), {"t": tenant}):
            key = f"report:{row[0]}"
            if key in nodes:
                nodes[key]["label"] = str(row[1])[:180]
        for row in c.execute(text("SELECT id,name FROM vpi_patterns WHERE tenant_id=:t"), {"t": tenant}):
            key = f"pattern:{row[0]}"
            if key in nodes:
                nodes[key]["label"] = str(row[1])[:180]
        for row in c.execute(text("SELECT rule_id,version,rule_json FROM vpi_rule_versions WHERE tenant_id=:t AND active=1"), {"t": tenant}):
            key = f"rule:{row[0]}"
            if key in nodes:
                nodes[key]["label"] = str(_loads(row[2], {}).get("name") or row[0]) + f" v{row[1]}"
    if focus:
        f = focus.lower()
        keep = {k for k, n in nodes.items() if f in k.lower() or f in str(n["label"]).lower()}
        keep |= {f"{r['src_type']}:{r['src_id']}" for r in uniq if f"{r['dst_type']}:{r['dst_id']}" in keep} | {f"{r['dst_type']}:{r['dst_id']}" for r in uniq if f"{r['src_type']}:{r['src_id']}" in keep}
        uniq = [r for r in uniq if f"{r['src_type']}:{r['src_id']}" in keep and f"{r['dst_type']}:{r['dst_id']}" in keep]
        nodes = {k: v for k, v in nodes.items() if k in keep}
    node_list = sorted(nodes.values(), key=lambda x: (x["type"], x["id"]))
    edges = [{**r, "source": f"{r['src_type']}:{r['src_id']}", "target": f"{r['dst_type']}:{r['dst_id']}"} for r in uniq]
    return {"nodes": node_list, "edges": edges, "note": "Edges come from persisted VPI relationships and linked APEX findings."}


def _catalog_coverage(active: list[dict]) -> dict:
    active_ids = {r["rule_id"] for r in active}
    covered = [m["rule_id"] for m in PATTERNS.values() if m["rule_id"] in active_ids]
    all_ids = [m["rule_id"] for m in PATTERNS.values()]
    return {"catalog_patterns": len(all_ids), "active_rules": len(active_ids), "covered_catalog_patterns": len(covered),
            "uncovered_catalog_patterns": sorted(set(all_ids) - set(covered)), "percent_of_catalog_covered": round(100 * len(covered) / len(all_ids), 1) if all_ids else 0.0,
            "note": "Percentage is computed from persisted active rules against the built-in pattern catalogue. It is not a claim about real-world coverage."}


def overview(engine: Engine, tenant: str = DEFAULT_TENANT) -> dict:
    with engine.connect() as c:
        reports = [_report_row(r) for r in c.execute(text("SELECT * FROM vpi_reports WHERE tenant_id=:t ORDER BY COALESCE(disclosure_date,'') DESC, ingested_at DESC"), {"t": tenant}).mappings()]
        patterns = [dict(r) for r in c.execute(text("SELECT id,name,vulnerability_class,root_cause_family,engine,detector,report_count,confidence,evidence_level,impact,updated_at FROM vpi_patterns WHERE tenant_id=:t ORDER BY report_count DESC, updated_at DESC"), {"t": tenant}).mappings()]
        props = [dict(r) for r in c.execute(text("SELECT id,rule_id,name,status,engine,pattern_id,created_at,updated_at FROM vpi_rule_proposals WHERE tenant_id=:t ORDER BY created_at DESC"), {"t": tenant}).mappings()]
        tests = [dict(r) for r in c.execute(text("SELECT rule_id,status,tpr,fpr,fnr,detection_latency_ms,evidence_completeness,execution_cost_ms,created_at FROM vpi_rule_tests WHERE tenant_id=:t ORDER BY created_at DESC LIMIT 100"), {"t": tenant}).mappings()]
        runs = [dict(r) for r in c.execute(text("SELECT rule_id,findings,cases_total,duration_ms,status,created_at FROM vpi_rule_runs WHERE tenant_id=:t ORDER BY created_at DESC LIMIT 200"), {"t": tenant}).mappings()]
        sources = list_sources(engine, tenant)
        events = list_events(engine, tenant, 30)
        active = active_rules(engine, tenant)
    for r in reports:
        r["severity"] = _raw_severity(r.get("raw") or {}, r["id"])
        r["kev"] = bool((r.get("raw") or {}).get("kev"))
        r["cvss"] = (r.get("raw") or {}).get("cvss")
    by_sev: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_cwe: dict[str, int] = {}
    by_tech: dict[str, int] = {}
    by_engine: dict[str, int] = {}
    by_evidence: dict[str, int] = {}
    by_date: dict[str, int] = {}
    for r in reports:
        by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
        by_source[r["source_id"]] = by_source.get(r["source_id"], 0) + 1
        by_evidence[r["evidence_level"]] = by_evidence.get(r["evidence_level"], 0) + 1
        for cwe in r["cwe"]:
            by_cwe[cwe] = by_cwe.get(cwe, 0) + 1
        for t in r["products"]:
            by_tech[t] = by_tech.get(t, 0) + 1
        n = r["normalized"] or {}
        if n.get("engine"):
            by_engine[n["engine"]] = by_engine.get(n["engine"], 0) + 1
        day = str(r.get("disclosure_date") or "")[:10]
        if day:
            by_date[day] = by_date.get(day, 0) + 1
    status_counts: dict[str, int] = {}
    for p in props:
        status_counts[p["status"]] = status_counts.get(p["status"], 0) + 1
    return {
        "version": "1.0.0",
        "tenant_id": tenant,
        "counts": {"reports": len(reports), "patterns": len(patterns), "sources": len(sources), "active_rules": len(active),
                   "proposals": len(props), "pending_review": status_counts.get("pending_review", 0), "rule_tests": len(tests),
                   "findings_linked": _finding_count(engine, tenant), "events": len(events)},
        "catalog_coverage": _catalog_coverage(active),
        "by_severity": by_sev, "by_source": by_source, "by_cwe": dict(sorted(by_cwe.items(), key=lambda x: -x[1])[:30]),
        "by_technology": dict(sorted(by_tech.items(), key=lambda x: -x[1])[:30]), "by_engine": by_engine, "by_evidence_level": by_evidence,
        "trends": [{"date": k, "count": v} for k, v in sorted(by_date.items())],
        "proposal_status": status_counts,
        "latest_reports": [{k: r.get(k) for k in ("id", "source_id", "external_id", "cve_id", "title", "disclosure_date", "confidence", "fact_status",
                                                   "processing_status", "pattern_id", "severity", "evidence_level", "kev", "synthetic", "cwe", "products")} |
                           {"vulnerability_class": (r["normalized"] or {}).get("vulnerability_class"), "root_cause_family": (r["normalized"] or {}).get("root_cause_family")}
                           for r in reports[:30]],
        "latest_patterns": patterns[:20],
        "proposals": props[:30],
        "recent_tests": tests[:20],
        "recent_rule_runs": runs[:20],
        "sources": [{k: s.get(k) for k in ("id", "name", "kind", "enabled", "official_api", "terms_url", "license", "attribution", "last_ingested_at")} for s in sources],
        "history": events,
        "note": "Every figure is a count of persisted VPI rows for this tenant. Empty values mean no data has been ingested or tested yet.",
    }


def _finding_count(engine: Engine, tenant: str) -> int:
    with engine.connect() as c:
        return c.execute(text("SELECT COUNT(*) FROM vpi_finding_links WHERE tenant_id=:t"), {"t": tenant}).scalar() or 0


def list_linked_findings(engine: Engine, tenant: str = DEFAULT_TENANT, limit: int = 200) -> list[dict]:
    with engine.connect() as c:
        rows = c.execute(text("""SELECT l.scan_id,l.finding_id,l.rule_id,l.rule_version,l.pattern_id,l.created_at,
                                        f.title,f.severity,f.state,f.asset,s.target AS scan_target
                                 FROM vpi_finding_links l
                                 LEFT JOIN findings f ON f.scan_id=l.scan_id AND f.id=l.finding_id
                                 LEFT JOIN scans s ON s.id=l.scan_id
                                 WHERE l.tenant_id=:t ORDER BY l.id DESC LIMIT :l"""), {"t": tenant, "l": limit}).mappings().all()
    return [dict(r) for r in rows]


def priority_rows(engine: Engine, tenant: str = DEFAULT_TENANT, scanned_products: list[str] | None = None) -> list[dict]:
    """Return normalized reports enriched with fields the priority engine needs."""
    scanned = [s.lower() for s in (scanned_products or [])]
    out = []
    with engine.connect() as c:
        report_rows = [_report_row(r) for r in c.execute(text("SELECT * FROM vpi_reports WHERE tenant_id=:t"), {"t": tenant}).mappings()]
        active = {r[0] for r in c.execute(text("SELECT rule_id FROM vpi_rule_versions WHERE tenant_id=:t AND active=1"), {"t": tenant})}
        same_cause: dict[str, int] = {}
        for r in report_rows:
            pid = r.get("pattern_id") or ""
            same_cause[pid] = same_cause.get(pid, 0) + 1
    for r in report_rows:
        raw = r.get("raw") or {}
        norm = r.get("normalized") or {}
        suggested = norm.get("suggested_rule_id")
        covered = bool(suggested and suggested in active)
        out.append({"id": r["id"], "title": r["title"], "cve_id": r["cve_id"], "source_id": r["source_id"], "disclosure_date": r["disclosure_date"],
                    "cwe": r["cwe"], "products": r["products"], "confidence": r["confidence"], "evidence_level": r["evidence_level"],
                    "vulnerability_class": norm.get("vulnerability_class"), "root_cause_family": norm.get("root_cause_family"),
                    "pattern_id": r["pattern_id"], "severity": _raw_severity(raw, r["id"]), "cvss": raw.get("cvss"),
                    "kev": bool(raw.get("kev")), "ransomware": bool(raw.get("known_ransomware")),
                    "report_count_same_cause": same_cause.get(r["pattern_id"] or "", 1), "has_active_rule": covered,
                    "product_relevance": bool(scanned and any(any(s in prod.lower() or prod.lower() in s for s in scanned) for prod in r["products"])),
                    "official": bool(raw.get("official") or r["evidence_level"] == "confirmed_vulnerability"),
                    "synthetic": r["synthetic"]})
    return out

