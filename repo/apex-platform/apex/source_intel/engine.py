"""Source intelligence orchestration: inventory, AST facts, graphs, findings.

The engine emits data and candidate APEX findings.  It never confirms a static
result, never invents a relationship, and never writes to a second database.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

from ..core.findings import Confidence, Evidence, Finding, Severity, State
from .graph import build_call_graph, build_data_flow
from .inventory import inventory, mark_dependents
from .python_analysis import enrich_python

SCHEMA = "apex-source-intel/1"
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO}


def project_key(root: str | Path) -> str:
    return hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:16]


def _public_defect(d: dict) -> dict:
    return {k: v for k, v in d.items() if k != "snippet"}


def candidate_finding(d: dict) -> Finding:
    security = d.get("category") == "security"
    loc = f"{d['file']}:{d['line']}"
    return Finding(
        rule_id=d["rule_id"], title=d["title"], asset=d["file"],
        component=loc, category=f"source-{'security' if security else 'correctness'}",
        cwe=list(d.get("cwe") or []),
        observation=f"{d['detail']} Observed statement: {d.get('snippet') or 'not recorded'}",
        test_conditions=f"Python AST rule {d['rule_id']} evaluated the supplied source file.",
        evidence=[Evidence(kind="source_snippet", summary=f"{loc} in {d.get('qualified_function') or d.get('function')}",
                           detail=d.get("snippet") or "", source=loc)],
        state=State.POTENTIAL if security else State.INFORMATIONAL,
        confidence=Confidence.MEDIUM, severity=_SEV.get(d.get("severity", "low"), Severity.LOW),
        domain="source", explanation="Static AST observation; it is not a confirmed vulnerability or runtime failure.",
        limitations="Static analysis only. No code was executed and no runtime impact was established.",
        tags=["source-code", "python-ast", d.get("category", "correctness")],
        source={"file": d["file"], "line": d["line"], "column": d.get("column"),
                "function": d.get("function"), "qualified_function": d.get("qualified_function"),
                "category": d.get("category"), "rule": d["rule_id"],
                "parser": "python-ast", "root_cause_key": d.get("root_cause_key"),
                "call_chain": [], "data_flow": [], "provenance": "OBSERVED"},
    )


def _source_record(f: Finding) -> dict:
    s = f.source if isinstance(f.source, dict) else {}
    return {
        "id": f.id, "rule_id": f.rule_id, "title": f.title, "state": f.state.value,
        "severity": f.severity.value, "confidence": f.confidence.value,
        "file": s.get("file") or "", "line": s.get("line"), "column": s.get("column"),
        "function": s.get("function") or "", "category": s.get("category") or f.category,
        "root_cause_key": s.get("root_cause_key") or "",
        "call_chain": s.get("call_chain") or [], "data_flow": s.get("data_flow") or [],
        "reachable": s.get("reachable"), "heuristic": s.get("heuristic"),
        "provenance": s.get("provenance") or "NOT_RECORDED",
    }


def _belongs(f: Finding, file_set: set[str]) -> bool:
    s = f.source if isinstance(f.source, dict) else {}
    path = str(s.get("file") or "").replace("\\", "/").lstrip("./")
    if path and path in file_set:
        return True
    asset = str(f.asset or "").replace("\\", "/")
    return any(asset.endswith("/" + p) or asset == p for p in file_set)


def build_genealogy(findings: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for f in findings:
        key = str(f.get("root_cause_key") or "")
        if not key:
            continue
        groups.setdefault(key, []).append(f)
    out: list[dict] = []
    for key, items in groups.items():
        if len(items) < 2:
            continue
        locations = sorted({(x.get("file"), x.get("line")) for x in items})
        if len(locations) < 2:
            continue
        funcs = sorted({x.get("function") for x in items if x.get("function")})
        files = sorted({x.get("file") for x in items if x.get("file")})
        kind = key.split("|", 1)[0]
        out.append({
            "root_cause_key": key,
            "summary": f"{len(items)} findings share the recorded root-cause key {kind}.",
            "explanation": ("The group is based on an identical recorded root-cause key: the same sink and "
                             "enclosing function/context or the same detector-defined cause. Each location is "
                             "preserved separately; sharing a key is not proof of a single defect."
                             if kind == "FLOW" else
                             "The group is based on an identical detector-defined root-cause key. Each finding "
                             "remains separate and must be reviewed independently."),
            "finding_ids": [x["id"] for x in items],
            "locations": [{"file": p, "line": ln} for p, ln in locations],
            "functions": funcs, "files": files,
            "titles": sorted({x.get("title") or "" for x in items}),
            "caveat": "Grouping is a review aid. It does not merge findings or establish a common cause beyond the recorded key.",
        })
    return sorted(out, key=lambda g: (-len(g["finding_ids"]), g["root_cause_key"]))


def refresh_findings(project: dict, findings: list[Finding]) -> dict:
    file_set = {f["path"] for f in project.get("files", [])}
    rows = [_source_record(f) for f in findings if _belongs(f, file_set)]
    project["findings"] = sorted(rows, key=lambda x: (x["file"], x["line"] or 0, x["rule_id"]))
    project["genealogy"] = build_genealogy(rows)
    project["summary"]["findings"] = len(rows)
    project["summary"]["findings_by_state"] = {
        s: sum(1 for x in rows if x["state"] == s)
        for s in sorted({x["state"] for x in rows})
    }
    project["summary"]["genealogy_groups"] = len(project["genealogy"])
    return project


def analyze_source(root: str | Path, *, previous: dict[str, dict] | None = None,
                   existing_findings: list[Finding] | None = None,
                   flows: list | None = None, include_flows: bool = True,
                   max_files: int = 5000) -> dict:
    started = time.time()
    root = Path(root).resolve()
    inv = inventory(root, max_files=max_files, previous=previous)
    records = inv["files"]
    changed = mark_dependents(records)
    parse_errors: list[dict] = []
    for rec in records:
        if rec.affected:
            enrich_python(rec, root)
        if rec.parse_error:
            parse_errors.append({"file": rec.path, "error": rec.parse_error})
    # Language-level facts are finalized after parsing/reuse.
    lang_counts: dict[str, dict] = {}
    for rec in records:
        d = lang_counts.setdefault(rec.language, {"language": rec.language, "files": 0, "lines": 0,
                                                  "files_parsed": 0, "files_reused": 0,
                                                  "deep_analysis": next((x["deep_analysis"] for x in inv["languages"] if x["language"] == rec.language), "inventory only"),
                                                  "parser_validated": rec.language == "Python"})
        d["files"] += 1
        d["lines"] += rec.lines
        if rec.parse_status in ("parsed", "approximate", "approx"):
            d["files_parsed"] += 1
        if rec.reused:
            d["files_reused"] += 1
    languages = sorted(lang_counts.values(), key=lambda x: (-x["files"], x["language"]))
    defects: list[dict] = []
    seen_defects: set[tuple] = set()
    for rec in records:
        for d in rec.defects:
            key = (d.get("rule_id"), d.get("file"), d.get("line"), d.get("title"))
            if key in seen_defects:
                continue
            seen_defects.add(key)
            defects.append(d)
    if flows is None and include_flows:
        try:
            from ..research.semantic.adapters import analyze_path, detect_languages
            from ..research.semantic.engine import analyze_unit
            langs = detect_languages(root)
            flows = []
            for unit in analyze_path(root, langs):
                flows.extend(analyze_unit(unit))
        except Exception as exc:  # a graph failure must not hide inventory facts
            flows = []
            parse_errors.append({"file": "", "error": f"data-flow analysis failed: {type(exc).__name__}: {exc}"})
    flows = flows or []
    call_graph = build_call_graph(records)
    data_flow = build_data_flow(flows)
    project = {
        "project_key": project_key(root),
        "root_label": root.name or str(root),
        "schema": SCHEMA,
        "created_at": time.time(),
        "complete": inv["complete"],
        "languages": languages,
        "frameworks": inv["frameworks"],
        "dependencies": inv["dependencies"],
        "files": [r.public() for r in records],
        "skipped": inv["skipped"],
        "parse_errors": parse_errors,
        "call_graph": call_graph,
        "data_flow": data_flow,
        "candidate_findings": [candidate_finding(d) for d in defects],
        "defects": [_public_defect(d) for d in defects],
        "findings": [],
        "genealogy": [],
        "incremental": {
            "changed_files": inv["changed_files"],
            "deleted_files": inv["deleted_files"],
            "affected_files": changed,
            "reused_files": [r.path for r in records if r.reused],
            "mode": "incremental" if previous else "full",
            "note": ("Unchanged file AST facts were reused. Importers of changed files were re-analyzed. "
                     "Cross-file data-flow still evaluates the complete semantic unit."
                     if previous else "First snapshot; every supported file was analyzed."),
        },
        "summary": {
            "files": len(records), "lines": sum(r.lines for r in records),
            "languages": len(languages), "frameworks": len(inv["frameworks"]),
            "dependencies": len(inv["dependencies"]),
            "symbols": len(call_graph["nodes"]), "calls": len(call_graph["edges"]),
            "resolved_calls": sum(1 for e in call_graph["edges"] if e["resolved"]),
            "flows": len(flows), "defects": len(defects),
            "security_observations": sum(1 for d in defects if d.get("category") == "security"),
            "parse_errors": len(parse_errors), "findings": 0, "genealogy_groups": 0,
            "findings_by_state": {},
        },
        "limitations": [
            "Python is parsed with the standard AST module and analyzed by the shared interprocedural semantic engine.",
            "PHP/JavaScript/TypeScript use the existing lexical semantic adapters and are marked approximate; they are not full compiler-grade parsers.",
            "Other languages are inventoried only. No vulnerability support is claimed for them.",
            "Call-graph edges resolve only unique local symbol names; external, dynamic and ambiguous calls remain unresolved.",
            "Dependency entries are inventory. Known-vulnerability correlation requires the existing SCA/OSV path and is not asserted here.",
            "Static observations never auto-confirm a vulnerability. Runtime or isolated-lab verification is required.",
            "Cross-file data flow reruns on the complete unit during incremental snapshots; per-file AST facts and defect rules are incremental.",
        ],
    }
    # Merge in defects already represented by reported findings?  Candidate
    # findings are emitted by the caller through ctx.report, then refreshed.
    refresh_findings(project, existing_findings or [])
    project["summary"]["duration_seconds"] = round(time.time() - started, 3)
    return project


def merge_projects(projects: list[dict]) -> dict:
    summary = {
        "projects": len(projects), "files": sum(p["summary"]["files"] for p in projects),
        "lines": sum(p["summary"]["lines"] for p in projects),
        "languages": len({l["language"] for p in projects for l in p["languages"]}),
        "frameworks": len({f["name"] for p in projects for f in p["frameworks"]}),
        "dependencies": sum(p["summary"]["dependencies"] for p in projects),
        "symbols": sum(p["summary"]["symbols"] for p in projects),
        "calls": sum(p["summary"]["calls"] for p in projects),
        "flows": sum(p["summary"]["flows"] for p in projects),
        "defects": sum(p["summary"]["defects"] for p in projects),
        "findings": sum(p["summary"]["findings"] for p in projects),
        "genealogy_groups": sum(p["summary"]["genealogy_groups"] for p in projects),
        "parse_errors": sum(p["summary"]["parse_errors"] for p in projects),
        "findings_by_state": {},
    }
    for p in projects:
        for k, v in p["summary"].get("findings_by_state", {}).items():
            summary["findings_by_state"][k] = summary["findings_by_state"].get(k, 0) + v
    return {
        "schema": SCHEMA, "projects": projects, "summary": summary,
        "limitations": sorted({x for p in projects for x in p["limitations"]}),
        "note": ("All data is derived from the supplied source tree. Findings are the ordinary APEX findings "
                 "for the scan; static observations remain unconfirmed."),
    }


def build_source_intelligence(paths: list[str], *, previous: dict[str, dict] | None = None,
                              existing_findings: list[Finding] | None = None,
                              flows: list | None = None,
                              max_files: int = 5000) -> tuple[dict, list[Finding]]:
    projects: list[dict] = []
    candidates: list[Finding] = []
    for path in paths:
        prev = (previous or {}).get(str(Path(path).resolve()))
        try:
            p = analyze_source(path, previous=prev, existing_findings=existing_findings or [],
                               flows=flows, max_files=max_files)
        except (OSError, ValueError) as exc:
            p = {
                "project_key": project_key(path), "root_label": Path(path).name or path,
                "schema": SCHEMA, "created_at": time.time(), "complete": False,
                "languages": [], "frameworks": [], "dependencies": [], "files": [],
                "skipped": [], "parse_errors": [{"file": "", "error": f"{type(exc).__name__}: {exc}"}],
                "call_graph": {"nodes": [], "edges": [], "unresolved_edges": 0},
                "data_flow": {"nodes": [], "edges": [], "flows": [], "total_flows": 0},
                "candidate_findings": [], "defects": [], "findings": [], "genealogy": [],
                "incremental": {"changed_files": [], "deleted_files": [], "affected_files": [],
                                "reused_files": [], "mode": "failed"},
                "summary": {"files": 0, "lines": 0, "languages": 0, "frameworks": 0, "dependencies": 0,
                            "symbols": 0, "calls": 0, "flows": 0, "defects": 0,
                            "security_observations": 0, "parse_errors": 1, "findings": 0,
                            "genealogy_groups": 0, "findings_by_state": {}},
                "limitations": [f"Source path could not be analyzed: {exc}"],
            }
        candidates.extend(p.pop("candidate_findings", []))
        projects.append(p)
    return merge_projects(projects), candidates


def refresh_all(source_map: dict, findings: list[Finding]) -> dict:
    for p in source_map.get("projects", []):
        refresh_findings(p, findings)
    source_map["summary"]["findings"] = sum(p["summary"]["findings"] for p in source_map["projects"])
    source_map["summary"]["genealogy_groups"] = sum(p["summary"]["genealogy_groups"] for p in source_map["projects"])
    by_state: dict[str, int] = {}
    for p in source_map["projects"]:
        for k, v in p["summary"].get("findings_by_state", {}).items():
            by_state[k] = by_state.get(k, 0) + v
    source_map["summary"]["findings_by_state"] = by_state
    return source_map
