"""Call- and data-flow graph materialization for source intelligence."""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path


def build_call_graph(records: list) -> dict:
    symbols: dict[str, dict] = {}
    by_name: dict[str, list[str]] = defaultdict(list)
    by_tail: dict[str, list[str]] = defaultdict(list)
    for r in records:
        for s in r.symbols:
            symbols[s["id"]] = s
            by_name[s["name"]].append(s["id"])
            by_tail[s["qualified_name"]].append(s["id"])
    module_nodes: dict[str, dict] = {}
    class_names = {s["name"] for s in symbols.values() if s.get("kind") == "class"}
    module_names = {Path(r.path).stem for r in records}
    edges: list[dict] = []
    seen: set[tuple] = set()
    for r in records:
        for call in r.calls:
            caller = str(call.get("caller") or "")
            if not caller.startswith(f"{r.path}::"):
                caller = f"{r.path}::<module>"
            if caller.endswith("::<module>") and caller not in symbols:
                node = module_nodes.setdefault(caller, {
                    "id": caller, "name": f"{r.path} (module)", "qualified_name": "<module>",
                    "kind": "module", "file": r.path, "line": 1, "end_line": r.lines,
                    "column": 1, "end_column": 1, "scope": "<module>",
                })
                symbols[caller] = node
            callee = str(call.get("callee") or "")
            tail = str(call.get("callee_tail") or "")
            candidates = [x for x in by_name.get(tail, []) if x != caller]
            if "." in callee:
                head = callee.split(".", 1)[0]
                allowed = head in ("self", "cls") or head in class_names or head in module_names
                if not allowed:
                    same_file = [x for x in candidates if symbols[x]["file"] == r.path]
                    # A local object method can still resolve when the only
                    # same-file candidate is unambiguous.  External dotted
                    # calls never bind to a same-named function elsewhere.
                    candidates = same_file
            if len(candidates) > 1:
                same_file = [x for x in candidates if symbols[x]["file"] == r.path]
                candidates = same_file if same_file else candidates
            target = candidates[0] if len(candidates) == 1 else ""
            key = (caller, target or f"unresolved:{tail}", call.get("line"))
            if key in seen:
                continue
            seen.add(key)
            edges.append({"source": caller, "target": target or f"unresolved:{tail}",
                          "callee": call.get("callee"), "file": r.path,
                          "line": call.get("line"), "resolved": bool(target),
                          "resolution": "unique local symbol" if target else "unresolved or ambiguous"})
    nodes = [{k: s.get(k) for k in ("id", "name", "qualified_name", "kind", "file", "line", "end_line", "column", "end_column", "scope")}
             for s in symbols.values()]
    return {"nodes": nodes[:10000], "edges": edges[:20000],
            "unresolved_edges": sum(1 for e in edges if not e["resolved"]),
            "note": "Edges are resolved only when a unique local symbol matches the call tail. Ambiguous or external calls stay unresolved."}


def build_data_flow(flows: list, limit: int = 2000) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    items: list[dict] = []
    seen: set[tuple] = set()
    for f in flows[:limit]:
        path = []
        for p in f.path:
            nid = f"{p.kind}:{p.file}:{p.line}:{p.function}"
            nodes[nid] = {"id": nid, "kind": p.kind, "file": p.file, "line": p.line,
                          "function": p.function, "detail": p.detail}
            path.append(nid)
        for a, b in zip(path, path[1:]):
            key = (a, b)
            if key not in seen:
                seen.add(key)
                edges.append({"source": a, "target": b})
        items.append({
            "file": f.file, "line": f.line, "function": f.function,
            "sink": f.sink, "context": f.context, "entry": f.entry,
            "reachable": f.reachable, "heuristic": f.heuristic,
            "auth_checks": list(f.auth_checks), "sanitizers_seen": list(f.sanitizers_seen),
            "path": path,
            "hops": [{"file": p.file, "line": p.line, "function": p.function,
                      "kind": p.kind, "detail": p.detail} for p in f.path],
        })
    return {"nodes": list(nodes.values())[:10000], "edges": edges[:20000], "flows": items,
            "total_flows": len(flows), "truncated": len(flows) > limit,
            "note": "Data-flow paths come from the shared semantic engine. Heuristic language adapters are labelled and never auto-confirmed."}


def source_metadata_from_flow(flow) -> dict:
    return {
        "file": flow.file, "line": flow.line, "function": flow.function,
        "category": "data-flow", "rule": "semantic source-to-sink",
        "call_chain": [p.function for p in flow.path if p.kind == "call"],
        "data_flow": [{"file": p.file, "line": p.line, "function": p.function,
                       "kind": p.kind, "detail": p.detail} for p in flow.path],
        "root_cause_key": f"FLOW|{flow.sink}|{flow.function}|{flow.context}",
        "reachable": flow.reachable, "heuristic": flow.heuristic,
        "provenance": "OBSERVED" if not flow.heuristic else "INFERRED",
    }
