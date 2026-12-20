"""Deterministic exports for the application inventory.

Only persisted inventory records are rendered.  The SVG and Mermaid outputs
are diagrams of recorded relationships; they are not hand-authored maps.
"""
from __future__ import annotations

import html
from urllib.parse import urlsplit


def _esc(s: object) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def _mermaid_id(v: str) -> str:
    return "n" + "".join(c if c.isalnum() else "_" for c in v)[:60]


def mermaid(app: dict, view: str = "architecture") -> str:
    if view == "sitemap":
        pages = sorted(app.get("pages") or [], key=lambda p: p.get("path") or "")
        known = {p.get("url"): p for p in pages}
        lines = ["graph TD", '  app["Application"]']
        for p in pages:
            pid = _mermaid_id(p.get("id") or p.get("url"))
            label = f"{p.get('path') or '/'} [{p.get('state')}]"
            lines.append(f'  {pid}["{label.replace(chr(34), chr(39))}"]')
            parent = p.get("navigation_parent")
            if parent and parent in known:
                lines.append(f'  {_mermaid_id(known[parent].get("id") or parent)} --> {pid}')
            else:
                lines.append(f"  app --> {pid}")
        return "\n".join(lines) + "\n"
    if view == "rtig":
        r = app.get("rtig") or {}
        lines = ["graph LR"]
        for n in (r.get("nodes") or []):
            label = str(n.get("label") or "")[:70].replace('"', "'")
            lines.append(f'  {_mermaid_id(n.get("id"))}["{label}"]')
        for e in (r.get("edges") or []):
            lines.append(f'  {_mermaid_id(e.get("source"))} -->|{str(e.get("type") or "").replace("|", "/")}| {_mermaid_id(e.get("target"))}')
        return "\n".join(lines) + "\n"
    a = app.get("architecture") or {}
    lines = ["graph LR"]
    for n in (a.get("nodes") or []):
        label = str(n.get("label") or n.get("key") or "")[:70].replace('"', "'")
        lines.append(f'  {_mermaid_id(n.get("id"))}["{label}"]')
    for e in (a.get("edges") or []):
        lines.append(f'  {_mermaid_id(e.get("source"))} -->|{str(e.get("type") or "").replace("|", "/")}| {_mermaid_id(e.get("target"))}')
    return "\n".join(lines) + "\n"



def svg(app: dict, view: str = "architecture", max_nodes: int | None = None) -> str:
    if view == "sitemap":
        return _sitemap_svg(app)
    if view == "rtig":
        r = app.get("rtig") or {}
        return _graph_svg("Red Team Intelligence Graph", r.get("nodes") or [], r.get("edges") or [], max_nodes)
    a = app.get("architecture") or {}
    return _graph_svg("Application Architecture Graph", a.get("nodes") or [], a.get("edges") or [], max_nodes)


def _sitemap_svg(app: dict) -> str:
    pages = sorted(app.get("pages") or [], key=lambda p: (p.get("path") or "", p.get("url") or ""))
    by_url = {p.get("url"): p for p in pages}
    depth_cache: dict[str, int] = {}

    def nav_depth(p: dict, seen: frozenset[str] = frozenset()) -> int:
        url = p.get("url") or ""
        if url in depth_cache:
            return depth_cache[url]
        parent = p.get("navigation_parent")
        if not parent or parent not in by_url or parent in seen or url in seen:
            depth_cache[url] = 0
            return 0
        d = 1 + nav_depth(by_url[parent], seen | {url})
        depth_cache[url] = min(d, 40)
        return depth_cache[url]

    depths = [nav_depth(p) for p in pages]
    max_depth = max(depths, default=0)
    width, row = max(1000, 80 + (max_depth + 1) * 42), 30
    height = max(120, 70 + row * len(pages))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Website sitemap">',
           '<style>text{font:12px system-ui,sans-serif}.muted{fill:#5c6b7a}.observed{fill:#174ea6}.discovered{fill:#8a5a00}.blocked{fill:#8b1e1e}.link{stroke:#c9d2dc;fill:none}</style>',
           '<rect width="100%" height="100%" fill="#fff"/>',
           f'<text x="24" y="30" font-size="18" font-weight="700">Website sitemap</text>',
           '<text x="24" y="52" class="muted">Observed navigation hierarchy; pages without a recorded navigation parent are shown at the left</text>']
    positions: dict[str, tuple[float, float]] = {}
    for i, p in enumerate(pages):
        y = 82 + i * row
        positions[p.get("url")] = (28 + depths[i] * 42, y)
    for i, p in enumerate(pages):
        path = p.get("path") or "/"
        x, y = positions[p.get("url")]
        parent = p.get("navigation_parent")
        if parent in positions:
            px, py = positions[parent]
            out.append(f'<path class="link" d="M{px-10:.1f},{py-4:.1f} C{px+8:.1f},{py+8:.1f} {x-16:.1f},{y-18:.1f} {x-5:.1f},{y-4:.1f}"/>')
        state = p.get("state") or "unknown"
        cls = "observed" if state == "observed" else ("blocked" if "blocked" in state else "discovered")
        icon = "●" if state == "observed" else "○"
        title = _esc(p.get("title") or "")
        label = f"{icon} {path}" + (f" — {title}" if title else "") + f" [{state}]"
        out.append(f'<text x="{x}" y="{y}" class="{cls}">{_esc(label[:200])}</text>')
    out.append('</svg>')
    return "".join(out)


def _graph_svg(title: str, nodes: list[dict], edges: list[dict], max_nodes: int | None = None) -> str:
    selected = nodes[:max_nodes] if max_nodes else nodes
    ids = {n.get("id") for n in selected}
    es = [e for e in edges if e.get("source") in ids and e.get("target") in ids]
    width = 1600
    groups: dict[str, list[dict]] = {}
    for n in selected:
        groups.setdefault(str(n.get("type") or "other"), []).append(n)
    types = sorted(groups, key=lambda t: (-len(groups[t]), t))
    ncol = 4 if len(types) > 8 else 3 if len(types) > 4 else 2 if len(types) > 2 else 1
    buckets: list[list[str]] = [[] for _ in range(ncol)]
    loads = [0] * ncol
    for t in types:
        ci = min(range(ncol), key=lambda i: loads[i])
        buckets[ci].append(t)
        loads[ci] += len(groups[t]) + 1
    pos: dict[str, tuple[float, float]] = {}
    headers: list[tuple[float, float, str, int]] = []
    max_y = 120.0
    for ci, ts in enumerate(buckets):
        x = 50 + ci * (width - 100) / ncol
        y = 88.0
        for t in ts:
            headers.append((x, y, t, len(groups[t])))
            y += 25
            for n in groups[t]:
                pos[n["id"]] = (x + 9, y)
                y += 29
            y += 16
            max_y = max(max_y, y)
    height = max(500, int(max_y + 20))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{_esc(title)}">',
           '<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#9aa8b7"/></marker></defs>',
           '<style>text{font:11px system-ui,sans-serif}.edge{stroke:#9aa8b7;stroke-width:1;fill:none}.label{fill:#17202a}.type{fill:#5c6b7a;font-weight:700}.head{font-weight:700}</style>',
           '<rect width="100%" height="100%" fill="#fff"/>',
           f'<text x="24" y="28" font-size="18" font-weight="700">{_esc(title)}</text>',
           '<text x="24" y="48" class="type">Generated from recorded relationships — inferred edges were not executed</text>']
    for e in es:
        a, b = pos.get(e.get("source")), pos.get(e.get("target"))
        if not a or not b:
            continue
        inferred = str(e.get("provenance") or "").lower() == "inferred"
        dash = ' stroke-dasharray="4 3"' if inferred else ""
        out.append(f'<line class="edge" x1="{a[0]+7:.1f}" y1="{a[1]-4:.1f}" x2="{b[0]-7:.1f}" y2="{b[1]-4:.1f}" marker-end="url(#arrow)"{dash}/>')
    colors = {"application": "#174ea6", "page": "#2563eb", "endpoint": "#0f766e", "form": "#a16207",
              "resource": "#6b7280", "technology": "#6d28d9", "component": "#7c3aed", "control": "#334155",
              "hypothesis": "#b45309", "trust_boundary": "#b3261e", "entry_point": "#0f766e",
              "third_party_resource": "#be185d", "api_document": "#0369a1", "source_file": "#475569"}
    for x, y, t, count in headers:
        out.append(f'<text x="{x:.1f}" y="{y:.1f}" class="head" fill="{colors.get(t, "#334155")}">{_esc(t)} ({count})</text>')
    for n in selected:
        x, y = pos[n["id"]]
        label = str(n.get("label") or n.get("key") or "")[:56]
        color = colors.get(str(n.get("type")), "#334155")
        prov = str(n.get("provenance") or "")
        dash = ' stroke-dasharray="4 3"' if prov == "inferred" else ""
        out.append(f'<circle cx="{x:.1f}" cy="{y-4:.1f}" r="4" fill="{color}"{dash}><title>{_esc(str(n.get("type")) + ": " + label + " (" + prov + ")")}</title></circle>')
        out.append(f'<text x="{x+8:.1f}" y="{y}" class="label">{_esc(label)}</text>')
    out.append('</svg>')
    return "".join(out)
