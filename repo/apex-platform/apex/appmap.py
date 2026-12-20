"""Integrated application inventory, architecture graph and red-team graph.

This module is deliberately an observer: it consumes facts already recorded by
the crawler, JavaScript analysis, API assessment, WordPress assessment, source
analysis, findings and test runs.  It does not send requests and it does not
invent pages, endpoints, relationships or security controls.

Every page, form, resource and endpoint retains its discovery source and the
timestamp of the observation.  Relationships carry a provenance label
(observed, declared, documented or inferred) and security hypotheses are kept
separate from findings and confirmed vulnerabilities.
"""
from __future__ import annotations

import hashlib
import time
from ipaddress import ip_address
from urllib.parse import parse_qsl, urlsplit, urljoin

from .core.context import ScanContext

OBSERVED = "observed"
DECLARED = "declared"
DOCUMENTED = "documented"
INFERRED = "inferred"
UNKNOWN = "unknown"
RANK = {UNKNOWN: 0, INFERRED: 1, DECLARED: 2, DOCUMENTED: 2, OBSERVED: 3}


def _norm(u: str) -> str:
    return (u or "").split("#", 1)[0]


def _host(u: str) -> str:
    try:
        return urlsplit(u).netloc.lower()
    except ValueError:
        return ""


def _path(u: str) -> str:
    try:
        return urlsplit(u).path or "/"
    except ValueError:
        return "/"


def _origin(u: str) -> str:
    try:
        s = urlsplit(u)
        return f"{s.scheme}://{s.netloc}" if s.scheme and s.netloc else ""
    except ValueError:
        return ""


def _nid(kind: str, key: str) -> str:
    return "map_" + hashlib.sha1(f"{kind}|{key}".encode()).hexdigest()[:14]


def _loopback(u: str) -> bool:
    h = urlsplit(u).hostname or ""
    if h == "localhost":
        return True
    try:
        return ip_address(h).is_loopback
    except ValueError:
        return False


def _evidence(kind: str, summary: str, source: str, at: float | None = None) -> dict:
    return {"kind": kind, "summary": summary, "source": source,
            "observed_at": at, "timestamp_status": "recorded" if at else "not recorded"}


def _finding_summary(f: dict) -> dict:
    return {"id": f.get("id"), "rule_id": f.get("rule_id"), "title": f.get("title"),
            "state": f.get("state"), "severity": f.get("severity"), "confidence": f.get("confidence")}


class _Builder:
    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self.nodes: dict[str, dict] = {}
        self.edges: dict[str, dict] = {}
        stored = [f.model_dump(mode="json") if hasattr(f, "model_dump") else dict(f) for f in ctx.store.all()]
        self.findings = {str(f.get("asset")): [] for f in stored}
        for f in stored:
            self.findings.setdefault(str(f.get("asset")), []).append(_finding_summary(f))
        self.target_origin = _origin(ctx.target)
        self.target_host = _host(ctx.target)

    def node(self, ntype: str, key: str, label: str, provenance: str = OBSERVED,
             evidence: list[dict] | None = None, **attrs) -> str:
        nid = _nid(ntype, key)
        n = self.nodes.get(nid)
        if n:
            if RANK.get(provenance, 0) > RANK.get(n.get("provenance"), 0):
                n["provenance"] = provenance
            for e in evidence or []:
                if len(n["evidence"]) < 6 and e not in n["evidence"]:
                    n["evidence"].append(e)
            n["attrs"].update({k: v for k, v in attrs.items() if v is not None})
            return nid
        self.nodes[nid] = {"id": nid, "type": ntype, "key": key, "label": label,
                           "provenance": provenance, "evidence": (evidence or [])[:6],
                           "attrs": {k: v for k, v in attrs.items() if v is not None}}
        return nid

    def edge(self, src: str, dst: str, rel: str, provenance: str = OBSERVED,
             evidence: list[dict] | None = None, **attrs) -> None:
        eid = "edge_" + hashlib.sha1(f"{src}|{rel}|{dst}".encode()).hexdigest()[:14]
        e = self.edges.get(eid)
        if e:
            if RANK.get(provenance, 0) > RANK.get(e.get("provenance"), 0):
                e["provenance"] = provenance
            for x in evidence or []:
                if len(e["evidence"]) < 4 and x not in e["evidence"]:
                    e["evidence"].append(x)
            return
        self.edges[eid] = {"id": eid, "source": src, "target": dst, "type": rel,
                           "provenance": provenance, "evidence": (evidence or [])[:4],
                           "attrs": {k: v for k, v in attrs.items() if v is not None}}

    def findings_for(self, *urls: str | None) -> list[dict]:
        out: list[dict] = []
        for u in urls:
            if u and u in self.findings:
                for f in self.findings[u]:
                    if f not in out:
                        out.append(f)
        return out


def _pages(b: _Builder) -> tuple[list[dict], dict[str, dict]]:
    observed = b.ctx.shared.get("pages") or {}
    discovered = b.ctx.shared.get("discovered_pages") or {}
    rows: list[dict] = []
    by_url: dict[str, dict] = {}
    app = b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target,
                 evidence=[_evidence("scan_target", "Configured assessment target", b.ctx.target)])
    for url in sorted(set(observed) | set(discovered)):
        meta = dict(discovered.get(url) or {})
        page = dict(observed.get(url) or {})
        if page:
            meta.update({k: v for k, v in page.items() if v is not None})
        state = page.get("state") or meta.get("state") or "discovered"
        prov = OBSERVED if state == "observed" else (INFERRED if state == "not_visited" else UNKNOWN)
        at = page.get("observed_at") or meta.get("at")
        src = page.get("discovery_source") or meta.get("source") or UNKNOWN
        nid = b.node("page", url, page.get("title") or _path(url), prov,
                     [_evidence("http_response" if state == "observed" else "discovery_reference",
                                f"Page {state}; discovery source {src}", page.get("url") or meta.get("from") or b.ctx.target, at)],
                     url=url, path=_path(url), state=state, status=page.get("status"),
                     content_type=page.get("type"), depth=page.get("depth"),
                     discovery_source=src, discovered_from=page.get("discovered_from") or meta.get("from"),
                     navigation_parent=page.get("navigation_parent"), url_parent=page.get("url_parent"),
                     sitemap_parent=page.get("sitemap_parent"),
                     pagination=page.get("pagination") or {}, duplicate_of=page.get("duplicate_of"),
                     observed_at=at, canonical=page.get("canonical"), generator=page.get("generator"),
                     forms_count=page.get("forms", 0), links_count=len(page.get("links") or []),
                     external_links_count=len(page.get("external_links") or []),
                     resources_count=len(page.get("resources") or []),
                     findings=b.findings_for(url))
        b.edge(app, nid, "contains_page", prov,
               [_evidence("application_inventory", "Page belongs to the assessed application", b.ctx.target)])
        row = {"id": nid, "url": url, "path": _path(url), "title": page.get("title"),
               "state": state, "status": page.get("status"), "content_type": page.get("type"),
               "discovery_source": src, "discovered_from": page.get("discovered_from") or meta.get("from"),
               "observed_at": at, "timestamp_status": "recorded" if at else "not recorded",
               "depth": page.get("depth"), "links_count": len(page.get("links") or []),
               "external_links_count": len(page.get("external_links") or []),
               "resources_count": len(page.get("resources") or []),
               "forms_count": page.get("forms", 0), "headers": page.get("headers") or {},
               "cookies": page.get("cookies") or [], "findings": b.findings_for(url),
               "navigation_parent": page.get("navigation_parent") or meta.get("from") if src in ("link", "meta_refresh") else None,
               "navigation_source": src if src in ("link", "meta_refresh") else None,
               "url_parent": page.get("url_parent"), "sitemap_parent": page.get("sitemap_parent") or meta.get("from") if src == "sitemap" else None,
               "pagination": page.get("pagination") or {}, "duplicate_of": page.get("duplicate_of"),
               "canonical": page.get("canonical"), "redirect_chain": page.get("redirect_chain") or [],
               "final_url": page.get("final_url") or url}
        rows.append(row)
        by_url[url] = row
        by_url[_norm(url)] = row
    # Observed navigation edges are distinct from URL-path ancestry.  A link
    # from /blog/post-1 to /docs is a real navigation relationship even though
    # their path prefixes are unrelated.
    for url, pdata in sorted((b.ctx.shared.get("pages") or {}).items()):
        src_row = by_url.get(url)
        if not src_row:
            continue
        for link in pdata.get("links") or []:
            dst = by_url.get(_norm(link))
            if dst and dst["id"] != src_row["id"]:
                b.edge(src_row["id"], dst["id"], "navigates_to", OBSERVED,
                       [_evidence("html_link", "Navigation link observed in page markup", url,
                                  pdata.get("observed_at"))])
    return rows, by_url


def _resources(b: _Builder, pages: list[dict], page_by_url: dict[str, dict]) -> tuple[list[dict], dict[str, str]]:
    resources: dict[str, dict] = {}
    node_by_url: dict[str, str] = {}
    for p in pages:
        if p.get("state") != OBSERVED:
            continue
        for r in (b.ctx.shared.get("pages", {}).get(p["url"], {}) or {}).get("resources", []):
            u = _norm(r.get("url"))
            if not u:
                continue
            rec = resources.setdefault(u, {"url": u, "kind": r.get("kind") or "unknown", "third_party": bool(r.get("third_party")),
                                           "observed_on": [], "discovery_source": "crawler", "observed_at": None})
            if p["url"] not in rec["observed_on"]:
                rec["observed_on"].append(p["url"])
            rec["observed_at"] = rec["observed_at"] or p.get("observed_at")
    out: list[dict] = []
    for u, rec in sorted(resources.items()):
        kind = rec["kind"]
        nid = b.node("resource", u, _path(u) or u, OBSERVED,
                     [_evidence("html_resource_reference", f"{kind} resource referenced by {len(rec['observed_on'])} page(s)",
                                u, rec["observed_at"])],
                     url=u, kind=kind, third_party=rec["third_party"],
                     observed_on=rec["observed_on"], observed_at=rec["observed_at"])
        node_by_url[u] = nid
        for pu in rec["observed_on"]:
            p = page_by_url.get(pu)
            if p:
                b.edge(p["id"], nid, "loads_resource", OBSERVED,
                       [_evidence("html_resource_reference", f"{kind} reference observed in page markup", pu, rec["observed_at"])],
                       resource_kind=kind)
        out.append({"id": nid, "url": u, "kind": kind, "third_party": rec["third_party"],
                    "observed_on": rec["observed_on"], "observed_at": rec["observed_at"],
                    "timestamp_status": "recorded" if rec["observed_at"] else "not recorded"})
    return out, node_by_url


def _forms(b: _Builder, page_by_url: dict[str, dict]) -> list[dict]:
    out: list[dict] = []
    for url, pdata in sorted((b.ctx.shared.get("pages") or {}).items()):
        p = page_by_url.get(url)
        if not p:
            continue
        for i, f in enumerate(pdata.get("form_details") or []):
            action = _norm(f.get("action") or url)
            key = f"{url}|{f.get('method')}|{action}|{i}"
            names = [x.get("name") for x in (f.get("inputs") or []) if x.get("name")]
            csrf_names = [x.get("name") for x in (f.get("inputs") or [])
                          if x.get("name") and any(t in str(x.get("name")).lower() for t in ("csrf", "nonce", "authenticity_token", "_token"))]
            password = any((x.get("type") or "").lower() == "password" for x in (f.get("inputs") or []))
            at = f.get("observed_at") or p.get("observed_at")
            nid = b.node("form", key, f"{f.get('method')} {_path(action) or url}", OBSERVED,
                         [_evidence("html_form", f"Form markup observed on {url}", url, at)],
                         page=url, action=action, method=f.get("method"), inputs=f.get("inputs") or [],
                         input_names=names, csrf_token_observed=bool(csrf_names), csrf_field_names=csrf_names,
                         password_field=password, observed_at=at)
            b.edge(p["id"], nid, "contains_form", OBSERVED,
                   [_evidence("html_form", "Form element observed in page markup", url, at)])
            out.append({"id": nid, "page": url, "action": action, "method": f.get("method"),
                        "inputs": f.get("inputs") or [], "input_names": names,
                        "csrf_token_observed": bool(csrf_names), "csrf_field_names": csrf_names,
                        "password_field": password, "observed_at": at,
                        "timestamp_status": "recorded" if at else "not recorded",
                        "findings": b.findings_for(action)})
    return out


def _endpoints(b: _Builder, page_by_url: dict[str, dict], forms: list[dict], resources: dict[str, str]) -> list[dict]:
    eps: dict[tuple[str, str], dict] = {}

    def add(method: str, url: str, source: str, provenance: str, at: float | None = None, **attrs):
        method = (method or "UNKNOWN").upper()
        url = _norm(url)
        if not url:
            return None
        rec = eps.setdefault((method, url), {"method": method, "url": url, "path": _path(url),
                                             "params": [], "sources": [], "provenance": INFERRED,
                                             "observed_at": None, "auth_declared": None, "kind": None,
                                             "document": None, "via": [], "parameters": [],
                                             "request_content_types": [], "parent_page": None,
                                             "assessment_state": None, "component": None})
        if RANK.get(provenance, 0) > RANK.get(rec["provenance"], 0):
            rec["provenance"] = provenance
        rec["sources"] = sorted(set(rec["sources"] + [source]))
        rec["observed_at"] = rec["observed_at"] or at
        for k, v in attrs.items():
            if v is not None and (k not in rec or rec[k] in (None, [])):
                rec[k] = v
        return rec

    for e in b.ctx.shared.get("endpoints", []):
        add(e.get("method"), e.get("url"), e.get("discovery_source") or "crawler", OBSERVED, e.get("observed_at"),
            params=e.get("params") or [], kind=e.get("kind"), parameters=e.get("parameters") or [],
            parent_page=e.get("parent_page"), assessment_state=e.get("assessment_state"),
            component=e.get("component"), auth_declared=e.get("auth_required"))
    docs = b.ctx.shared.get("api_documents") or []
    for op in b.ctx.shared.get("api_inventory", []):
        root = _origin(docs[0]["url"]) if docs else b.target_origin
        rec = add(op.get("method"), root + (op.get("path") or "/"), "openapi", DOCUMENTED, op.get("observed_at"),
                  params=op.get("params") or [], auth_declared=op.get("auth"), kind="api",
                  document=op.get("document"), parameters=op.get("parameters") or [],
                  request_content_types=op.get("request_content_types") or [])
        if rec is not None:
            rec["summary"] = op.get("summary") or rec.get("summary")
    for a in b.ctx.graph.assets.values():
        if a.asset_type != "endpoint":
            continue
        src = a.discovery_source
        key = a.key
        if src == "js-analysis":
            path = key[3:] if key.startswith("JS ") else key
            url = urljoin(b.target_origin + "/", path)
            rec = add("UNKNOWN", url, "js-analysis", INFERRED, a.first_seen, kind="api", via=[a.attrs.get("via")] if a.attrs.get("via") else [])
            if rec is not None:
                rec["inferred_method"] = True
        elif src in ("openapi", "graphql", "wordpress-rest"):
            parts = key.split(" ", 1)
            method = parts[0] if len(parts) == 2 and parts[0].isupper() else "UNKNOWN"
            path = parts[1] if len(parts) == 2 else key
            if path.startswith("/"):
                url = b.target_origin + path
                prov = DOCUMENTED if src == "openapi" else OBSERVED
                rec = add(method, url, src, prov, a.first_seen, kind="api", methods=a.attrs.get("methods"))
                if rec is not None and src == "graphql":
                    rec["graphql"] = True
        elif src == "php-analysis":
            rec = add("UNKNOWN", key, "source-analysis", INFERRED, a.first_seen, kind="source_route", source_asset=a.parent_id)
        # crawler endpoint assets are already present from ctx.shared.endpoints
    for f in forms:
        rec = add(f["method"], f["action"], "form-markup", OBSERVED, f.get("observed_at"), kind="form",
                  params=f.get("input_names") or [])
        if rec is not None:
            rec["form_ids"] = sorted(set((rec.get("form_ids") or []) + [f["id"]]))
    out = []
    for (method, url), rec in sorted(eps.items(), key=lambda x: (x[0][1], x[0][0])):
        nid = b.node("endpoint", f"{method} {url}", f"{method} {_path(url)}", rec["provenance"],
                     [_evidence("endpoint_inventory", f"Endpoint recorded from {', '.join(rec['sources'])}", url, rec["observed_at"])],
                     method=method, url=url, path=rec["path"], params=rec.get("params") or [],
                     parameters=rec.get("parameters") or [], request_content_types=rec.get("request_content_types") or [],
                     sources=rec["sources"], auth_declared=rec.get("auth_declared"),
                     parent_page=rec.get("parent_page"), assessment_state=rec.get("assessment_state"),
                     component=rec.get("component"),
                     kind=rec.get("kind"), document=rec.get("document"), via=rec.get("via") or [],
                     inferred_method=bool(rec.get("inferred_method")), observed_at=rec["observed_at"],
                     findings=b.findings_for(url))
        rec2 = dict(rec)
        rec2["id"] = nid
        rec2["findings"] = b.findings_for(url)
        rec2["timestamp_status"] = "recorded" if rec["observed_at"] else "not recorded"
        out.append(rec2)
        p = page_by_url.get(url)
        if p and method == "GET":
            b.edge(p["id"], nid, "requests_endpoint", OBSERVED,
                   [_evidence("http_response", "GET request observed by the crawler", url, rec["observed_at"])])
        if method == "GET" and rec.get("kind") == "form":
            pass
        for fid in rec.get("form_ids") or []:
            for f in forms:
                if f["id"] == fid:
                    b.edge(fid, nid, "submits_to", OBSERVED,
                           [_evidence("html_form", "Form action references this endpoint", f["page"], f.get("observed_at"))])
        for via in rec.get("via") or []:
            if via and via in resources:
                b.edge(resources[via], nid, "references_endpoint", INFERRED,
                       [_evidence("javascript_static_analysis", "Endpoint string found in script source; runtime call not observed", via, rec["observed_at"])])
        if rec.get("sources") == ["source-analysis"]:
            parent = next((a for a in b.ctx.graph.assets.values() if a.id == rec.get("source_asset")), None)
            if parent:
                sn = b.node("source_file", parent.key, parent.key, OBSERVED,
                            [_evidence("source_analysis", "Source route definition recorded", parent.key, parent.first_seen)])
                b.edge(sn, nid, "defines_endpoint", DECLARED,
                       [_evidence("source_analysis", "Route declaration in analyzed source; runtime registration not verified", parent.key, parent.first_seen)])
    return out


def _technologies(b: _Builder) -> list[dict]:
    out = []
    for t in b.ctx.shared.get("tech", []):
        product = t.get("product") or "unknown"
        at = None
        ga = b.ctx.graph.find("technology", product)
        if ga:
            at = ga.first_seen
        nid = b.node("technology", f"{product}|{t.get('version') or ''}", f"{product} {t.get('version') or ''}".strip(),
                     OBSERVED, [_evidence("fingerprint", f"Technology fingerprint: {product}", t.get("asset") or b.ctx.target, at)],
                     product=product, version=t.get("version"), version_status=t.get("version_status"),
                     confidence=t.get("confidence"), category="fingerprint", observed_at=at)
        b.edge(b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target), nid, "uses_technology", OBSERVED,
               [_evidence("fingerprint", "Technology observed on the application", t.get("asset") or b.ctx.target, at)])
        out.append({"id": nid, "product": product, "version": t.get("version"), "version_status": t.get("version_status"),
                    "confidence": t.get("confidence"), "source": "fingerprint", "observed_at": at,
                    "timestamp_status": "recorded" if at else "not recorded"})
    for w in b.ctx.shared.get("wordpress", []):
        site = w.get("site") or b.ctx.target
        core = w.get("core") or {}
        comps = [("core", "WordPress", core.get("version"), core.get("status"), core.get("confidence"))]
        comps += [("plugin", p.get("slug"), p.get("version"), p.get("version_status"), p.get("confidence")) for p in w.get("plugins", [])]
        comps += [("theme", t.get("slug"), t.get("version"), t.get("version_status"), t.get("confidence")) for t in w.get("themes", [])]
        for kind, name, ver, status, conf in comps:
            if not name:
                continue
            nid = b.node("component", f"wordpress|{kind}|{name}", f"{kind}: {name} {ver or ''}".strip(),
                         OBSERVED, [_evidence("wordpress_assessment", f"{kind} component observed on {site}", site)],
                         component_type=kind, name=name, version=ver, version_status=status, confidence=conf)
            b.edge(b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target), nid, "runs_component", OBSERVED,
                   [_evidence("wordpress_assessment", "Component recorded by WordPress assessment", site)])
            out.append({"id": nid, "component_type": kind, "name": name, "version": ver,
                        "version_status": status, "confidence": conf, "source": "wordpress", "observed_at": None,
                        "timestamp_status": "not recorded"})
    for a in b.ctx.graph.assets.values():
        if a.asset_type == "source_file":
            nid = b.node("source_file", a.key, a.key, OBSERVED,
                         [_evidence("source_analysis", "Source file analyzed", a.key, a.first_seen)],
                         source=a.discovery_source, first_seen=a.first_seen)
            b.edge(b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target), nid, "includes_source", OBSERVED,
                   [_evidence("source_analysis", "Source file belongs to analyzed codebase", a.key, a.first_seen)])
            out.append({"id": nid, "component_type": "source_file", "name": a.key, "version": None,
                        "version_status": None, "confidence": a.confidence, "source": a.discovery_source,
                        "observed_at": a.first_seen, "timestamp_status": "recorded"})
    return out


def _api_documents(b: _Builder) -> list[dict]:
    out = []
    for d in b.ctx.shared.get("api_documents", []):
        u = d.get("url")
        if not u:
            continue
        nid = b.node("api_document", u, _path(u), OBSERVED,
                     [_evidence("api_specification", f"API specification recorded ({d.get('operation_count', 0)} operations)", u, d.get("observed_at"))],
                     url=u, operation_count=d.get("operation_count"), observed_at=d.get("observed_at"))
        b.edge(b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target), nid, "describes_api", OBSERVED,
               [_evidence("api_specification", "API document served by the application", u, d.get("observed_at"))])
        out.append({"id": nid, "url": u, "operation_count": d.get("operation_count"),
                    "observed_at": d.get("observed_at"), "timestamp_status": "recorded" if d.get("observed_at") else "not recorded"})
    return out


def _controls_and_hypotheses(b: _Builder, pages: list[dict], forms: list[dict], endpoints: list[dict]) -> tuple[list[dict], list[dict]]:
    controls: list[dict] = []
    hyps: list[dict] = []
    observed_pages = [p for p in pages if p.get("state") == OBSERVED]
    checked = [p for p in observed_pages if (p.get("headers") or {}).get("observed")]
    app = b.node("application", b.ctx.target, _host(b.ctx.target) or b.ctx.target)

    def add_control(name: str, kind: str, result: str, inspected: bool, tested: bool,
                    observed_on: list[str] | None = None, evidence: list[dict] | None = None, notes: str = "") -> dict:
        cid = _nid("control", name)
        rec = {"id": cid, "name": name, "kind": kind, "identified": True, "inspected": inspected,
               "tested": tested, "result": result, "observed_on": (observed_on or [])[:20],
               "coverage_status": "inspected" if inspected else UNKNOWN, "notes": notes,
               "evidence": evidence or []}
        controls.append(rec)
        nid = b.node("control", name, name, OBSERVED if inspected else UNKNOWN, evidence or [],
                     result=result, inspected=inspected, tested=tested, kind=kind)
        b.edge(app, nid, "has_control_observation", OBSERVED if inspected else UNKNOWN, evidence or [])
        return rec

    def header_control(name: str, key: str, note: str) -> None:
        present = [p["url"] for p in checked if (p.get("headers") or {}).get(key)]
        if not checked:
            add_control(name, "response_header", UNKNOWN, False, False, [], [], "No response headers were recorded")
            return
        result = "present_on_some_routes" if present and len(present) < len(checked) else ("present" if present else "not_observed")
        ev = [_evidence("http_header", f"{name}: {'observed' if present else 'not observed'} on recorded responses",
                        present[0] if present else (checked[0]["url"] if checked else b.ctx.target),
                        next((p.get("observed_at") for p in checked if p["url"] in present), checked[0].get("observed_at") if checked else None))]
        if present:
            detail = note + (" The header was observed on some, not all, recorded routes." if result == "present_on_some_routes" else "")
        else:
            detail = f"{name} was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced."
        add_control(name, "response_header", result, True, False, present or [p["url"] for p in checked], ev,
                    detail + (" Presence does not prove correct enforcement." if present else ""))

    header_control("Content-Security-Policy", "content_security_policy", "CSP presence is an observation; policy strength was not tested.")
    header_control("Strict-Transport-Security", "strict_transport_security", "Only meaningful over HTTPS; browser enforcement was not exercised.")
    header_control("X-Frame-Options", "x_frame_options", "Header presence is not proof that framing is blocked by every browser.")
    header_control("X-Content-Type-Options", "x_content_type_options", "Header presence recorded; MIME sniffing behaviour was not exercised.")
    header_control("Referrer-Policy", "referrer_policy", "Header presence recorded; navigation behaviour was not exercised.")
    header_control("Permissions-Policy", "permissions_policy", "Header presence recorded; feature-policy enforcement was not exercised.")

    post_forms = [f for f in forms if (f.get("method") or "").upper() == "POST"]
    if post_forms:
        with_token = [f for f in post_forms if f.get("csrf_token_observed")]
        add_control("CSRF token or equivalent protection", "form_protection",
                    "token_observed_on_some_forms" if with_token and len(with_token) < len(post_forms) else ("token_observed" if with_token else "not_observed"),
                    True, False, [f["page"] for f in post_forms],
                    [_evidence("html_form", f"{len(with_token)} of {len(post_forms)} POST form(s) contain a CSRF/nonce-like field",
                               post_forms[0]["page"], post_forms[0].get("observed_at"))],
                    "A hidden token is neither required nor sufficient; server-side enforcement and Origin/SameSite behaviour were not tested.")
        b.node("control", "CSRF token or equivalent protection", "CSRF token or equivalent protection", OBSERVED,
               [_evidence("html_form", "POST form inventory inspected for token fields", post_forms[0]["page"], post_forms[0].get("observed_at"))],
               result="inspected", inspected=True, tested=False)
        for f in post_forms:
            if f.get("csrf_token_observed"):
                continue
            hid = f"HYP-{len(hyps) + 1:03d}"
            h = {"id": hid, "category": "csrf", "title": "POST form without an observed CSRF token field",
                 "status": "unverified", "provenance": "observed_control_gap", "confidence": "low",
                 "asset": f["action"], "cwe": ["CWE-352"], "not_a_finding": True,
                 "observed": f"Form on {f['page']} submits {', '.join(f.get('input_names') or ['no named inputs'])} to {f['action']} without a hidden CSRF/nonce field in the observed markup.",
                 "expected_control": "A server-validated anti-CSRF control, or an equivalent combination of Origin/Referer validation and SameSite cookies appropriate to the flow.",
                 "unknown": "Server-side CSRF enforcement, cookie SameSite behaviour, Origin/Referer checks and whether the action changes state were not established.",
                 "impact_if_absent": "If no equivalent protection exists, a cross-site request could perform the action as a signed-in user.",
                 "verification": "Review the handler and session cookie policy; then, with synthetic accounts and non-production records, compare an authenticated state-changing request with and without the token. Do not modify production records.",
                 "evidence": [_evidence("html_form", f"Form action {f['action']} observed without a CSRF/nonce field", f["page"], f.get("observed_at"))],
                 "related_nodes": [f["id"], b.node("endpoint", f"{f['method']} {f['action']}", f"{f['method']} {_path(f['action'])}")]}
            hyps.append(h)
            hn = b.node("hypothesis", hid, h["title"], OBSERVED, h["evidence"], status="unverified", cwe=h["cwe"])
            b.edge(hn, f["id"], "concerns", OBSERVED, h["evidence"])
    else:
        add_control("CSRF token or equivalent protection", "form_protection", "not_applicable", True, False, [], [],
                    "No POST forms were observed in crawled markup.")

    cookies = []
    for p in observed_pages:
        for c in p.get("cookies") or []:
            cookies.append((p["url"], c))
    if cookies:
        weak = [f"{c.get('name')} on {u}" for u, c in cookies if not c.get("secure") or not c.get("httponly") or not c.get("samesite")]
        add_control("Cookie transport and script-access attributes", "cookie", "attributes_recorded" if not weak else "some_attributes_missing",
                    True, False, [u for u, _ in cookies],
                    [_evidence("set_cookie", f"{len(cookies)} cookie attribute set(s) recorded; values discarded", cookies[0][0], None)],
                    "Secure/HttpOnly/SameSite presence was read from Set-Cookie attributes. Cookie value secrecy and session behaviour were not tested." +
                    (f" Observed gaps: {', '.join(weak[:6])}." if weak else ""))
    else:
        add_control("Cookie transport and script-access attributes", "cookie", "not_applicable", True, False, [], [],
                    "No Set-Cookie headers were recorded on crawled responses.")

    mixed = []
    for p in observed_pages:
        if not str(p.get("url", "")).startswith("https://"):
            continue
        for r in (b.ctx.shared.get("pages", {}).get(p["url"], {}) or {}).get("resources", []):
            if str(r.get("url", "")).startswith("http://"):
                mixed.append((p["url"], r["url"]))
    add_control("Mixed active/passive content", "transport", "mixed_content_observed" if mixed else "not_observed",
                True, False, [u for u, _ in mixed],
                [_evidence("html_resource_reference", f"{len(mixed)} HTTP resource reference(s) observed on HTTPS pages", mixed[0][0] if mixed else b.ctx.target, None)],
                "HTTP references on HTTPS pages were observed. Browser blocking or execution was not exercised.")
    for pu, ru in mixed[:20]:
        hid = f"HYP-{len(hyps) + 1:03d}"
        h = {"id": hid, "category": "mixed-content", "title": "HTTP resource referenced from an HTTPS page",
             "status": "unverified", "provenance": "observed_reference", "confidence": "low", "asset": ru,
             "cwe": ["CWE-319"], "not_a_finding": True,
             "observed": f"The HTTPS page {pu} references the HTTP URL {ru}.",
             "expected_control": "All page resources should use HTTPS, or the browser must block the insecure resource.",
             "unknown": "Whether the resource loads, whether it is active content, and whether the browser blocks or upgrades it were not tested.",
             "impact_if_absent": "An active HTTP resource on an HTTPS page could be modified in transit if the browser loads it.",
             "verification": "Inspect the rendered page and browser console in an isolated environment; confirm the resource scheme and browser enforcement.",
             "evidence": [_evidence("html_resource_reference", "HTTP resource reference observed in HTTPS page markup", pu, None)],
             "related_nodes": []}
        hyps.append(h)

    password_http = []
    for f in forms:
        if f.get("password_field") and str(f.get("page", "")).startswith("http://") and _host(f["page"]) and not _loopback(f["page"]):
            password_http.append(f)
    if password_http:
        f = password_http[0]
        hid = f"HYP-{len(hyps) + 1:03d}"
        h = {"id": hid, "category": "credential-transport", "title": "Password form served over plain HTTP",
             "status": "unverified", "provenance": "observed_transport", "confidence": "low", "asset": f["page"],
             "cwe": ["CWE-319"], "not_a_finding": True,
             "observed": f"A password input was observed on the HTTP page {f['page']}.",
             "expected_control": "Authentication pages and credential submission should be protected by HTTPS with a trusted certificate.",
             "unknown": "Whether the deployment redirects to HTTPS, uses HSTS, or terminates TLS in front of this endpoint was not established.",
             "impact_if_absent": "Credentials submitted over plain HTTP could be exposed to an on-path observer.",
             "verification": "Check the deployed scheme, redirects and HSTS policy in an authorized environment. Do not submit real credentials.",
             "evidence": [_evidence("html_form", "Password input observed in a form on an HTTP page", f["page"], f.get("observed_at"))],
             "related_nodes": [f["id"]]}
        hyps.append(h)

    # Declared API operations with no security requirement.  This is a
    # documentation observation, not proof that the live operation is open.
    api_no_auth = [e for e in endpoints if e.get("sources") and "openapi" in e["sources"] and e.get("auth_declared") is False]
    for e in api_no_auth[:25]:
        hid = f"HYP-{len(hyps) + 1:03d}"
        h = {"id": hid, "category": "api-authorization", "title": "API operation declares no security requirement",
             "status": "unverified", "provenance": "documented_security_gap", "confidence": "low", "asset": e["url"],
             "cwe": ["CWE-306"], "not_a_finding": True,
             "observed": f"The OpenAPI document describes {e['method']} {e['path']} without a security requirement on the operation or document.",
             "expected_control": "The operation should require the intended authentication and authorization, or the specification should accurately describe an intentionally public operation.",
             "unknown": "Whether the deployed service enforces authentication outside the specification was not tested.",
             "impact_if_absent": "If the service matches the declaration, the operation could be reachable without authentication, subject to its actual function.",
             "verification": "Review the handler and gateway policy; then use authorized synthetic identities to compare unauthenticated and authenticated responses without changing data.",
             "evidence": [_evidence("api_specification", f"OpenAPI operation {e['method']} {e['path']} has no declared security", e.get("document") or e["url"], e.get("observed_at"))],
             "related_nodes": [e["id"]]}
        hyps.append(h)
        hn = b.node("hypothesis", hid, h["title"], DOCUMENTED, h["evidence"], status="unverified", cwe=h["cwe"])
        b.edge(hn, e["id"], "concerns", DOCUMENTED, h["evidence"])
    return controls, hyps


def _rtig(b: _Builder, pages: list[dict], forms: list[dict], endpoints: list[dict], resources: list[dict], hyps: list[dict]) -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    paths: list[dict] = []

    def tnode(nid: str, kind: str, label: str, provenance: str, evidence: list[dict], **attrs) -> str:
        rid = _nid("rtig", nid)
        if rid not in nodes:
            nodes[rid] = {"id": rid, "type": kind, "label": label, "provenance": provenance,
                          "evidence": evidence[:4], "attrs": attrs, "source_node": nid}
        return rid

    def tedge(src: str, dst: str, rel: str, provenance: str, evidence: list[dict]) -> None:
        eid = "rtedge_" + hashlib.sha1(f"{src}|{rel}|{dst}".encode()).hexdigest()[:14]
        edges.setdefault(eid, {"id": eid, "source": src, "target": dst, "type": rel,
                               "provenance": provenance, "evidence": evidence[:3]})

    observed_pages = [p for p in pages if p.get("state") == OBSERVED]
    if observed_pages or forms or endpoints:
        bid = tnode("boundary:browser-server", "trust_boundary", "Browser / server boundary", INFERRED,
                    [_evidence("architecture_inference", "Boundary inferred from observed HTTP pages, forms or endpoints", b.ctx.target)],
                    reason="HTTP request/response observations cross this boundary")
    else:
        bid = ""
    ext_used = [r for r in resources if r.get("third_party")] + [p for p in observed_pages if p.get("external_links_count")]
    eid = tnode("boundary:external", "trust_boundary", "Application / third-party boundary", INFERRED,
                [_evidence("architecture_inference", "Boundary inferred from external references", b.ctx.target)]) if ext_used else ""
    sid = tnode("boundary:source-runtime", "trust_boundary", "Source / runtime boundary", INFERRED,
                [_evidence("architecture_inference", "Boundary inferred from analyzed source and runtime observations", b.ctx.target)]) if any(n["type"] == "source_file" for n in b.nodes.values()) and endpoints else ""

    for p in observed_pages:
        pn = tnode(p["id"], "entry_point", p.get("path") or p["url"], OBSERVED,
                   [_evidence("http_response", "Page observed during crawl", p["url"], p.get("observed_at"))],
                   asset=p["url"], entry_type="page")
        if bid:
            tedge(pn, bid, "crosses", OBSERVED, [_evidence("http_response", "Page delivered over HTTP", p["url"], p.get("observed_at"))])
        paths.append({"id": f"PATH-{len(paths)+1:03d}", "name": f"Page request {p.get('path') or '/'}",
                      "start": p["url"], "components": [p["url"], "browser/server boundary"],
                      "boundary": "browser-server", "controls": [c["name"] for c in []],
                      "evidence": [_evidence("http_response", "HTTP response observed", p["url"], p.get("observed_at"))],
                      "observed": ["HTTP response and page markup"], "inferred": ["trust boundary placement"],
                      "untested": ["browser runtime behaviour", "authentication requirement"],
                      "hypotheses": [], "status": OBSERVED})
    for f in forms:
        fn = tnode(f["id"], "entry_point", f"{f['method']} {_path(f['action'])}", OBSERVED,
                   [_evidence("html_form", "Form observed in page markup", f["page"], f.get("observed_at"))],
                   asset=f["action"], entry_type="form")
        if bid:
            tedge(fn, bid, "crosses", OBSERVED, [_evidence("html_form", "Form action crosses browser/server boundary", f["page"], f.get("observed_at"))])
        hids = [h["id"] for h in hyps if f["id"] in (h.get("related_nodes") or [])]
        controls = [c["name"] if isinstance(c, dict) else c for c in []]
        paths.append({"id": f"PATH-{len(paths)+1:03d}", "name": f"{f['method']} form to {_path(f['action'])}",
                      "start": f["page"], "components": [f["page"], f"form {f['action']}", "browser/server boundary", f["action"]],
                      "boundary": "browser-server", "controls": controls,
                      "evidence": [_evidence("html_form", "Form and action observed in markup", f["page"], f.get("observed_at"))],
                      "observed": ["form markup and action"], "inferred": ["request path after submission"],
                      "untested": ["server-side validation", "authentication", "CSRF enforcement", "state change"],
                      "hypotheses": hids, "status": "research_hypothesis" if hids else OBSERVED})
    by_url: dict[str, list[dict]] = {}
    for e in endpoints:
        by_url.setdefault(e["url"], []).append(e)
        en = tnode(e["id"], "entry_point" if e.get("kind") in ("page", "api", "form") else "endpoint",
                   f"{e['method']} {_path(e['url'])}", e.get("provenance") or UNKNOWN,
                   [_evidence("endpoint_inventory", f"Endpoint recorded from {', '.join(e.get('sources') or [])}", e["url"], e.get("observed_at"))],
                   asset=e["url"], entry_type=e.get("kind") or "endpoint", method=e["method"])
        if bid and e.get("provenance") in (OBSERVED, DOCUMENTED, DECLARED):
            tedge(en, bid, "crosses", e.get("provenance"), [_evidence("endpoint_inventory", "Endpoint crosses browser/server boundary", e["url"], e.get("observed_at"))])
        hids = [h["id"] for h in hyps if e["id"] in (h.get("related_nodes") or [])]
        if hids or e.get("provenance") == INFERRED:
            paths.append({"id": f"PATH-{len(paths)+1:03d}", "name": f"{e['method']} {_path(e['url'])}",
                          "start": e["url"], "components": [e["url"], "browser/server boundary"],
                          "boundary": "browser-server", "controls": [],
                          "evidence": [_evidence("endpoint_inventory", f"Endpoint provenance {e.get('provenance')}", e["url"], e.get("observed_at"))],
                          "observed": ["endpoint reference"], "inferred": ["request method or path"] if e.get("provenance") == INFERRED else [],
                          "untested": ["authorization", "input validation", "server-side control effectiveness"],
                          "hypotheses": hids, "status": "research_hypothesis" if hids else INFERRED})
    for r in resources:
        if not r.get("third_party") or not eid:
            continue
        rn = tnode(r["id"], "third_party_resource", r.get("url"), OBSERVED,
                   [_evidence("html_resource_reference", "Third-party resource referenced by observed page", r["url"], r.get("observed_at"))],
                   asset=r["url"], resource_kind=r.get("kind"))
        tedge(rn, eid, "leaves_to", OBSERVED, [_evidence("html_resource_reference", "External dependency observed", r["url"], r.get("observed_at"))])
    for h in hyps:
        hn = tnode(_nid("hypothesis", h["id"]), "research_hypothesis", h["title"], OBSERVED,
                   h.get("evidence") or [], status="unverified", cwe=h.get("cwe"), hypothesis_id=h["id"])
        for nid in h.get("related_nodes") or []:
            target = _nid("rtig", nid)
            if target in nodes:
                tedge(hn, target, "concerns", OBSERVED, h.get("evidence") or [])
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "paths": paths,
            "trust_boundaries": [n for n in nodes.values() if n["type"] == "trust_boundary"],
            "legend": {"observed": "Directly recorded observation", "inferred": "Relationship inferred from observed references, not executed",
                       "untested": "No assessment established this property", "research_hypothesis": "Unverified research hypothesis, not a finding"}}


def _authorization(b: _Builder) -> tuple[list[dict], dict]:
    obs = b.ctx.shared.get("authorization_observations") or []
    rows = []
    for o in obs:
        rows.append({"identity": o.get("identity"), "role": o.get("role") or UNKNOWN,
                     "resource": o.get("resource"), "method": o.get("method", "GET"),
                     "expected": o.get("expected"), "observed_status": o.get("status"),
                     "allowed": o.get("allowed"), "check": o.get("check"),
                     "conclusion": o.get("conclusion") or "recorded",
                     "evidence": o.get("evidence") or [], "observed_at": o.get("observed_at"),
                     "timestamp_status": "recorded" if o.get("observed_at") else "not recorded"})
    identities = b.ctx.options.get("identities") or {}
    return rows, {"observations": len(rows), "identities_supplied": len(identities),
                  "note": "The authorization matrix contains only recorded comparisons. Empty cells are not evidence that access is denied or allowed."}


def _assumptions(b: _Builder, pages: list[dict], forms: list[dict], endpoints: list[dict], auth: dict, controls: list[dict]) -> list[dict]:
    out = []
    def add(text: str, basis: str, impact: str, evidence: list[dict] | None = None) -> None:
        out.append({"id": f"ASM-{len(out)+1:03d}", "assumption": text, "basis": basis,
                    "impact": impact, "status": "open", "review_status": "unreviewed",
                    "evidence": evidence or []})
    crawl = b.ctx.shared.get("crawl") or {}
    if crawl.get("limit_reached"):
        add("The crawl reached its configured page cap, so undiscovered content may remain.",
            f"Visited {crawl.get('visited', 0)} page(s) with max_pages={crawl.get('max_pages')}.",
            "Findings and coverage apply only to observed content; a missing finding is not evidence of absence.",
            [_evidence("crawl_limit", "Configured page cap reached", b.ctx.target, None)])
    omitted = int(crawl.get("sitemap_pages_omitted") or 0)
    if omitted:
        add(f"{omitted} sitemap URL reference(s) were not queued.",
            f"The sitemap page-reference cap was {crawl.get('sitemap_page_reference_cap')}; the crawl state records {crawl.get('sitemap_references')} reference(s) and this explicit omission count.",
            "Pages beyond that cap were not requested, so their content and security controls were not assessed.",
            [_evidence("sitemap_limit", f"Sitemap page-reference cap {crawl.get('sitemap_page_reference_cap')}", b.ctx.target, None)])
    unvisited = [p for p in pages if p.get("state") == "not_visited"]
    if unvisited:
        add(f"{len(unvisited)} discovered URL(s) were not visited.",
            "URLs were discovered from links or the sitemap but were outside the crawl budget.",
            "Their content and security controls were not assessed.",
            [_evidence("crawl_inventory", f"Not visited: {u['url']}", u["url"], u.get("observed_at")) for u in unvisited[:5]])
    blocked = [p for p in pages if p.get("state") == "blocked_by_robots"]
    if blocked:
        add(f"{len(blocked)} discovered URL(s) were excluded by robots.txt.",
            "The crawler honours robots directives.",
            "Content under those paths was not assessed.",
            [_evidence("robots", "Blocked by robots.txt", p["url"], None) for p in blocked[:5]])
    failed = [p for p in pages if p.get("state") == "failed"]
    if failed:
        add(f"{len(failed)} page request(s) failed.",
            "Network or protocol errors prevented observation.",
            "The failed pages have unknown security properties.",
            [_evidence("crawl_failure", f"Request failed: {p.get('error') or 'unknown error'}", p["url"], p.get("observed_at")) for p in failed[:5]])
    if not b.ctx.shared.get("browser_observations"):
        availability = b.ctx.shared.get("browser_availability") or {}
        reason = availability.get("reason") or "no browser engine was available"
        add("No browser runtime observations were recorded.",
            f"Browser capability status: {reason}.",
            "Client-side routing, DOM state, JavaScript execution and browser-enforced controls were not established.",
            [_evidence("capability", f"Browser runtime observations absent: {reason}", b.ctx.target, None)])
    if not (b.ctx.options.get("identities") or {}):
        add("No authorized test identities were supplied.",
            "Authenticated and cross-identity behaviour was not exercised.",
            "Authorization, access control and authenticated business logic remain unassessed.",
            [_evidence("capability", "No identities in scan options", b.ctx.target, None)])
    elif auth.get("observations", 0) == 0:
        add("Authorized test identities were supplied but no authorization comparison was recorded.",
            "No BOLA/BFLA/data comparison completed or produced an observation.",
            "The authorization matrix must not be read as evidence of correct access control.",
            [_evidence("capability", "No authorization observations", b.ctx.target, None)])
    if not b.ctx.shared.get("api_documents"):
        add("No API specification was recorded.",
            "No OpenAPI/Swagger document was observed or parsed in this scan.",
            "API operations not identified by crawling or JavaScript analysis remain unknown.",
            [_evidence("capability", "No API document", b.ctx.target, None)])
    if not b.ctx.options.get("source_paths"):
        add("No application source code was supplied.",
            "Source and runtime correlation requires an authorized local codebase.",
            "Server-side validation, route registration and data flow could not be reviewed.",
            [_evidence("capability", "No source paths", b.ctx.target, None)])
    elif any(n["type"] == "source_file" for n in b.nodes.values()) and endpoints:
        add("Source and runtime observations are not linked by a verified data-flow path.",
            "Source files and endpoints were both recorded, but no confirmed source-to-sink execution path was established.",
            "A source route or endpoint reference is not proof that the deployed code path is reachable.",
            [_evidence("source_analysis", "Source/runtime identifiers recorded without verified data flow", b.ctx.target, None)])
    if controls and all(c.get("tested") is False for c in controls):
        add("Security controls were inspected for presence, not tested for effectiveness.",
            "Header, cookie and form attributes were observed; no control bypass or enforcement test was performed.",
            "A present control may be misconfigured, and an absent header may be enforced elsewhere.",
            [_evidence("control_observation", "No control effectiveness test recorded", b.ctx.target, None)])
    add("A missing finding does not mean the application is secure.",
        "Coverage is limited to executed tests against observed assets.",
        "Do not infer security from absence of findings; review the coverage and this ledger.",
        [_evidence("reporting_rule", "Absence of evidence is not evidence of absence", b.ctx.target, None)])
    return out


def build(ctx: ScanContext) -> dict:
    """Build the application inventory from persisted scan observations."""
    b = _Builder(ctx)
    pages, page_by_url = _pages(b)
    resources, resource_nodes = _resources(b, pages, page_by_url)
    forms = _forms(b, page_by_url)
    endpoints = _endpoints(b, page_by_url, forms, resource_nodes)
    tech = _technologies(b)
    docs = _api_documents(b)
    controls, hyps = _controls_and_hypotheses(b, pages, forms, endpoints)
    # Link API documents to documented endpoints.
    for d in docs:
        for e in endpoints:
            if e.get("document") == d["url"]:
                b.edge(d["id"], e["id"], "documents_endpoint", DOCUMENTED,
                       [_evidence("api_specification", "Operation declared by this specification", d["url"], d.get("observed_at"))])
    rtig = _rtig(b, pages, forms, endpoints, resources, hyps)
    auth_rows, auth_summary = _authorization(b)
    assumptions = _assumptions(b, pages, forms, endpoints, auth_summary, controls)
    node_list = list(b.nodes.values())
    edge_list = list(b.edges.values())
    # Attach finding summaries to related diagram nodes without hiding the
    # original finding state.
    for n in node_list:
        for u in (n.get("attrs", {}).get("url"), n.get("attrs", {}).get("asset")):
            if u and u in b.findings:
                n["attrs"]["findings"] = b.findings[u]
                break
    app = {
        "schema": "apex-application/1",
        "generated_at": time.time(),
        "target": ctx.target,
        "scan_id": ctx.scan_id,
        "summary": {
            "pages_discovered": len(pages), "pages_observed": sum(1 for p in pages if p.get("state") == OBSERVED),
            "pages_not_visited": sum(1 for p in pages if p.get("state") == "not_visited"),
            "pages_blocked": sum(1 for p in pages if "blocked" in str(p.get("state"))),
            "pages_failed": sum(1 for p in pages if p.get("state") == "failed"),
            "resources": len(resources), "third_party_resources": sum(1 for r in resources if r.get("third_party")),
            "forms": len(forms), "post_forms": sum(1 for f in forms if f.get("method") == "POST"),
            "endpoints": len(endpoints), "observed_endpoints": sum(1 for e in endpoints if e.get("provenance") == OBSERVED),
            "documented_endpoints": sum(1 for e in endpoints if e.get("provenance") == DOCUMENTED),
            "inferred_endpoints": sum(1 for e in endpoints if e.get("provenance") == INFERRED),
            "technologies": len(tech), "api_documents": len(docs),
            "controls": len(controls), "hypotheses": len(hyps),
            "architecture_nodes": len(node_list), "architecture_edges": len(edge_list),
            "navigation_edges": sum(1 for e in edge_list if e.get("type") == "navigates_to"),
            "sitemap_pages_omitted": int((b.ctx.shared.get("crawl") or {}).get("sitemap_pages_omitted") or 0),
            "duplicate_pages": sum(1 for p in pages if p.get("duplicate_of")),
            "sitemaps_observed": len(b.ctx.shared.get("sitemaps") or []),
            "sitemap_pages_omitted": int((b.ctx.shared.get("crawl") or {}).get("sitemap_pages_omitted") or 0),
            "rtig_nodes": len(rtig["nodes"]), "rtig_edges": len(rtig["edges"]), "paths": len(rtig["paths"]),
            "authorization_observations": len(auth_rows), "assumptions": len(assumptions),
            "browser_states": len(b.ctx.shared.get("browser_states") or []),
            "browser_blocked_requests": len(b.ctx.shared.get("browser_blocked_requests") or []),
        },
        "pages": pages,
        "resources": resources,
        "forms": forms,
        "endpoints": endpoints,
        "crawl": b.ctx.shared.get("crawl") or {},
        "sitemaps": b.ctx.shared.get("sitemaps") or [],
        "browser": {"availability": b.ctx.shared.get("browser_availability") or {},
                    "states": b.ctx.shared.get("browser_states") or [],
                    "blocked_requests": b.ctx.shared.get("browser_blocked_requests") or []},
        "technologies": tech,
        "api_documents": docs,
        "controls": controls,
        "hypotheses": hyps,
        "authorization_matrix": auth_rows,
        "authorization_summary": auth_summary,
        "architecture": {"nodes": node_list, "edges": edge_list,
                         "legend": {"observed": "Recorded directly", "declared": "Observed declaration, runtime not verified",
                                    "documented": "Described by a specification", "inferred": "Inferred from references, not executed"}},
        "rtig": rtig,
        "assumption_ledger": assumptions,
        "coverage": {
            "note": "Counts describe recorded observations, not completeness of the application.",
            "pages_discovered": len(pages), "pages_observed": sum(1 for p in pages if p.get("state") == OBSERVED),
            "pages_not_visited": sum(1 for p in pages if p.get("state") == "not_visited"),
            "pages_blocked": sum(1 for p in pages if "blocked" in str(p.get("state"))),
            "pages_failed": sum(1 for p in pages if p.get("state") == "failed"),
            "navigation_edges": sum(1 for e in edge_list if e.get("type") == "navigates_to"),
            "sitemap_pages_omitted": int((b.ctx.shared.get("crawl") or {}).get("sitemap_pages_omitted") or 0),
            "endpoints_observed": sum(1 for e in endpoints if e.get("provenance") == OBSERVED),
            "endpoints_documented": sum(1 for e in endpoints if e.get("provenance") == DOCUMENTED),
            "endpoints_inferred": sum(1 for e in endpoints if e.get("provenance") == INFERRED),
            "hypotheses_unverified": len(hyps), "assumptions_open": len(assumptions),
            "controls_inspected": sum(1 for c in controls if c.get("inspected")),
            "controls_tested": sum(1 for c in controls if c.get("tested")),
        },
        "limitations": [
            "The application map contains only observations recorded during this scan.",
            "Discovered-but-unvisited pages are shown explicitly and were not assessed.",
            "Architecture and RTIG edges are labelled observed, declared, documented or inferred; inferred edges were not executed.",
            "Research hypotheses are not findings and are excluded from confirmed-vulnerability counts.",
            "Security-control presence was inspected; control effectiveness was not tested unless a test run states otherwise.",
            ("Browser runtime observations were recorded for the listed states; this is not complete coverage of client-side routes or interactions."
             if b.ctx.shared.get("browser_observations") else
             "No browser runtime observations were recorded; client-side behaviour remains untested."),
            "Authorization matrix cells are populated only from actual identity-based comparisons.",
        ],
    }
    return app
