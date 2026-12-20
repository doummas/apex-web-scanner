"""Directory hierarchy reconstruction with provenance, and directory-listing parsing.

Edge families are kept separate and never merged:
  path_hierarchy   - URL-path ancestry (INFERRED unless listing/source evidence says otherwise)
  navigation       - observed page -> page links
  reference        - page -> resource references
A URL-path ancestor is NOT claimed to be a real directory on the remote filesystem.
"""
from __future__ import annotations

import posixpath
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote

EVIDENCE_RANK = {"directory_listing": 3, "source_inventory": 3, "sitemap": 2, "observed_path": 1}


class Tree:
    def __init__(self, max_nodes: int = 100_000):
        self.max_nodes = max_nodes
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self._edge_keys: set[tuple] = set()
        self.truncated = 0

    def _node(self, key: str, kind: str, **kw) -> dict | None:
        n = self.nodes.get(key)
        if n is None:
            if len(self.nodes) >= self.max_nodes:
                self.truncated += 1
                return None
            n = {"id": key, "kind": kind, "is_real_directory": False, "evidence": []}
            self.nodes[key] = n
        n.update({k: v for k, v in kw.items() if v is not None})
        return n

    def _edge(self, family: str, src: str, dst: str, evidence: str) -> None:
        k = (family, src, dst, evidence)
        if k not in self._edge_keys:
            self._edge_keys.add(k)
            self.edges.append({"family": family, "from": src, "to": dst, "evidence": evidence})

    def add_url(self, url: str, evidence: str = "observed_path", is_file: bool | None = None) -> None:
        s = urlsplit(url)
        host = (s.hostname or "").lower()
        root = f"{s.scheme}://{s.netloc.lower()}"
        self._node(root, "domain", host=host)
        path = unquote(s.path) or "/"
        trailing = path.endswith("/")
        parts = [p for p in path.split("/") if p]
        looks_file = is_file if is_file is not None else (not trailing and bool(parts) and "." in parts[-1])
        cur = root
        for i, seg in enumerate(parts):
            last = i == len(parts) - 1
            key = f"{root}/{'/'.join(parts[:i + 1])}"
            kind = "file" if (last and looks_file) else "directory"
            n = self._node(key, kind, name=seg)
            if n is None:
                return
            if kind == "directory" and evidence not in n["evidence"]:
                n["evidence"].append(evidence)
                if EVIDENCE_RANK.get(evidence, 0) >= 2:
                    n["is_real_directory"] = True
            if kind == "file" and evidence not in n["evidence"]:
                n["evidence"].append(evidence)
            self._edge("path_hierarchy", cur, key,
                       "listing" if evidence == "directory_listing" else "inferred_from_url_path")
            cur = key

    def add_navigation(self, from_url: str, to_url: str) -> None:
        self._edge("navigation", from_url, to_url, "observed_link")

    def add_reference(self, page_url: str, resource_url: str, via: str) -> None:
        self._edge("reference", page_url, resource_url, f"observed_{via}")

    def children(self, key: str) -> list[dict]:
        kids = [e["to"] for e in self.edges if e["family"] == "path_hierarchy" and e["from"] == key]
        return [self.nodes[k] for k in sorted(set(kids)) if k in self.nodes]

    def export(self) -> dict:
        return {"nodes": sorted(self.nodes.values(), key=lambda n: n["id"]), "edges": self.edges,
                "truncated_nodes": self.truncated,
                "note": "path_hierarchy edges are URL-path ancestry; is_real_directory is true only with listing/sitemap/source evidence."}


class _Index(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.title = ""
        self._in_title = False
        self._href = None
        self._text = []
        self.pre_lines: list[str] = []
        self._in_pre = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title": self._in_title = True
        if tag == "pre": self._in_pre = True
        if tag == "a" and a.get("href"):
            self._href, self._text = a["href"], []

    def handle_endtag(self, tag):
        if tag == "title": self._in_title = False
        if tag == "pre": self._in_pre = False
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None

    def handle_data(self, d):
        if self._in_title: self.title += d
        if self._href is not None: self._text.append(d)
        if self._in_pre: self.pre_lines.append(d)


_DATE = re.compile(r"(\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2})?|\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2})")
_SIZE = re.compile(r"\s(\d+(?:\.\d+)?[KMG]?|-)\s*$")


def parse_directory_listing(html: str, base_url: str, max_entries: int = 2000) -> dict | None:
    """Return child names/metadata if the page is an explicit auto-index; else None.

    Heuristic: title or heading starts with 'Index of' AND >=1 link. Only names and listed
    metadata are recorded; nothing is downloaded.
    """
    if len(html) > 512 * 1024:
        html = html[: 512 * 1024]
    p = _Index()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001 - hostile markup must never crash discovery
        return None
    if not re.match(r"\s*Index of\s", p.title, re.I) and not re.search(r"<h1>\s*Index of\s", html, re.I):
        return None
    base = urlsplit(base_url)
    bpath = base.path if base.path.endswith("/") else base.path + "/"
    pre = "".join(p.pre_lines).splitlines()
    meta_by_name: dict[str, dict] = {}
    for line in pre:
        m = re.match(r"\s*(\S.*?)\s{2,}", line)
        d = _DATE.search(line)
        if m and d:
            sz = _SIZE.search(line)
            meta_by_name[m.group(1).strip().rstrip("/")] = {
                "last_modified": d.group(1), "listed_size": None if not sz or sz.group(1) == "-" else sz.group(1)}
    entries, seen = [], set()
    for href, text in p.links:
        if href.startswith(("?", "#", "/", "http:", "https:", "..", "mailto:")) or not href:
            continue
        name = unquote(href.split("?")[0])
        if "/" in name.rstrip("/") or name in seen:  # no nested/traversing names
            continue
        seen.add(name)
        is_dir = name.endswith("/")
        clean = name.rstrip("/")
        entries.append({"name": clean, "type": "directory" if is_dir else "file",
                        "url": f"{base.scheme}://{base.netloc}{bpath}{href.split('?')[0]}",
                        **meta_by_name.get(clean, {})})
        if len(entries) >= max_entries:
            break
    return {"directory_url": f"{base.scheme}://{base.netloc}{bpath}", "entries": entries,
            "truncated": len(entries) >= max_entries, "evidence": "directory_listing"}
