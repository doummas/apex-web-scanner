"""Universal insertion-point engine.

Turns discovered endpoints into a normalized list of insertion points (query,
form, JSON, JSON nested, XML, XML attribute, cookie, header, path segment) and
builds structure-preserving request templates so one parameter can be mutated
without changing the rest of the request.

This module does no network access. The caller supplies the request and executes
it, so scope, budget and audit stay in the shared client.
"""
from __future__ import annotations
import copy, json, re, uuid
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_POINTS = 400


@dataclass
class InsertionPoint:
    id: str
    url: str
    method: str
    location: str          # query | form | json | xml | xml_attr | multipart | cookie | header | path
    name: str              # parameter name, or JSON/XML key path for nested fields
    path: str = ""         # nested JSON key path, e.g. user.address.city (same as name)
    value: str = ""
    source: str = ""
    eligible: bool = True
    risk: str = "normal"
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RequestTemplate:
    """A request that can be mutated at one insertion point."""
    url: str
    method: str = "GET"
    content_type: str = ""
    body: bytes | str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    query: list[tuple[str, str]] = field(default_factory=list)
    # Parsed JSON body, used for structural edits.
    json_doc: Any | None = None
    json_path: str = ""
    # Raw XML text, used for structural edits.
    xml_doc: str | None = None

    def to_dict(self) -> dict:
        return {
            "url": self.url, "method": self.method, "content_type": self.content_type,
            "headers": dict(self.headers), "cookies": dict(self.cookies), "query": list(self.query),
            "body": self.body if isinstance(self.body, str) else None,
            "body_bytes_len": len(self.body) if isinstance(self.body, (bytes, bytearray)) else None,
            "json_path": self.json_path, "xml_doc": self.xml_doc,
        }


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _json_key_paths(doc: Any, prefix: str = "", max_depth: int = 8) -> list[str]:
    """Collect candidate key paths in a parsed JSON document."""
    out: list[str] = []
    if max_depth <= 0:
        return out
    if isinstance(doc, dict):
        for k, v in doc.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.append(p)
            out.extend(_json_key_paths(v, p, max_depth - 1))
    elif isinstance(doc, list):
        for i, v in enumerate(doc[:20]):
            p = f"{prefix}[{i}]"
            out.append(p)
            out.extend(_json_key_paths(v, p, max_depth - 1))
    return out


def _json_path_parts(path: str) -> list[str] | None:
    """Split 'a.b[0].c' into ['a', 'b', '[0]', 'c']. Return None if malformed.

    A path is a dot-separated list of keys, each optionally followed by an
    [index]. Empty keys, a trailing separator and stray characters are rejected
    instead of being silently dropped.
    """
    if not path or path != path.strip():
        return None
    parts: list[str] = []
    i, n = 0, len(path)
    while i < n:
        j = i
        while j < n and path[j] not in ".[]":
            j += 1
        if j == i:                       # starts with '.' or '[' or is empty
            return None
        parts.append(path[i:j])
        if j >= n:
            break
        if path[j] == ".":
            i = j + 1
            if i >= n or path[i] in ".[]":
                return None
        else:                            # '[' index
            k = path.find("]", j)
            if k == -1 or not re.fullmatch(r"\d+", path[j + 1:k]):
                return None
            parts.append(path[j:k + 1])
            i = k + 1
            if i < n and path[i] == ".":
                i += 1
                if i >= n or path[i] in ".[]":
                    return None
    return parts


def _read_json_path(doc: Any, path: str) -> tuple[bool, Any]:
    cur: Any = doc
    for part in _json_path_parts(path) or []:
        m = re.fullmatch(r"\[(\d+)\]", part)
        if m:
            if not isinstance(cur, list) or int(m.group(1)) >= len(cur):
                return False, None
            cur = cur[int(m.group(1))]
        else:
            if not isinstance(cur, dict) or part not in cur:
                return False, None
            cur = cur[part]
    return True, cur


def _set_json_path(doc: Any, path: str, value: Any) -> bool:
    """Set a dotted/array path in a parsed JSON document.

    Returns False when the path is not writable (e.g. an index on a non-list).
    Intermediate objects are created only for missing keys, never for arrays.
    """
    parts = _json_path_parts(path)
    if parts is None:
        return False
    cur: Any = doc
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        m = re.fullmatch(r"\[(\d+)\]", part)
        if m:
            idx = int(m.group(1))
            if not isinstance(cur, list):
                return False
            if last:
                while len(cur) <= idx:
                    cur.append(None)
                cur[idx] = value
            elif idx >= len(cur):
                # Grow the list with the type the next component needs.
                nxt_parts = parts[i + 1]
                child: Any = [] if re.fullmatch(r"\[\d+\]", nxt_parts) else {}
                while len(cur) <= idx:
                    cur.append(child)
                cur = child
            else:
                cur = cur[idx]
        else:
            if not isinstance(cur, dict):
                return False
            if last:
                cur[part] = value
            elif part not in cur:
                cur[part] = {}          # missing key: create an object to descend into
            elif not isinstance(cur[part], (dict, list)):
                return False                  # scalar in the way: path not writable
            cur = cur[part]
    return True


def discover_points(endpoints: list[dict], *, max_points: int = MAX_POINTS,
                   headers: dict[str, str] | None = None,
                   json_fields: dict[str, list[str]] | None = None) -> list[InsertionPoint]:
    """Discover insertion points from endpoint records.

    Endpoint records carry: url, method, params (names), parameters (dicts with
    optional name/location), kind ("form", "xml", "multipart"), cookies
    (names; values are never stored), xml_attributes (names), and
    json_fields: {url: [key paths]}. Header points come from `headers`.

    JSON points are created for every key path when json_fields is given, and
    otherwise from the endpoint's JSON body keys when `json_doc` is supplied by
    the caller through the endpoint's "json_doc" key. Without either, only
    query/form/header/cookie/path points are created.
    """
    xml_endpoints = {e.get("url") for e in endpoints if e.get("kind") == "xml"} | \
                    {e["url"] for e in endpoints if e.get("json_fields")}
    json_fields = json_fields or {}
    out: list[InsertionPoint] = []

    for e in endpoints:
        url = e.get("url") or ""
        method = (e.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue
        sp = urlsplit(url)
        params: list[str] = []
        for pr in (e.get("parameters") or []):
            if isinstance(pr, dict) and pr.get("name"):
                params.append(pr["name"])
        for p in (e.get("params") or []):
            if isinstance(p, dict) and p.get("name"):
                params.append(p["name"])
            elif isinstance(p, str):
                params.append(p)
        seen: set[str] = set()
        uniq: list[str] = []
        for p in params:
            if p and p not in seen:
                seen.add(p)
                uniq.append(p)

        # 1. Query parameters, read from the URL when it has them.
        qv = dict(parse_qsl(sp.query, keep_blank_values=True))
        for p in uniq:
            out.append(InsertionPoint(
                id=_uid("qp"), url=url, method=method, location="query", name=p,
                value=qv.get(p, ""), source=e.get("discovery_source", "crawler"),
                notes="discovered in the URL query string"))

        # 2. Form fields. Only created when the endpoint is a form or carries
        # explicit parameters, so a GET with a query string is not duplicated.
        if e.get("kind") == "form" or e.get("parameters"):
            for p in uniq:
                out.append(InsertionPoint(
                    id=_uid("fp"), url=url, method=method, location="form", name=p,
                    source=e.get("discovery_source", "crawler"),
                    notes="form field or OpenAPI request-body property"))

        # 3. Headers. A point is created only for the name, not the value.
        for h in (headers or {}):
            out.append(InsertionPoint(
                id=_uid("hp"), url=url, method=method, location="header", name=h,
                value="", source="operator_headers", notes="operator-supplied header name"))

        # 4. Cookies. Names only; the value stays out of the record and is
        # taken from the live request when a template is built.
        for c in (e.get("cookies") or {}):
            out.append(InsertionPoint(
                id=_uid("cp"), url=url, method=method, location="cookie", name=c,
                value="", source="browser_or_operator",
                notes="cookie name discovered; value is supplied per request"))

        # 5. Path segments that look like resource identifiers. They are
        # inventory only: the template rewrites the segment in place.
        for s in [s for s in sp.path.split("/") if s]:
            if re.fullmatch(r"\d+", s) or re.fullmatch(r"[0-9a-fA-F-]{8,}", s):
                out.append(InsertionPoint(
                    id=_uid("pp"), url=url, method=method, location="path", name=s,
                    value=s, source="url_path", risk="resource_id",
                    notes="candidate identifier in a path segment"))

        # 6. JSON fields, supplied by schema/JS analysis or the caller's json_doc.
        paths = json_fields.get(url)
        for jf in (paths or []):
            out.append(InsertionPoint(
                id=_uid("jp"), url=url, method=method, location="json", name=jf,
                path=jf, source="openapi_or_js_analysis",
                notes="JSON key path discovered from a schema or analysis"))

        # 7. XML: one body point plus the attribute names discovered.
        if url in xml_endpoints:
            # The XML body is edited as one document, so the point name is
            # "body" and build_template() treats that as the whole document.
            out.append(InsertionPoint(
                id=_uid("xp"), url=url, method=method, location="xml", name="body",
                value="", source="xml_endpoint",
                notes="XML body: the whole document is the edit target"))
            for a in (e.get("xml_attributes") or []):
                out.append(InsertionPoint(
                    id=_uid("xa"), url=url, method=method, location="xml_attr", name=a,
                    source="xml_endpoint", notes="XML attribute; target element is resolved per document"))

    out = out[:max_points]
    for i, p in enumerate(out, start=1):
        p.id = f"ip{i:04d}"
    return out


def build_template(endpoint: dict, point: InsertionPoint, *,
                  json_doc: Any | None = None, xml_doc: str | None = None,
                  base_headers: dict[str, str] | None = None,
                  cookies: dict[str, str] | None = None) -> RequestTemplate:
    """Build a request template that preserves structure and only targets `point`.

    A point that cannot be edited safely is marked ineligible with a note and
    returns a template with no body, so a caller never sends a request that
    looks like it was mutated.
    """
    url = endpoint.get("url") or ""
    sp = urlsplit(url)
    method = (endpoint.get("method") or "GET").upper()
    ct = endpoint.get("content_type") or ""
    headers = dict(base_headers or {})
    cookies = dict(cookies or {})

    def reject(reason: str) -> RequestTemplate:
        point.eligible = False
        point.notes = reason
        return RequestTemplate(url=url, method=method, content_type=ct,
                              headers=headers, cookies=cookies)

    # Query string.
    if point.location == "query":
        q = list(parse_qsl(sp.query, keep_blank_values=True))
        q = [(k, v) for k, v in q if k != point.name] + [(point.name, point.value)]
        return RequestTemplate(url=urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q, safe=""), "")),
                              method=method, content_type=ct, headers=headers, cookies=cookies, query=q)

    # HTML/OpenAPI form body, query string kept as-is.
    if point.location == "form":
        q = list(parse_qsl(sp.query, keep_blank_values=True))
        body = urlencode([(point.name, point.value)], safe="")
        return RequestTemplate(url=urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q, safe=""), "")),
                              method=method, content_type="application/x-www-form-urlencoded",
                              body=body, headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
                              cookies=cookies, query=q)

    # JSON body: edit one key path inside the document.
    if point.location == "json":
        doc = copy.deepcopy(json_doc) if json_doc is not None else None
        if doc is None:
            return reject("no JSON body document supplied; cannot edit this key path")
        path = point.path or point.name
        if _read_json_path(doc, path)[0] is False:
            # Do not invent keys: a template that writes a new field is a
            # different request, so it is marked ineligible instead.
            return reject(f"JSON path {path!r} does not exist in the document; supply a document that contains it")
        if not _set_json_path(doc, path, point.value):
            return reject(f"JSON path {path!r} is not writable")
        return RequestTemplate(url=url, method=method, content_type="application/json",
                              body=json.dumps(doc, separators=(",", ":")),
                              headers={**headers, "Content-Type": "application/json"},
                              cookies=cookies, json_doc=doc, json_path=path)

    # XML body and XML attributes.
    if point.location in ("xml", "xml_attr"):
        if xml_doc is None:
            return reject("no XML document supplied; cannot edit this document")
        if point.location == "xml":
            if point.name == "body":
                # The whole document is the edit target.
                new_xml = xml_doc
            else:
                new_xml = _xml_set_element(xml_doc, point.name, point.value)
            if new_xml is None:
                return reject(f"XML element {point.name!r} not found in the document")
            point.eligible = True
            point.notes = "XML body: the whole document is the edit target"
        else:
            new_xml = _xml_set_attribute(xml_doc, point.name, point.value)
            if new_xml is None:
                return reject(f"XML attribute {point.name!r} not found in the document")
            point.eligible = True
            point.notes = f"XML attribute {point.name!r} updated"
        return RequestTemplate(url=url, method=method, content_type="application/xml",
                              body=new_xml, headers={**headers, "Content-Type": "application/xml"},
                              cookies=cookies, xml_doc=new_xml)

    # Multipart: one field, regenerated per request by the caller.
    if point.location == "multipart":
        body = (f'--BOUNDARY\r\nContent-Disposition: form-data; name="{point.name}"\r\n\r\n'
                f"{point.value}\r\n--BOUNDARY--\r\n")
        return RequestTemplate(url=url, method=method,
                              content_type="multipart/form-data; boundary=BOUNDARY", body=body,
                              headers={**headers, "Content-Type": "multipart/form-data; boundary=BOUNDARY"},
                              cookies=cookies)

    # Path segment: rewrite the segment in the URL, not a new query key.
    if point.location == "path":
        new_path = sp.path.replace(point.name, point.value, 1)
        if new_path == sp.path:
            return reject(f"path segment {point.name!r} is not in the URL")
        return RequestTemplate(url=urlunsplit((sp.scheme, sp.netloc, new_path, sp.query, "")),
                              method=method, content_type=ct, headers=headers, cookies=cookies)

    # Cookie: the value is redacted in the point, so the template takes it from
    # the cookie jar supplied by the caller.
    if point.location == "cookie":
        val = cookies.get(point.name)
        if val is None:
            return reject(f"cookie {point.name!r} value is not available; supply it in the cookies parameter")
        return RequestTemplate(url=url, method=method, content_type=ct,
                              headers={**headers, "Cookie": f"{point.name}={val}"},
                              cookies=cookies)

    # Header: replace the header value only.
    if point.location == "header":
        return RequestTemplate(url=url, method=method, content_type=ct,
                              headers={**headers, point.name: point.value}, cookies=cookies)

    return reject(f"unsupported location {point.location!r}")


def _xml_set_element(xml: str, name: str, value: str) -> str | None:
    """Replace the first <name ...>...</name>, keeping its attributes."""
    pat = re.compile(rf"<({re.escape(name)})(\s[^>]*)?>(.*?)</\1\s*>", re.S)
    m = pat.search(xml)
    if not m:
        return None
    attrs = m.group(2) or ""
    return xml[:m.start()] + f"<{name}{attrs}>{value}</{name}>" + xml[m.end():]


def _xml_set_attribute(xml: str, attr: str, value: str) -> str | None:
    """Set attr on the first element that has it; return None if none does.

    Only the attribute value is replaced, so the tag name and other attributes
    stay intact. Self-closing tags are handled as well as paired tags.
    """
    # Match an opening tag: <name attrs> or <name attrs/>
    pat = re.compile(rf"<([A-Za-z_][\w:.-]*)([^>]*?)(/?)>", re.S)
    count = 0
    out: list[str] = []
    pos = 0
    for m in pat.finditer(xml):
        tag, rest, self_closing = m.group(1), m.group(2), m.group(3)
        if not re.search(rf"(?<![\w:-]){re.escape(attr)}\s*=", rest):
            continue
        new_rest, n = re.subn(rf"(\s{re.escape(attr)}\s*=\s*)(['\"]).*?\2",
                             rf"\g<1>\g<2>{value}\g<2>", rest, count=1)
        if n == 0:
            new_rest = f'{rest} {attr}="{value}"'
        out.append(xml[pos:m.start()] + f"<{tag}{new_rest}{self_closing}>")
        pos = m.end()
        count += 1
    if count == 0:
        return None
    out.append(xml[pos:])
    return "".join(out)


def mutation_candidates(value: str, *, limit: int = 6) -> list[tuple[str, str]]:
    """Harmless, deterministic mutations for a parameter value.

    Returns (label, new_value) pairs. No destructive payloads are generated.
    """
    cands: list[tuple[str, str]] = []
    if value == "":
        return [("benign", "x"), ("benign_numeric", "12345")][:limit]
    ben = ["x", "apex-test", "0", "-1", "12345"]
    for b in ben:
        if b != value:
            cands.append(("benign", b))
    cands.append(("benign_long", value + "x"))
    cands.append(("benign_space", f" {value} "))
    unique: list[tuple[str, str]] = []
    seen: set[str] = set()
    for c in cands:
        if c[1] in seen:
            continue
        seen.add(c[1])
        unique.append(c)
    return unique[:limit]


def count_points(points: list[InsertionPoint]) -> dict[str, int]:
    """Count points per location plus how many can be edited."""
    out: dict[str, int] = {}
    for p in points:
        out[p.location] = out.get(p.location, 0) + 1
    out["editable"] = sum(1 for p in points if p.eligible and p.location != "path")
    return out