"""Tests for the universal insertion-point engine.

These cover the request shapes that matter for testing: query, form, JSON
(nested and array paths), XML (element and attribute), cookie, header, path
segment, and that a point that cannot be edited is never sent as if it had.
"""
from __future__ import annotations

import json

from apex.web.insertions import build_template, count_points, discover_points, mutation_candidates


def _json_endpoint(url="https://a.test/api/u", method="POST"):
    return {"url": url, "method": method, "content_type": "application/json", "params": ["id"]}


def _json_point(endpoint, path):
    points = discover_points([endpoint], json_fields={endpoint["url"]: [path]})
    found = [p for p in points if p.location == "json"]
    assert len(found) == 1, f"expected one JSON point for {path}, got {points}"
    return found[0]


# ---------------- discovery ----------------


def test_discovers_query_form_header_cookie_path():
    ep = {
        "url": "https://a.test/users/42/items?id=7&kind=book",
        "method": "POST",
        "kind": "form",
        "params": ["id", "kind"],
        "cookies": {"sid": "SECRET"},
        "xml_attributes": [],
    }
    points = discover_points([ep], headers={"X-Token": "abc"})
    by = {(p.location, p.name): p for p in points}

    assert ("query", "id") in by and ("query", "kind") in by
    assert by[("query", "id")].value == "7"
    assert ("form", "id") in by
    assert ("header", "X-Token") in by
    assert ("cookie", "sid") in by
    assert ("path", "42") in by

    # Cookie values are never stored in the normalized record.
    assert by[("cookie", "sid")].value == ""
    assert "SECRET" not in json.dumps(by[("cookie", "sid")].to_dict())


def test_json_fields_create_json_points_with_paths():
    ep = _json_endpoint()
    points = discover_points([ep], json_fields={ep["url"]: ["user.address.city", "items[0].id"]})
    json_points = [p for p in points if p.location == "json"]
    assert [p.path for p in json_points] == ["user.address.city", "items[0].id"]
    assert all(p.name == p.path for p in json_points)


def test_discovery_is_bounded_and_ids_stable():
    ep = _json_endpoint()
    points = discover_points([ep], max_points=2, json_fields={ep["url"]: ["a", "b", "c"]})
    assert len(points) == 2
    assert [p.id for p in points] == [f"ip{i:04d}" for i in range(1, 3)]
    assert all(p.id for p in points)


def test_discovery_skips_non_http_urls():
    points = discover_points([{"url": "file:///etc/passwd", "method": "GET", "params": ["x"]}])
    assert points == []


def test_count_points_separates_editable_from_path_inventory():
    ep = {"url": "https://a.test/users/42/items", "method": "GET"}
    points = discover_points([ep])
    counts = count_points(points)
    assert counts["path"] == 1
    # Path segments are inventory only: they are reported, not edited.
    assert counts["editable"] == 0


# ---------------- query / form / header / cookie ----------------


def test_query_template_keeps_other_parameters():
    ep = {"url": "https://a.test/x?a=1&b=2", "method": "GET", "params": ["a", "b"]}
    point = [p for p in discover_points([ep]) if p.name == "a"][0]
    t = build_template(ep, point)
    qs = dict(pair.split("=", 1) for pair in t.url.split("?")[1].split("&"))
    assert qs["b"] == "2"
    assert "a" in qs


def test_query_template_sets_new_value():
    ep = {"url": "https://a.test/x?a=1&b=2", "method": "GET", "params": ["a", "b"]}
    point = [p for p in discover_points([ep]) if p.name == "a"][0]
    point.value = "NEW"
    t = build_template(ep, point)
    qs = dict(pair.split("=", 1) for pair in t.url.split("?")[1].split("&"))
    assert qs["a"] == "NEW"
    assert qs["b"] == "2"


def test_form_template_uses_body_and_keeps_query():
    ep = {"url": "https://a.test/login?next=/home", "method": "POST", "kind": "form",
          "params": ["user", "pass"]}
    points = discover_points([ep])
    form = [p for p in points if p.location == "form" and p.name == "user"][0]
    form.value = "admin"
    t = build_template(ep, form)
    assert t.content_type == "application/x-www-form-urlencoded"
    assert "user=admin" in t.body
    assert "next=%2Fhome" in t.url


def test_header_template_replaces_only_that_header():
    ep = {"url": "https://a.test/a", "method": "GET"}
    point = [p for p in discover_points([ep], headers={"X-Token": "old"}) if p.location == "header"][0]
    t = build_template(ep, point, base_headers={"X-Token": "old", "Accept": "application/json"})
    assert t.headers["X-Token"] == ""
    assert t.headers["Accept"] == "application/json"


def test_cookie_template_uses_value_from_jar():
    ep = {"url": "https://a.test/a", "method": "GET", "cookies": {"sid": "SECRET"}}
    point = [p for p in discover_points([ep]) if p.location == "cookie"][0]
    t = build_template(ep, point, cookies={"sid": "SECRET"})
    assert t.headers.get("Cookie") == "sid=SECRET"
    assert t.cookies == {"sid": "SECRET"}


def test_cookie_template_without_value_is_rejected():
    ep = {"url": "https://a.test/a", "method": "GET", "cookies": {"sid": "SECRET"}}
    point = [p for p in discover_points([ep]) if p.location == "cookie"][0]
    t = build_template(ep, point)
    assert point.eligible is False
    assert t.body is None
    assert "cookies" in point.notes


# ---------------- JSON ----------------


def test_json_nested_edit_preserves_siblings():
    ep = _json_endpoint()
    point = _json_point(ep, "user.address.city")
    doc = {"user": {"address": {"city": "old", "zip": "1"}, "name": "n"}, "keep": 1}
    t = build_template(ep, point, json_doc=doc)
    body = json.loads(t.body)
    assert body["user"]["address"]["city"] == ""
    assert body["user"]["address"]["zip"] == "1"
    assert body["user"]["name"] == "n"
    assert body["keep"] == 1


def test_json_array_index_edit():
    ep = _json_endpoint()
    point = _json_point(ep, "items[1].city")
    t = build_template(ep, point, json_doc={"items": [{"city": "a"}, {"city": "b"}]})
    body = json.loads(t.body)
    assert body["items"][0]["city"] == "a"
    assert body["items"][1]["city"] == ""


def test_json_missing_path_is_not_invented():
    ep = _json_endpoint()
    point = _json_point(ep, "user.address.city")
    t = build_template(ep, point, json_doc={"other": 1})
    assert point.eligible is False
    assert t.body is None
    assert "does not exist" in point.notes


def test_json_missing_document_is_rejected():
    ep = _json_endpoint()
    point = _json_point(ep, "user.address.city")
    t = build_template(ep, point)
    assert point.eligible is False
    assert t.body is None
    assert "no JSON body document" in point.notes


def test_json_path_in_parent_object_is_not_writable():
    ep = _json_endpoint()
    point = _json_point(ep, "user.name")
    # "user" exists as a string, so descending into it must fail, not crash.
    t = build_template(ep, point, json_doc={"user": "not-an-object"})
    assert t.body is None


def test_json_does_not_mutate_the_source_document():
    ep = _json_endpoint()
    point = _json_point(ep, "user.address.city")
    doc = {"user": {"address": {"city": "old"}}}
    build_template(ep, point, json_doc=doc)
    assert doc["user"]["address"]["city"] == "old"


# ---------------- XML ----------------


XML_DOC = "<root><body><x/></body><body>keep</body><item id='1' lang='en'>v</item></root>"


def _xml_endpoint(attrs=("id", "lang")):
    return {"url": "https://a.test/api/x", "method": "POST", "kind": "xml",
            "xml_attributes": list(attrs)}


def test_xml_body_point_emits_whole_document():
    ep = _xml_endpoint()
    body_point = [p for p in discover_points([ep]) if p.location == "xml"][0]
    assert body_point.name == "body"
    t = build_template(ep, body_point, xml_doc=XML_DOC)
    assert t.body == XML_DOC
    assert t.content_type == "application/xml"


def test_xml_attribute_edits_only_that_attribute():
    ep = _xml_endpoint()
    point = [p for p in discover_points([ep]) if p.location == "xml_attr" and p.name == "id"][0]
    t = build_template(ep, point, xml_doc=XML_DOC)
    assert t.body == "<root><body><x/></body><body>keep</body><item id='' lang='en'>v</item></root>"


def test_xml_attribute_all_occurrences_updated():
    ep = _xml_endpoint()
    point = [p for p in discover_points([ep]) if p.location == "xml_attr" and p.name == "id"][0]
    doc = "<root><item id='1'>a</item><item id='2'>b</item></root>"
    t = build_template(ep, point, xml_doc=doc)
    assert t.body == "<root><item id=''>a</item><item id=''>b</item></root>"


def test_xml_attribute_missing_in_document_is_rejected():
    ep = _xml_endpoint()
    # Discovery only offers declared attributes, so a declared one that is
    # absent from the document must be rejected rather than silently skipped.
    point = [p for p in discover_points([ep]) if p.location == "xml_attr" and p.name == "id"][0]
    t = build_template(ep, point, xml_doc="<root><item lang='en'/></root>")
    assert point.eligible is False
    assert t.body is None
    assert "not found" in point.notes




def test_xml_body_point_without_document_is_rejected():
    ep = _xml_endpoint()
    point = [p for p in discover_points([ep]) if p.location == "xml"][0]
    t = build_template(ep, point)
    assert point.eligible is False
    assert t.body is None


# ---------------- path ----------------


def test_path_segment_is_rewritten_in_url_not_query():
    ep = {"url": "https://a.test/users/42/items", "method": "GET"}
    point = [p for p in discover_points([ep]) if p.location == "path"][0]
    # Discovery records the current value; the caller supplies the new one.
    point.value = "99"
    t = build_template(ep, point)
    assert t.url == "https://a.test/users/99/items"
    assert "42=" not in t.url
    assert "99=" not in t.url


def test_path_point_not_in_url_is_rejected():
    ep = {"url": "https://a.test/x", "method": "GET"}
    # No identifier segment is discovered, so there is nothing to build for.
    assert discover_points([ep]) == []


# ---------------- mutation candidates ----------------


def test_mutation_candidates_are_harmless_and_unique():
    cands = mutation_candidates("42")
    values = [v for _, v in cands]
    assert len(values) == len(set(values))
    assert all(not any(ch in v for ch in ("'", '"', "<", ">", "--", ";", "\\")) for v in values)
    assert cands[0][0] == "benign"


def test_mutation_candidates_limit_and_empty_value():
    assert len(mutation_candidates("abc", limit=3)) == 3
    empty = mutation_candidates("")
    assert [v for _, v in empty] == ["x", "12345"]


def test_count_points_totals():
    ep = {"url": "https://a.test/users/42/items?id=1", "method": "GET", "params": ["id"]}
    points = discover_points([ep])
    counts = count_points(points)
    assert counts["query"] == 1
    assert counts["path"] == 1
    assert counts["editable"] == 1