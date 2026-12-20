import json
import unittest

from apex.discovery import inventory as inv, pathdisc as pd, tree as tr

LISTING = """<html><head><title>Index of /files/</title></head><body><h1>Index of /files</h1><pre>
<a href="?C=N">Name</a>
<a href="../">Parent Directory</a>
<a href="a.txt">a.txt</a>              2024-01-02 03:04  1.2K
<a href="sub/">sub/</a>                2024-01-02 03:04    -
<a href="/etc/passwd">evil</a>
<a href="..%2f..%2fx">trav</a>
</pre></body></html>"""


class Classification(unittest.TestCase):
    def test_kinds_and_mime_override(self):
        self.assertEqual(inv.classify("https://a.test/app.js"), "javascript")
        self.assertEqual(inv.classify("https://a.test/app.js.map"), "source_map")
        self.assertEqual(inv.classify("https://a.test/x", "application/json; charset=utf-8"), "json")
        self.assertEqual(inv.classify("https://a.test/dir/"), "page_or_route")
        self.assertEqual(inv.classify("https://a.test/f.woff2"), "font")

    def test_sensitive_is_metadata_only(self):
        for u in ("https://a.test/.env", "https://a.test/db.sql", "https://a.test/.git/config",
                  "https://a.test/backup.zip", "https://a.test/wp-config.php"):
            self.assertTrue(inv.is_sensitive(u), u)
            self.assertFalse(inv.body_read_allowed(u, 10, 1000)[0])
        self.assertTrue(inv.body_read_allowed("https://a.test/a.css", 10, 1000)[0])
        self.assertFalse(inv.body_read_allowed("https://a.test/a.css", 5000, 1000)[0])


class InventoryTests(unittest.TestCase):
    def test_dedupe_merges_sources_and_tracking_params(self):
        i = inv.Inventory()
        i.observe("https://a.test/a.js?utm_source=x", source="html_script", now=1.0, page="https://a.test/")
        i.observe("https://a.test/a.js", source="browser", now=2.0, status=200, size=10, mime="text/javascript")
        rs = i.all()
        self.assertEqual(len(rs), 1)
        r = rs[0]
        self.assertEqual((r.first_seen, r.last_seen), (1.0, 2.0))
        self.assertEqual(sorted(r.sources), ["browser", "html_script"])
        self.assertEqual(r.state, "OBSERVED")
        self.assertEqual(r.parent_dir, "/")

    def test_cap_reports_drops_and_never_claims_complete(self):
        i = inv.Inventory(max_resources=2)
        for n in range(5):
            i.observe(f"https://a.test/f{n}.js", source="x")
        c = i.coverage()
        self.assertEqual((c["total"], c["dropped_by_cap"]), (2, 3))
        self.assertFalse(c["complete"])
        self.assertIn("dropped", c["completeness_note"])

    def test_out_of_scope_state_and_invalid_state(self):
        i = inv.Inventory()
        r = i.observe("https://cdn.other/x.js", source="html_script", scope="OUT_OF_SCOPE")
        self.assertEqual(r.state, "OUT_OF_SCOPE")
        self.assertEqual(i.coverage()["excluded"], 1)
        with self.assertRaises(ValueError):
            i.set_state(r.id, "BOGUS")

    def test_diff_snapshots(self):
        a = {"u/1": {"status": 200, "size": 1, "content_sha256": None},
             "u/2": {"status": 200, "size": 5, "content_sha256": "h1"},
             "u/3": {"status": 200}}
        b = {"u/2": {"status": 403, "size": 5, "content_sha256": "h2"},
             "u/3": {"status": 200}, "u/4": {"status": 200}}
        d = inv.diff_snapshots(a, b)
        self.assertEqual(d["added"], ["u/4"]); self.assertEqual(d["removed"], ["u/1"])
        self.assertEqual(d["status_changed"], [{"url": "u/2", "from": 200, "to": 403}])
        self.assertEqual(d["changed"], [{"url": "u/2", "fields": ["content_sha256"]}])

    def test_hash_missing_on_one_side_is_not_a_change(self):
        d = inv.diff_snapshots({"u": {"status": 200, "content_sha256": None}},
                               {"u": {"status": 200, "content_sha256": "h"}})
        self.assertEqual(d["changed"], [])

    def test_export_is_json_serialisable(self):
        i = inv.Inventory(); i.observe("https://a.test/a.css", source="css", now=1)
        json.dumps(i.export())


class TreeTests(unittest.TestCase):
    def test_hierarchy_is_inferred_and_edge_families_separate(self):
        t = tr.Tree()
        t.add_url("https://a.test/assets/js/app.js")
        t.add_navigation("https://a.test/", "https://a.test/about")
        t.add_reference("https://a.test/", "https://a.test/assets/js/app.js", "script")
        ex = t.export()
        fam = {e["family"] for e in ex["edges"]}
        self.assertEqual(fam, {"path_hierarchy", "navigation", "reference"})
        d = t.nodes["https://a.test/assets"]
        self.assertEqual(d["kind"], "directory"); self.assertFalse(d["is_real_directory"])
        self.assertEqual(t.nodes["https://a.test/assets/js/app.js"]["kind"], "file")
        ph = [e for e in ex["edges"] if e["family"] == "path_hierarchy"]
        self.assertTrue(all(e["evidence"] == "inferred_from_url_path" for e in ph))

    def test_listing_evidence_marks_real_directory(self):
        t = tr.Tree()
        t.add_url("https://a.test/files/a.txt", evidence="directory_listing")
        self.assertTrue(t.nodes["https://a.test/files"]["is_real_directory"])

    def test_node_cap_reports_truncation(self):
        t = tr.Tree(max_nodes=3)
        t.add_url("https://a.test/a/b/c/d/e")
        self.assertGreater(t.export()["truncated_nodes"], 0)

    def test_parse_listing_only_when_explicit_and_safe(self):
        r = tr.parse_directory_listing(LISTING, "https://a.test/files")
        names = {e["name"]: e for e in r["entries"]}
        self.assertEqual(set(names), {"a.txt", "sub"})
        self.assertEqual(names["sub"]["type"], "directory")
        self.assertEqual(names["a.txt"]["last_modified"], "2024-01-02 03:04")
        self.assertEqual(r["directory_url"], "https://a.test/files/")
        self.assertIsNone(tr.parse_directory_listing("<html><title>Home</title><a href='x'>x</a></html>", "https://a.test/"))


class PathDiscovery(unittest.TestCase):
    def test_dictionary_validation(self):
        raw = "# c\n/admin\nadmin\n/a/../b\nhttp://evil/x\n/x?y=1\n/ok/\n/bad\\p\n/admin\n"
        d = pd.validate_dictionary(raw)
        self.assertEqual(d.entries, ["/admin", "/ok/"])
        self.assertEqual(d.duplicates, 2)
        self.assertEqual(len(d.rejected), 4)

    def test_dictionary_limits(self):
        with self.assertRaises(ValueError): pd.validate_dictionary(b"a\n" * (pd.MAX_DICT_BYTES))
        with self.assertRaises(ValueError): pd.validate_dictionary(b"a\x00b")
        d = pd.validate_dictionary("\n".join(f"/p{i}" for i in range(50)), max_entries=10)
        self.assertTrue(d.truncated); self.assertEqual(len(d.entries), 10)

    def test_plan_bounds_scope_and_explains(self):
        sc = lambda u: "blocked" not in u
        pl = pd.plan("https://a.test", {"observed_reference": ["/a", "/b", "/a", "/blocked/x", "/../c", "/seen"],
                                         "lab_dictionary": ["/lab1"]},
                     max_candidates=2, request_budget=100, scope_check=sc, known={"/seen"})
        self.assertEqual([c["path"] for c in pl.candidates], ["/a", "/b"])
        ex = pl.explain()
        self.assertFalse(ex["network_traffic"])
        reasons = ex["skipped_by_reason"]
        for k in ("duplicate", "out of scope", "already observed", "dot segments / traversal not allowed",
                  "broad dictionaries are laboratory-only"):
            self.assertIn(k, reasons)
        self.assertEqual(ex["estimated_requests"], 3)

    def test_plan_never_exceeds_request_budget(self):
        pl = pd.plan("https://a.test", {"x": [f"/p{i}" for i in range(100)]}, max_candidates=100, request_budget=11)
        self.assertEqual(len(pl.candidates), 10)
        self.assertLessEqual(pl.est_requests, 11)
        self.assertTrue(any("NOT tested" in n for n in pl.notes))
        self.assertEqual(len(pd.plan("https://a.test", {"x": ["/a"]}, max_candidates=5, request_budget=0).candidates), 0)

    def test_lab_dictionary_allowed_only_in_lab(self):
        pl = pd.plan("https://a.test", {"lab_dictionary": ["/l"]}, max_candidates=5, request_budget=10, lab_mode=True)
        self.assertEqual(len(pl.candidates), 1)

    def test_sensitive_candidate_flagged_metadata_only(self):
        pl = pd.plan("https://a.test", {"x": ["/.env", "/a.css"]}, max_candidates=5, request_budget=10)
        self.assertEqual({c["path"]: c["metadata_only"] for c in pl.candidates}, {"/.env": True, "/a.css": False})

    def test_outcomes_never_equal_vulnerability(self):
        bl = pd.Baseline(200, 100, "text/html")
        c = pd.classify_response
        self.assertEqual(c(200, length=100, baseline=bl)["outcome"], "AMBIGUOUS")
        self.assertEqual(c(200, length=999, baseline=bl)["outcome"], "ACCESSIBLE")
        self.assertEqual(c(403)["outcome"], "INACCESSIBLE")
        self.assertEqual(c(404)["outcome"], "NOT_FOUND")
        self.assertEqual(c(302, redirect_target_in_scope=True)["outcome"], "REDIRECT")
        self.assertEqual(c(302, redirect_target_in_scope=False)["outcome"], "BLOCKED_BY_AUTHORIZATION")
        self.assertEqual(c(None)["outcome"], "NOT_TESTED")
        self.assertEqual(c(503)["outcome"], "AMBIGUOUS")
        self.assertIn("existence is not established", c(403)["reason"])


if __name__ == "__main__":
    unittest.main()
