"""Stdlib-unittest tests (run with: python -m unittest tests.test_rule_dsl_and_migrate)."""
import copy
import unittest

from apex.rules import dsl
from apex.rules.dsl import RuleError, check_regex, lint_rule, load_rule, policy_gate, run_fixtures
from apex.scanascode import migrate as mig
from apex.scanascode.loader import ConfigError


def base_rule(**over):
    r = {
        "id": "acme.debug-header", "version": "1.0.0", "title": "Debug header exposed",
        "severity": "low", "confidence": "medium", "required_mode": "PASSIVE",
        "intrusiveness": "none", "cwe": ["CWE-200"], "references": ["https://example.com/x"],
        "remediation": "Remove the header.", "evidence": ["matched_header"], "kind": "http",
        "match": {"all": [{"status": 200}, {"header": {"name": "X-Debug", "present": True}}]},
        "fixtures": {
            "positive": [{"name": "has header", "response": {"status": 200, "headers": {"X-Debug": "1"}}}],
            "negative": [{"name": "no header", "response": {"status": 200, "headers": {}}},
                         {"name": "wrong status", "response": {"status": 404, "headers": {"X-Debug": "1"}}}],
        },
    }
    r.update(over)
    return r


class RuleLint(unittest.TestCase):
    def test_valid_rule_passes_and_fixtures_run(self):
        r = base_rule()
        self.assertEqual(lint_rule(r), [])
        res = run_fixtures(r)
        self.assertTrue(res["passed"], res)

    def test_requires_positive_and_negative_fixtures(self):
        r = base_rule(); r["fixtures"]["negative"] = []
        self.assertTrue(any("negative" in p for p in lint_rule(r)))
        r = base_rule(); del r["fixtures"]
        self.assertTrue(lint_rule(r))

    def test_failing_fixture_detected(self):
        r = base_rule(); r["fixtures"]["negative"].append(
            {"name": "bad", "response": {"status": 200, "headers": {"X-Debug": "1"}}})
        self.assertFalse(run_fixtures(r)["passed"])

    def test_unknown_field_and_bad_enums(self):
        self.assertTrue(any("unknown field" in p for p in lint_rule(base_rule(exploit="x"))))
        self.assertTrue(lint_rule(base_rule(severity="catastrophic")))
        self.assertTrue(lint_rule(base_rule(evidence=[])))

    def test_redos_patterns_rejected(self):
        for bad in ("(a+)+$", "(a*)*b", "(a|aa)+$", r"(.*a){20}x+(.+)+", r"(a)\1", "(?=a)b", "x" * 201):
            r = base_rule(kind="source", match={"regex": bad})
            r["fixtures"] = {"positive": [{"source": "a"}], "negative": [{"source": "b"}]}
            self.assertTrue(lint_rule(r) or check_regex(bad), bad)
        self.assertTrue(check_regex("(a+)+$"))
        self.assertEqual(check_regex(r"AKIA[A-Z0-9]{16}"), [])

    def test_redos_blocked_at_runtime_even_if_lint_skipped(self):
        r = base_rule(kind="source", match={"regex": "(a+)+$"})
        r["fixtures"] = {"positive": [{"source": "a"}], "negative": [{"source": "b"}]}
        with self.assertRaises(RuleError):
            dsl.evaluate_source(r, "a" * 40 + "!")

    def test_http_rule_cannot_use_source_condition(self):
        self.assertTrue(lint_rule(base_rule(match={"regex": "x"})))

    def test_json_path_and_regex(self):
        r = base_rule(match={"any": [{"json_path": {"path": "user.role", "equals": "admin"}},
                                     {"body_regex": "stack trace"}]})
        r["fixtures"] = {"positive": [{"response": {"status": 200, "body": '{"user":{"role":"admin"}}'}}],
                         "negative": [{"response": {"status": 200, "body": '{"user":{"role":"guest"}}'}}]}
        self.assertTrue(run_fixtures(r)["passed"])

    def test_oversized_input_is_truncated_not_hung(self):
        r = base_rule(kind="source", match={"contains": "NEEDLE"})
        r["fixtures"] = {"positive": [{"source": "NEEDLE"}], "negative": [{"source": "x"}]}
        out = dsl.evaluate_source(r, "x" * (dsl.MAX_INPUT + 10) + "NEEDLE")
        self.assertFalse(out["matched"])

    def test_condition_count_and_depth_limits(self):
        deep = {"status": 200}
        for _ in range(6):
            deep = {"all": [deep]}
        self.assertTrue(any("nesting" in p for p in lint_rule(base_rule(match=deep))))
        many = {"any": [{"status": 200}] * 30}
        self.assertTrue(any("conditions" in p for p in lint_rule(base_rule(match=many))))

    def test_policy_gate_never_widens(self):
        r = base_rule()
        self.assertTrue(policy_gate(r, "PASSIVE")[0])
        active = base_rule(required_mode="ACTIVE", intrusiveness="medium")
        self.assertFalse(policy_gate(active, "PASSIVE", "low")[0])
        self.assertFalse(policy_gate(active, "ACTIVE", "low")[0])
        self.assertTrue(policy_gate(active, "ACTIVE", "medium")[0])
        lab = base_rule(required_mode="LAB_ONLY", intrusiveness="medium")
        self.assertFalse(policy_gate(lab, "ACTIVE", "elevated")[0])
        self.assertTrue(policy_gate(lab, "LAB_ONLY", "elevated")[0])

    def test_passive_with_intrusive_is_inconsistent(self):
        self.assertTrue(lint_rule(base_rule(intrusiveness="medium")))


class Migration(unittest.TestCase):
    def setUp(self):
        self._saved = dict(mig._REGISTRY)

    def tearDown(self):
        mig._REGISTRY.clear(); mig._REGISTRY.update(self._saved)

    def test_current_is_noop(self):
        d = {"apiVersion": "apex.scan/v1", "kind": "ScanConfig"}
        r = mig.migrate(d)
        self.assertFalse(r.changed); self.assertEqual(r.document, d)

    def test_chain_applies_in_order_and_does_not_mutate_input(self):
        @mig.register("apex.scan/v1", "apex.scan/v2", "rename a->b")
        def _(d): d["b"] = d.pop("a"); return d
        @mig.register("apex.scan/v2", "apex.scan/v3", "add c")
        def _(d): d["c"] = 1; return d
        src = {"apiVersion": "apex.scan/v1", "a": 5}
        orig = copy.deepcopy(src)
        r = mig.migrate(src, "apex.scan/v3")
        self.assertEqual(r.document, {"apiVersion": "apex.scan/v3", "b": 5, "c": 1})
        self.assertEqual([s["to"] for s in r.steps], ["apex.scan/v2", "apex.scan/v3"])
        self.assertEqual(src, orig)

    def test_refuses_downgrade_unknown_and_missing_path(self):
        with self.assertRaises(ConfigError): mig.migrate({"apiVersion": "apex.scan/v2"}, "apex.scan/v1")
        with self.assertRaises(ConfigError): mig.migrate({"apiVersion": "other/v1"})
        with self.assertRaises(ConfigError): mig.migrate({})
        with self.assertRaises(ConfigError): mig.migrate({"apiVersion": "apex.scan/v1"}, "apex.scan/v9")

    def test_register_rejects_backward_hop(self):
        with self.assertRaises(ValueError):
            mig.register("apex.scan/v2", "apex.scan/v1")


if __name__ == "__main__":
    unittest.main()
