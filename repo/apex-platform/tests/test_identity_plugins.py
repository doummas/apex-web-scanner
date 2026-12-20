"""Stdlib-unittest tests: identity/RBAC/tenancy on real SQLite migrations, redaction, plugin framework."""
import ast
import asyncio
import copy
import glob
import json
import re
import sqlite3
import unittest
from pathlib import Path

from apex.plugins import manifest as mf
from apex.plugins.builtin import security_headers as sh
from apex.plugins.runtime import (CapabilityDenied, Facade, LifecycleError, PluginRegistry, lint_source)
from apex.security import redact as rd
from apex.security.rbac import PERMISSIONS, ROLES, Forbidden, Principal
from apex.security.service import AuthError, SecurityService, hash_password, verify_password

ROOT = Path(__file__).resolve().parent.parent
PW = "correct horse battery"


def db():
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    for f in sorted(glob.glob(str(ROOT / "apex/migrations/*.sql"))):
        for s in [x.strip() for x in Path(f).read_text().split(";") if x.strip()]:
            c.execute(s)
    return c


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def seed_scan(c, pid, sid, target="https://a.test"):
    c.execute("INSERT INTO scans(id,project_id,target,profile,status,config_json,scope_json,started_at,tool_version) VALUES (?,?,?,?,?,?,?,?,?)",
              (sid, pid, target, "p", "done", "{}", "{}", 1.0, "t"))
    c.execute("INSERT INTO findings(id,scan_id,rule_id,domain,state,severity,confidence,asset,title,body_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
              (sid + "-f", sid, "R1", "web", "POTENTIAL", "low", "low", target, "t", "{}"))
    c.commit()


class Base(unittest.TestCase):
    def setUp(self):
        self.c = db(); self.clk = Clock(); self.s = SecurityService(self.c, self.clk)
        self.ta, self.tb = self.s.create_tenant("A"), self.s.create_tenant("B")
        self.pa, self.pb = self.s.create_project(self.ta, "pa"), self.s.create_project(self.tb, "pb")
        seed_scan(self.c, self.pa, "scan-a"); seed_scan(self.c, self.pb, "scan-b")
        self.sec_a = self.s.create_user("sec_a", PW, self.ta, "security_admin")
        self.ana_a = self.s.create_user("ana_a", PW, self.ta, "analyst")
        self.sec_b = self.s.create_user("sec_b", PW, self.tb, "security_admin")
        self.pg = self.s.create_user("root", PW, self.ta, "platform_admin")

    def login(self, name, tenant):
        sec, csrf, p = self.s.login(name, PW, tenant)
        return sec, csrf, p


class Passwords(unittest.TestCase):
    def test_hash_verify(self):
        h = hash_password(PW)
        self.assertTrue(verify_password(PW, h)); self.assertFalse(verify_password(PW + "x", h))
        self.assertNotIn(PW, h); self.assertNotEqual(h, hash_password(PW))
        self.assertFalse(verify_password(PW, "garbage"))
        with self.assertRaises(ValueError): hash_password("short")


class Auth(Base):
    def test_generic_failure_unknown_vs_wrong(self):
        e1 = e2 = None
        try: self.s.login("nobody", PW, self.ta)
        except AuthError as e: e1 = str(e)
        try: self.s.login("sec_a", "wrong-password-123", self.ta)
        except AuthError as e: e2 = str(e)
        self.assertEqual(e1, e2)

    def test_lockout_after_failures_even_with_correct_password(self):
        for _ in range(5):
            with self.assertRaises(AuthError): self.s.login("ana_a", "bad-password-123", self.ta)
        with self.assertRaises(AuthError): self.s.login("ana_a", PW, self.ta)
        self.clk.t += 901
        self.s.login("ana_a", PW, self.ta)

    def test_login_requires_membership_in_requested_tenant(self):
        with self.assertRaises(AuthError): self.s.login("sec_a", PW, self.tb)

    def test_session_csrf_expiry_logout(self):
        sec, csrf, _ = self.login("ana_a", self.ta)
        self.s.verify_session(sec)
        self.s.verify_session(sec, csrf, mutating=True)
        with self.assertRaises(AuthError): self.s.verify_session(sec, "wrong", mutating=True)
        with self.assertRaises(AuthError): self.s.verify_session(sec, None, mutating=True)
        self.s.logout(sec)
        with self.assertRaises(AuthError): self.s.verify_session(sec)
        sec2, _, _ = self.login("ana_a", self.ta)
        self.clk.t += 9 * 3600
        with self.assertRaises(AuthError): self.s.verify_session(sec2)

    def test_session_secret_not_stored(self):
        sec, csrf, _ = self.login("ana_a", self.ta)
        dump = json.dumps(self.c.execute("SELECT * FROM sessions").fetchall())
        self.assertNotIn(sec, dump); self.assertNotIn(csrf, dump)


class Tokens(Base):
    def setUp(self):
        super().setUp(); _, _, self.ana = self.login("ana_a", self.ta)

    def test_one_time_secret_hashed_at_rest_and_not_in_audit(self):
        t = self.s.create_token(self.ana, "ci", ["scan:read"], 3600)
        self.assertTrue(t["token"].startswith("apx_"))
        dump = json.dumps(self.c.execute("SELECT * FROM api_tokens").fetchall()) + json.dumps(self.c.execute("SELECT * FROM security_events").fetchall())
        self.assertNotIn(t["token"], dump)
        p = self.s.verify_token(t["token"])
        self.assertEqual((p.via, p.tenant_id), ("token", self.ta))

    def test_scope_narrowing_and_no_escalation(self):
        t = self.s.create_token(self.ana, "ro", ["scan:read"], 3600)
        p = self.s.verify_token(t["token"])
        self.assertTrue(p.can("scan:read")); self.assertFalse(p.can("scan:run"))
        with self.assertRaises(Forbidden): self.s.create_token(self.ana, "x", ["user:manage"], 3600)
        with self.assertRaises(Forbidden): self.s.create_token(p, "y", ["scan:read"], 3600)  # token lacks token:manage

    def test_expiry_revocation_rotation(self):
        t = self.s.create_token(self.ana, "a", ["scan:read"], 100)
        self.clk.t += 101
        with self.assertRaises(AuthError): self.s.verify_token(t["token"])
        t2 = self.s.create_token(self.ana, "b", ["scan:read"], 1000)
        self.s.revoke_token(self.ana, t2["id"])
        with self.assertRaises(AuthError): self.s.verify_token(t2["token"])
        t3 = self.s.create_token(self.ana, "c", ["scan:read"], 1000)
        n = self.s.rotate_token(self.ana, t3["id"], 1000)
        with self.assertRaises(AuthError): self.s.verify_token(t3["token"])
        self.s.verify_token(n["token"])

    def test_cannot_revoke_other_tenant_or_other_users_token(self):
        _, _, secb = self.login("sec_b", self.tb)
        t = self.s.create_token(self.ana, "a", ["scan:read"], 1000)
        with self.assertRaises(Forbidden): self.s.revoke_token(secb, t["id"])
        self.s.verify_token(t["token"])

    def test_bad_inputs(self):
        for scopes, ttl in (([], 10), (["scan:read"], 0), (["scan:read"], 10 ** 9)):
            with self.assertRaises(ValueError): self.s.create_token(self.ana, "z", scopes, ttl)
        with self.assertRaises(AuthError): self.s.verify_token("apx_nope")


class Tenancy(Base):
    def test_cross_tenant_read_is_indistinguishable_from_missing(self):
        _, _, a = self.login("sec_a", self.ta)
        self.assertEqual(self.s.get_scan(a, "scan-a")["id"], "scan-a")
        msgs = set()
        for sid in ("scan-b", "does-not-exist"):
            with self.assertRaises(Forbidden) as cm: self.s.get_scan(a, sid)
            msgs.add(str(cm.exception))
        self.assertEqual(len(msgs), 1)
        with self.assertRaises(Forbidden): self.s.list_findings(a, "scan-b")
        self.assertEqual([x["id"] for x in self.s.list_scans(a)], ["scan-a"])
        self.assertEqual([f["id"] for f in self.s.list_findings(a, "scan-a")], ["scan-a-f"])

    def test_both_directions(self):
        _, _, b = self.login("sec_b", self.tb)
        with self.assertRaises(Forbidden): self.s.get_scan(b, "scan-a")
        self.assertEqual([x["id"] for x in self.s.list_scans(b)], ["scan-b"])

    def test_forged_principal_tenant_is_not_enough_for_other_data(self):
        # a principal built for tenant B can never see tenant A rows, regardless of role
        forged = Principal(self.sec_b, self.tb, "security_admin")
        with self.assertRaises(Forbidden): self.s.get_scan(forged, "scan-a")

    def test_customer_viewer_limited_to_assigned_project(self):
        p2 = self.s.create_project(self.ta, "pa2"); seed_scan(self.c, p2, "scan-a2")
        self.s.create_user("cust", PW, self.ta, "customer_project_viewer", [self.pa])
        _, _, p = self.login("cust", self.ta)
        self.assertEqual([x["id"] for x in self.s.list_scans(p)], ["scan-a"])
        with self.assertRaises(Forbidden): self.s.get_scan(p, "scan-a2")
        self.assertFalse(p.can("scan:run")); self.assertFalse(p.can("report:export"))

    def test_viewer_project_must_belong_to_tenant(self):
        with self.assertRaises(ValueError):
            self.s.create_user("bad", PW, self.ta, "customer_project_viewer", [self.pb])
        with self.assertRaises(ValueError): self.s.create_user("bad2", PW, self.ta, "customer_project_viewer")

    def test_platform_admin_has_no_implicit_tenant_data_access(self):
        _, _, root = self.login("root", self.ta)
        with self.assertRaises(Forbidden): self.s.get_scan(root, "scan-a")
        self.assertTrue(root.can("tenant:manage"))

    def test_legacy_untenanted_projects_invisible(self):
        self.c.execute("INSERT INTO projects(name,created_at) VALUES ('legacy',1)")
        pid = self.c.execute("SELECT id FROM projects WHERE name='legacy'").fetchone()[0]
        seed_scan(self.c, pid, "scan-legacy")
        _, _, a = self.login("sec_a", self.ta)
        with self.assertRaises(Forbidden): self.s.get_scan(a, "scan-legacy")


class RBAC(Base):
    def test_matrix_and_server_side_checks(self):
        self.assertEqual(set(PERMISSIONS), set(ROLES))
        _, _, ana = self.login("ana_a", self.ta)
        for perm in ("user:manage", "plugin:manage", "audit:read"):
            self.assertFalse(ana.can(perm), perm)
        with self.assertRaises(Forbidden): self.s.events(ana)
        with self.assertRaises(Forbidden): self.s.change_role(ana, self.sec_a, "analyst")

    def test_role_change_audited_and_tenant_bound(self):
        _, _, sec = self.login("sec_a", self.ta)
        self.s.change_role(sec, self.ana_a, "read_only_auditor")
        ev = self.s.events(sec)
        self.assertIn("role.changed", [e["event"] for e in ev])
        with self.assertRaises(Forbidden): self.s.change_role(sec, self.sec_b, "analyst")  # other tenant's user

    def test_audit_trail_covers_auth_and_redacts(self):
        with self.assertRaises(AuthError): self.s.login("ana_a", "bad-password-123", self.ta)
        _, _, sec = self.login("sec_a", self.ta)
        names = [e["event"] for e in self.s.events(sec, 500)]
        for n in ("auth.failed", "auth.login", "user.created"): self.assertIn(n, names)
        self.s.log("test", tenant_id=self.ta, password="hunter2hunter2", note="Authorization: Bearer abcdefghijklmnop")
        dump = json.dumps(self.s.events(sec))
        self.assertNotIn("hunter2", dump); self.assertNotIn("abcdefghijklmnop", dump)

    def test_events_are_tenant_scoped(self):
        _, _, b = self.login("sec_b", self.tb)
        self.assertTrue(all(e["detail"].get("name") != "A" for e in self.s.events(b, 500)))


class Redaction(unittest.TestCase):
    def test_patterns_and_structures(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef"
        samples = ["Authorization: Bearer abc.def.ghijklmnop", f"token {jwt}", "key AKIAABCDEFGHIJKLMNOP",
                   "password=s3cretValue&x=1", "ghp_" + "a" * 30, "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"]
        for s in samples:
            out = rd.redact_text(s)
            self.assertIn(rd.MASK, out, s)
        d = rd.redact({"headers": {"Cookie": "sid=1", "Accept": "x"}, "api_key": "zzz", "nested": [{"password": "p"}], "ok": "fine"})
        self.assertEqual(d["headers"]["Cookie"], rd.MASK); self.assertEqual(d["headers"]["Accept"], "x")
        self.assertEqual(d["api_key"], rd.MASK); self.assertEqual(d["nested"][0]["password"], rd.MASK); self.assertEqual(d["ok"], "fine")
        self.assertEqual(rd.redact_headers({"Set-Cookie": "a=b", "X": "1"}), {"Set-Cookie": rd.MASK, "X": "1"})


def manifest_doc(**sp):
    d = copy.deepcopy(sh.MANIFEST); d["spec"].update(sp); return d


class Manifest(unittest.TestCase):
    def test_valid(self):
        m = mf.parse_manifest(sh.MANIFEST)
        self.assertEqual(m.id, "apex.web.security-headers")
        self.assertEqual(mf.validate_options(m, None), {"check_csp": True, "check_hsts": True, "check_cookie_flags": True})

    def test_strict_rejections(self):
        bad = [manifest_doc(extra=1), manifest_doc(capabilities=["http.read", "shell.exec"]), manifest_doc(tests=[]),
               manifest_doc(pluginType="exe"), manifest_doc(requiredMode="ROOT"),
               manifest_doc(capabilities=["http.safe_active"]),                       # active cap with PASSIVE mode
               manifest_doc(maxIntrusiveness="elevated"),
               manifest_doc(options={"x": {"type": "integer"}}),                      # no default
               manifest_doc(options={"x": {"type": "integer", "default": 5, "max": 1}}),
               manifest_doc(options={"k": {"type": "string", "secret": True, "default": "s"}}),
               manifest_doc(checksumSha256="zz")]
        for d in bad:
            with self.assertRaises(mf.ManifestError): mf.parse_manifest(d)
        d = copy.deepcopy(sh.MANIFEST); d["metadata"]["id"] = "Bad ID"
        with self.assertRaises(mf.ManifestError): mf.parse_manifest(d)
        with self.assertRaises(mf.ManifestError): mf.parse_manifest({"apiVersion": "x"})

    def test_option_validation_and_compat(self):
        m = mf.parse_manifest(sh.MANIFEST)
        with self.assertRaises(mf.ManifestError): mf.validate_options(m, {"nope": 1})
        with self.assertRaises(mf.ManifestError): mf.validate_options(m, {"check_csp": "yes"})
        self.assertEqual(mf.compatibility(m, "0.13.0")[0], False)
        self.assertTrue(mf.compatibility(m, "0.14.0")[0])

    def test_modes_mirror_core_scope_enum(self):
        tree = ast.parse((ROOT / "apex/core/scope.py").read_text())
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Mode")
        members = [(t.targets[0].id, t.value.value) for t in cls.body if isinstance(t, ast.Assign)]
        self.assertEqual([n for n, _ in sorted(members, key=lambda x: x[1])], list(mf.MODES))


class Admin:
    def __init__(self, can=True): self.user_id, self._c = 1, can
    def can(self, p): return self._c


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.events = []; self.r = PluginRegistry("0.14.0", lambda *a, **k: self.events.append((a, k)))
        self.m = mf.parse_manifest(sh.MANIFEST); self.adm = Admin()
        self.r.install_builtin(self.m, sh.Plugin())

    def test_builtin_starts_disabled_and_enable_needs_permission(self):
        self.assertEqual(self.r.describe(self.m.id)["status"], "disabled")
        with self.assertRaises(LifecycleError): self.r.enable(self.m.id, Admin(False))
        with self.assertRaises(LifecycleError): self.r.enable(self.m.id, None)
        self.r.enable(self.m.id, self.adm, {"check_csp": False})
        self.assertEqual(self.r.describe(self.m.id)["options"]["check_csp"], False)
        with self.assertRaises(mf.ManifestError): self.r.enable(self.m.id, self.adm, {"bogus": 1})
        self.r.disable(self.m.id, self.adm)
        self.assertEqual(self.r.describe(self.m.id)["status"], "disabled")
        self.assertTrue(any(e[0][0] == "plugin.enabled" for e in self.events))

    def test_duplicate_upgrade_rollback_uninstall(self):
        with self.assertRaises(LifecycleError): self.r.install_builtin(self.m, sh.Plugin())
        self.r.enable(self.m.id, self.adm)
        d = copy.deepcopy(sh.MANIFEST); d["metadata"]["version"] = "1.1.0"
        self.r.install_builtin(mf.parse_manifest(d), sh.Plugin())
        self.assertEqual(self.r.describe(self.m.id)["status"], "disabled")   # upgrade never stays enabled
        d["metadata"]["version"] = "0.9.0"
        with self.assertRaises(LifecycleError): self.r.install_builtin(mf.parse_manifest(d), sh.Plugin())
        self.r.rollback(self.m.id, self.adm)
        self.assertEqual(self.r.describe(self.m.id)["version"], "1.0.0")
        self.r.uninstall(self.m.id, self.adm)
        with self.assertRaises(LifecycleError): self.r.describe(self.m.id)

    def test_incompatible_never_enables(self):
        r = PluginRegistry("0.13.0"); r.install_builtin(self.m, sh.Plugin())
        self.assertEqual(r.describe(self.m.id)["status"], "incompatible")
        with self.assertRaises(LifecycleError): r.enable(self.m.id, self.adm)
        self.assertFalse(r.doctor()[0]["ok"])

    def test_external_always_quarantined_and_cannot_claim_builtin(self):
        d = manifest_doc(pluginType="isolated_worker"); d["metadata"]["id"] = "vendor.worker"
        m = mf.parse_manifest(d)
        self.r.install_external(m)
        self.assertEqual(self.r.describe("vendor.worker")["status"], "quarantined")
        self.assertFalse(self.r.describe("vendor.worker")["implemented"])
        for fn in (self.r.enable, self.r.release_quarantine):
            with self.assertRaises(LifecycleError): fn("vendor.worker", self.adm)
        with self.assertRaises(LifecycleError): self.r.install_external(self.m)   # claims builtin

    def test_declarative_rule_release_requires_valid_rule_and_fixtures(self):
        rule = {"id": "acme.r", "version": "1.0.0", "title": "t", "severity": "low", "confidence": "low",
                "required_mode": "PASSIVE", "intrusiveness": "none", "cwe": [], "references": [], "remediation": "fix",
                "evidence": ["pattern"], "kind": "source", "match": {"contains": "TODO"},
                "fixtures": {"positive": [{"source": "TODO x"}], "negative": [{"source": "ok"}]}}
        d = manifest_doc(pluginType="declarative_rule", capabilities=["source.read"]); d["metadata"]["id"] = "acme.rule1"
        m = mf.parse_manifest(d)
        self.r.install_declarative(m, rule)
        self.assertEqual(self.r.describe("acme.rule1")["status"], "quarantined")
        self.r.release_quarantine("acme.rule1", self.adm)
        self.r.enable("acme.rule1", self.adm)
        bad = dict(rule, match={"regex": "(a+)+$"}); d["metadata"]["id"] = "acme.rule2"
        self.r.install_declarative(mf.parse_manifest(d), bad)
        with self.assertRaises(LifecycleError): self.r.release_quarantine("acme.rule2", self.adm)

    def test_declarative_checksum_enforced(self):
        d = manifest_doc(pluginType="declarative_rule", capabilities=["source.read"], checksumSha256="0" * 64)
        d["metadata"]["id"] = "acme.rule3"
        with self.assertRaises(LifecycleError): self.r.install_declarative(mf.parse_manifest(d), {"id": "x"})


OBS = [{"url": "https://t.test/", "status": 200, "headers": {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'",
                                                            "Set-Cookie": "sid=abc123; HttpOnly"}}]


def run(coro):
    return asyncio.run(coro)


class Runner(unittest.TestCase):
    def setUp(self):
        self.r = PluginRegistry("0.14.0"); self.m = mf.parse_manifest(sh.MANIFEST)
        self.r.install_builtin(self.m, sh.Plugin()); self.adm = Admin()
        self.stopped = False

    def go(self, pid=None, mode="PASSIVE", **kw):
        return run(self.r.run(pid or self.m.id, scan_mode=mode, stop=lambda: self.stopped, scan_id="s1",
                              observed=lambda: OBS, **kw))

    def test_disabled_blocked_enabled_runs_and_findings_are_capped(self):
        self.assertEqual(self.go()["status"], "blocked")
        self.r.enable(self.m.id, self.adm)
        res = self.go()
        self.assertEqual(res["status"], "executed")
        ids = sorted(f["rule_id"] for f in res["findings"])
        self.assertEqual(ids, ["WEB-COOKIE-001", "WEB-HEADER-001", "WEB-HEADER-002"])
        for f in res["findings"]:
            self.assertIn(f["state"], ("POTENTIAL", "INFORMATIONAL"))
            self.assertEqual((f["plugin_id"], f["scan_id"], f["origin"]), (self.m.id, "s1", "plugin"))
            self.assertTrue(f["evidence"] and f["limitations"] and f["remediation"])
        self.assertGreater(res["facade_calls"], 0)

    def test_options_toggle_checks(self):
        self.r.enable(self.m.id, self.adm, {"check_csp": False, "check_hsts": False, "check_cookie_flags": False})
        self.assertEqual(self.go()["findings"], [])

    def test_emergency_stop_blocks_and_interrupts(self):
        self.r.enable(self.m.id, self.adm)
        self.stopped = True
        self.assertEqual(self.go()["reason"], "emergency stop active")

        class Slow:
            async def run(s, fac, o):
                fac.observed_responses(); self.stopped = True; fac.observed_responses()
        self.stopped = False
        d = manifest_doc(); d["metadata"]["id"] = "apex.test.slow"; m = mf.parse_manifest(d)
        self.r.install_builtin(m, Slow()); self.r.enable(m.id, self.adm)
        res = self.go(m.id)
        self.assertEqual((res["status"], res["reason"]), ("blocked", "emergency stop during execution"))

    def test_mode_ceiling_and_lab_only(self):
        d = manifest_doc(requiredMode="SAFE_ACTIVE", capabilities=["http.read", "finding.emit"]); d["metadata"]["id"] = "apex.test.active"
        m = mf.parse_manifest(d); self.r.install_builtin(m, sh.Plugin()); self.r.enable(m.id, self.adm)
        self.assertIn("requires mode", self.go(m.id, "READ_ONLY")["reason"])
        self.assertEqual(self.go(m.id, "SAFE_ACTIVE")["status"], "executed")
        d = manifest_doc(requiredMode="LAB_ONLY", capabilities=["http.read", "finding.emit"]); d["metadata"]["id"] = "apex.test.lab"
        m = mf.parse_manifest(d); self.r.install_builtin(m, sh.Plugin()); self.r.enable(m.id, self.adm)
        self.assertEqual(self.go(m.id, "AUTHENTICATED_AUDIT")["status"], "blocked")
        self.assertEqual(self.go(m.id, "LAB_ONLY")["status"], "executed")

    def test_timeout_failure_isolation_and_secret_redaction(self):
        class Hang:
            async def run(s, f, o): await asyncio.sleep(5)
        class Boom:
            async def run(s, f, o):
                f.emit_finding({"rule_id": "WEB-HEADER-001", "title": "t", "asset": "a", "evidence": [1], "detection_method": "d",
                                "confidence": "low", "limitations": "l", "remediation": "r"})
                raise RuntimeError("boom password=hunter2hunter2 Bearer abcdefghijklmnop")
        for pid, impl in (("apex.test.hang", Hang()), ("apex.test.boom", Boom())):
            d = manifest_doc(); d["metadata"]["id"] = pid; m = mf.parse_manifest(d)
            self.r.install_builtin(m, impl); self.r.enable(pid, self.adm)
        self.assertEqual(self.go("apex.test.hang", timeout=0.05)["status"], "timeout")
        res = self.go("apex.test.boom")
        self.assertEqual(res["status"], "failed"); self.assertEqual(res["findings"], [])
        self.assertNotIn("hunter2", res["reason"]); self.assertNotIn("abcdefghijklmnop", res["reason"])
        self.r.enable(self.m.id, self.adm)
        self.assertEqual(self.go()["status"], "executed")      # other plugins unaffected

    def test_plugin_cannot_confirm_or_use_ungranted_capability(self):
        f = Facade(self.m, stop=lambda: False)
        base = {"rule_id": "WEB-HEADER-001", "title": "t", "asset": "a", "evidence": [1], "detection_method": "d",
                "confidence": "high", "limitations": "l", "remediation": "r"}
        for st in ("CONFIRMED", "RESEARCH_VALIDATED", "bogus"):
            with self.assertRaises(CapabilityDenied): f.emit_finding(dict(base, state=st))
        with self.assertRaises(ValueError): f.emit_finding(dict(base, rule_id="OTHER-001"))
        with self.assertRaises(ValueError): f.emit_finding({k: v for k, v in base.items() if k != "evidence"})
        with self.assertRaises(CapabilityDenied): f.source_files()           # source.read not granted

    def test_http_get_goes_only_through_injected_scoped_callable(self):
        seen = []
        async def scoped(url): seen.append(url); return {"status": 200}
        f = Facade(self.m, stop=lambda: False, http_get=scoped)
        self.assertEqual(run(f.http_get("https://t.test/a")), {"status": 200}); self.assertEqual(seen, ["https://t.test/a"])
        g = Facade(self.m, stop=lambda: False)                                 # no client injected
        with self.assertRaises(CapabilityDenied): run(g.http_get("https://t.test/"))
        d = manifest_doc(capabilities=["finding.emit"])
        h = Facade(mf.parse_manifest(d), stop=lambda: False, http_get=scoped)
        with self.assertRaises(CapabilityDenied): run(h.http_get("https://t.test/"))

    def test_source_lint_blocks_network_and_exec(self):
        for src in ("import socket", "import requests", "from urllib.request import urlopen", "import subprocess",
                    "eval('1')", "exec('x')", "import os\nos.system('id')", "__import__('socket')", "open('/etc/passwd')"):
            self.assertTrue(lint_source(src), src)
        self.assertEqual(lint_source("import re\nx = re.compile('a')"), [])

    def test_first_party_plugin_modules_pass_lint(self):
        for p in glob.glob(str(ROOT / "apex/plugins/builtin/*.py")):
            self.assertEqual(lint_source(Path(p).read_text()), [], p)


class Migration(unittest.TestCase):
    def test_0009_applies_and_is_additive(self):
        c = db()
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for t in ("tenants", "memberships", "user_credentials", "api_tokens", "sessions", "security_events", "plugin_state", "plugin_runs"):
            self.assertIn(t, names)
        self.assertIn("tenant_id", [r[1] for r in c.execute("PRAGMA table_info(projects)")])
        self.assertIn("scan_control", names)                          # earlier migrations intact
        self.assertEqual(c.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_no_semicolons_in_comments_that_break_the_runner(self):
        for f in glob.glob(str(ROOT / "apex/migrations/*.sql")):
            for line in Path(f).read_text().splitlines():
                if line.strip().startswith("--"):
                    self.assertNotIn(";", line, f)


if __name__ == "__main__":
    unittest.main()
