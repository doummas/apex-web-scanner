import asyncio
import json

import pytest

from apex import scanner
from apex.core.budget import ResourceBudget
from apex.core.scope import Scope, OutOfScope, AuthorizationProfile
from apex.db import make_engine
from apex.web.identity import (
    IdentityConfig, IdentityManager, extract_login_form, find_csrf_field,
    has_password_form,
)
from conftest import lab_scope


def scope(**kw):
    base = dict(allow_cidrs=["127.0.0.0/8"], mode=3,
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def login_cfg(srv, name, username, password, *, expect="Signed in as "):
    return dict(
        login={"url": srv.url + "/login", "username": username, "password": password,
               "auth_check_url": srv.url + "/account", "expect_text": expect + username},
        role="user",
    )


def test_extract_login_form_and_csrf_detection():
    html = ("<html><form action='/login' method='post'>"
            "<input type='hidden' name='csrf_token' value='abc123'>"
            "<input name='username'><input name='password' type='password'>"
            "<button>Sign in</button></form></html>")
    action, hidden = extract_login_form(html, "http://127.0.0.1/login")
    assert action == "http://127.0.0.1/login"
    assert hidden == {"csrf_token": "abc123"}
    assert find_csrf_field(hidden) == "csrf_token"
    assert has_password_form(html) is True
    assert extract_login_form("<html>no form</html>", "http://x/") is None


def test_two_identities_have_isolated_cookies_and_auth_state(servers):
    srv = servers["clean"]
    sc = scope()
    budget = ResourceBudget(200)

    async def go():
        mgr = IdentityManager(sc, budget=budget)
        alice = mgr.create("alice")
        bob = mgr.create("bob")
        ok_a, reason_a = await alice.login(IdentityConfig.from_options("alice", login_cfg(srv, "alice", "alice", "pw-alice")), "alice", "pw-alice")
        ok_b, reason_b = await bob.login(IdentityConfig.from_options("bob", login_cfg(srv, "bob", "bob", "pw-bob")), "bob", "pw-bob")
        assert ok_a and ok_b, (reason_a, reason_b)
        wa = await alice.get(srv.url + "/whoami")
        wb = await bob.get(srv.url + "/whoami")
        assert wa.text == "user:alice" and wb.text == "user:bob"
        # The two sessions use separate client objects and separate cookie jars.
        assert alice.client is not bob.client
        assert alice.client.budget is bob.client.budget          # shared accounting
        assert budget.total > 0
        await mgr.close()
        return alice, bob

    alice, bob = asyncio.run(go())
    assert alice._password is None and bob._password is None
    assert alice.authenticated and bob.authenticated


def test_wrong_password_on_200_response_is_not_authenticated(servers):
    srv = servers["clean"]
    sess = IdentityManager(scope()).create("alice")
    cfg = IdentityConfig.from_options("alice", login_cfg(srv, "alice", "alice", "wrong-password"))

    async def go():
        ok, reason = await sess.login(cfg, "alice", "wrong-password")
        await sess.close()
        return ok, reason

    ok, reason = asyncio.run(go())
    assert ok is False
    assert "failure" in reason.lower() or "login" in reason.lower()
    assert sess.authenticated is False


def test_login_requires_configured_positive_marker(servers):
    srv = servers["clean"]
    sess = IdentityManager(scope()).create("alice")
    cfg = IdentityConfig.from_options("alice", login_cfg(srv, "alice", "alice", "pw-alice", expect="THIS TEXT IS ABSENT"))

    async def go():
        ok, reason = await sess.login(cfg, "alice", "pw-alice")
        await sess.close()
        return ok, reason

    ok, reason = asyncio.run(go())
    assert ok is False and "expect_text" in reason


def test_history_never_stores_secrets_or_bodies(servers):
    srv = servers["clean"]
    sess = IdentityManager(scope()).create("alice")
    cfg = IdentityConfig.from_options("alice", login_cfg(srv, "alice", "alice", "pw-alice"))
    budget = ResourceBudget(50)
    sess.client.budget = budget

    async def go():
        ok, _ = await sess.login(cfg, "alice", "pw-alice")
        assert ok
        assert sess.scrub("x pw-alice y") == "x [REDACTED] y"
        await sess.get(srv.url + "/account")
        await sess.close()

    asyncio.run(go())
    blob = json.dumps(sess.history)
    assert "pw-alice" not in blob
    assert "sessionid" not in blob and "csrf" not in blob
    for row in sess.history:
        assert "headers" not in row and "body" not in row and "cookie" not in row
    assert sess.scrub("pw-alice") == "pw-alice"     # secrets cleared on close


def test_expired_session_is_detected_and_reauth_only_for_safe_methods(servers):
    srv = servers["clean"]
    sess = IdentityManager(scope()).create("alice")
    cfg = IdentityConfig.from_options("alice", login_cfg(srv, "alice", "alice", "pw-alice"))

    async def go():
        ok, _ = await sess.login(cfg, "alice", "pw-alice")
        assert ok
        # Simulate server-side session expiry by dropping the session cookie.
        sess.client._client.cookies.clear()
        r = await sess.get(srv.url + "/account")
        assert r.status == 200 and "Signed in as alice" in r.text
        assert sess.expiry_count == 1 and sess.reauth_count == 1
        assert sess.expired is False and sess.authenticated is True
        # A state-changing request is never replayed automatically.
        sess.client._client.cookies.clear()
        r2 = await sess.request("POST", srv.url + "/account", content="x=1")
        assert r2.status == 302 and sess.reauth_count == 1
        assert sess.expiry_count == 2 and sess.expired is True
        await sess.close()
        return r, r2

    asyncio.run(go())


def test_identity_session_respects_scope(servers):
    sess = IdentityManager(scope(allow_cidrs=["127.0.0.0/8"])).create("a")
    with pytest.raises(OutOfScope):
        asyncio.run(sess.get("http://10.255.255.1/"))


def scan_with_login(srv, **opts):
    return asyncio.run(scanner.run_scan(srv.url, lab_scope(), "active", opts,
                                        engine=make_engine("sqlite://")))


def test_authenticated_bola_scan_uses_isolated_identities(servers):
    srv = servers["vuln"]
    identities = {
        "alice": login_cfg(srv, "alice", "alice", "pw-alice"),
        "bob": login_cfg(srv, "bob", "bob", "pw-bob"),
    }
    opts = {"identities": identities, "offline": True,
            "bola_objects": [{"url": "/api/v1/orders/100", "owner": "alice", "control": "/api/v1/orders/999"}]}
    r = scan_with_login(srv, **opts)
    fs = [f for f in r["findings"] if f["rule_id"] == "API-BOLA-001"]
    assert len(fs) == 1, [t for t in r["test_runs"] if t["test_id"] == "API-BOLA-001"]
    assert fs[0]["state"] == "CONFIRMED"
    # Secrets must not be persisted in scan config, findings or state.
    blob = json.dumps(r["config"]) + json.dumps(r["findings"]) + json.dumps(r.get("state") or {})
    assert "pw-alice" not in blob and "pw-bob" not in blob


def test_authenticated_bola_clean_lab_is_quiet(servers):
    srv = servers["clean"]
    identities = {
        "alice": login_cfg(srv, "alice", "alice", "pw-alice"),
        "bob": login_cfg(srv, "bob", "bob", "pw-bob"),
    }
    opts = {"identities": identities, "offline": True,
            "bola_objects": [{"url": "/api/v1/orders/100", "owner": "alice", "control": "/api/v1/orders/999"}]}
    r = scan_with_login(srv, **opts)
    assert not [f for f in r["findings"] if f["rule_id"] == "API-BOLA-001"]
    runs = {t["test_id"]: t for t in r["test_runs"]}
    assert runs["API-BOLA-001"]["status"] == "executed"


def test_failed_login_is_not_reported_as_negative(servers):
    srv = servers["clean"]
    identities = {
        "alice": login_cfg(srv, "alice", "alice", "bad-password"),
        "bob": login_cfg(srv, "bob", "bob", "pw-bob"),
    }
    opts = {"identities": identities, "offline": True,
            "bola_objects": [{"url": "/api/v1/orders/100", "owner": "alice", "control": "/api/v1/orders/999"}]}
    r = scan_with_login(srv, **opts)
    runs = {t["test_id"]: t for t in r["test_runs"]}
    run = runs["API-BOLA-001"]
    assert run["status"] == "inconclusive" and run["outcome"] == "INCONCLUSIVE", run
    assert not [f for f in r["findings"] if f["rule_id"] == "API-BOLA-001"]
