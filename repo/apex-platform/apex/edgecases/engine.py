"""Active edge-case research probes for Module 25.

The probes are deliberately narrow, non-destructive and evidence-first.  Each
one names the property it checks, the exact synthetic requests it makes, and the
observation that would violate the property.  They only run in LAB_ONLY scope
against a loopback target; nothing here attempts exploitation, data extraction,
persistence or denial of service.

The cache probe is recorded as an anomaly, not a vulnerability: a stale response
is a correctness observation until a security impact is independently shown.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from urllib.parse import urlsplit

from ..core.findings import Confidence, Evidence, Finding, Severity, State


def _loopback(target: str) -> bool:
    host = urlsplit(target).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _evidence(url: str, summary: str, detail: str, key: str) -> Evidence:
    return Evidence(kind="http_exchange", summary=summary, detail=detail, source=url,
                    independent_key=key)


def _short(resp, limit: int = 400) -> str:
    return f"HTTP {resp.status} {resp.content_type}; body[:{limit}]={resp.text[:limit]}"


def _finding(ctx, rule: str, title: str, asset: str, component: str, observation: str,
             evidence: list[Evidence], state: State, severity: Severity,
             confidence: Confidence, tags: list[str], method: str,
             limitations: str = "") -> None:
    ctx.report(Finding(
        rule_id=rule, title=title, asset=asset, component=component,
        category="EDGE_CASE_RESEARCH", observation=observation, evidence=evidence,
        state=state, severity=severity, confidence=confidence, tags=tags,
        verification_method=method, limitations=limitations,
    ))


async def run(ctx) -> None:
    """Run the implemented Module 25 probe subset.

    Coverage is intentionally explicit.  Areas without a validated probe are
    reported as not implemented rather than being claimed as covered.
    """
    started = time.monotonic()
    planned = {
        "25.1_state_machine": "EDGE-STATE-001",
        "25.2_temporal_concurrency": "EDGE-RACE-001",
        "25.4_cache_state": "EDGE-CACHE-001",
        "25.6_parser_protocol": "EDGE-PARSE-001",
        "25.11_fail_open_error_paths": "EDGE-AUTHZ-001",
    }
    unimplemented = {
        "25.3_distributed_event_consistency", "25.5_encoding_canonicalization",
        "25.7_authorization_consistency", "25.8_multi_tenant_isolation",
        "25.9_business_logic_invariants", "25.10_cross_component",
        "25.12_resource_lifecycle", "25.13_configuration", "25.14_third_party",
        "25.15_metamorphic_property_based", "25.16_rare_bug_hypotheses",
        "25.17_unknown_unknown_research", "25.18_corpus_knowledge_base",
        "25.19_unified_reporting", "25.20_labs_metrics",
    }
    summary = {
        "module": "25",
        "implemented_probes": planned,
        "not_implemented_areas": sorted(unimplemented),
        "started_at": started,
        "target": ctx.target,
        "note": ("Only the listed probes are implemented and validated. No complete "
                 "coverage of unknown vulnerabilities is claimed."),
    }
    ctx.shared["edge_research"] = summary

    if ctx.scope.mode.name != "LAB_ONLY" or not _loopback(ctx.target):
        ctx.mark("EDGE-RESEARCH-001", "SKIPPED",
                 "edge-case active probes require LAB_ONLY scope and a loopback target")
        summary["status"] = "skipped_scope"
        summary["findings"] = 0
        return
    if ctx.client is None:
        ctx.mark("EDGE-RESEARCH-001", "SKIPPED", "no HTTP client in this scan")
        summary["status"] = "skipped_no_client"
        summary["findings"] = 0
        return

    base = ctx.target.rstrip("/")
    found = 0
    anomalies = 0
    # Reset the synthetic lab when the fixture exposes it; absence is harmless.
    try:
        await ctx.client.request("POST", base + "/reset", content=b"{}",
                                 headers={"Content-Type": "application/json"})
    except Exception:
        pass

    # 25.1 documented property: a single-use coupon must not be redeemable twice.
    try:
        r1 = await ctx.client.request("POST", base + "/coupon/redeem", content=b"{}",
                                      headers={"Content-Type": "application/json"})
        r2 = await ctx.client.request("POST", base + "/coupon/redeem", content=b"{}",
                                      headers={"Content-Type": "application/json"})
        if r1.status == 200 and r2.status == 200:
            try:
                count = int(json.loads(r2.text).get("redemption_count", 0))
            except Exception:
                count = 0
            if count >= 2:
                found += 1
                _finding(
                    ctx, "EDGE-STATE-001", "Single-use state transition accepted a second redemption",
                    base + "/coupon/redeem", "coupon redemption",
                    ("Documented property: a coupon may transition from unused to redeemed exactly once. "
                     "Two sequential synthetic redemptions both returned 200 and the second response "
                     f"reported redemption_count={count}."),
                    [_evidence(base + "/coupon/redeem", "first synthetic redemption",
                               _short(r1), "EDGE-STATE-001:redeem:1"),
                     _evidence(base + "/coupon/redeem", "second synthetic redemption",
                               _short(r2), "EDGE-STATE-001:redeem:2")],
                    State.CONFIRMED, Severity.MEDIUM, Confidence.HIGH,
                    ["state-machine", "single-use", "synthetic-data"],
                    "Two sequential active requests against a loopback lab; both succeeded.")
    except Exception as exc:
        ctx.mark("EDGE-STATE-001", "ERROR", f"coupon probe failed: {type(exc).__name__}")
        summary.setdefault("errors", []).append({"probe": "EDGE-STATE-001", "error": type(exc).__name__})

    # 25.11 documented property: an invalid credential must not yield an authenticated area.
    try:
        r = await ctx.client.get(base + "/admin", headers={"Authorization": "Bearer invalid-synthetic"})
        if r.status == 200:
            found += 1
            _finding(
                ctx, "EDGE-AUTHZ-001", "Invalid credential reached an authenticated area (fail-open)",
                base + "/admin", "admin authorization",
                ("Documented property: a request carrying an invalid bearer credential must be denied. "
                 "A synthetic invalid bearer credential returned HTTP 200 from the admin area."),
                [_evidence(base + "/admin", "invalid credential response", _short(r),
                           "EDGE-AUTHZ-001:admin")],
                State.CONFIRMED, Severity.HIGH, Confidence.HIGH,
                ["fail-open", "authorization", "synthetic-data"],
                "Single active request with a synthetic invalid credential against a loopback lab.")
    except Exception as exc:
        ctx.mark("EDGE-AUTHZ-001", "ERROR", f"fail-open probe failed: {type(exc).__name__}")
        summary.setdefault("errors", []).append({"probe": "EDGE-AUTHZ-001", "error": type(exc).__name__})

    # 25.6 documented property: an unprivileged identity must not obtain an admin role
    # merely by adding a query parameter.
    try:
        r = await ctx.client.get(base + "/role?role=admin",
                                 headers={"Authorization": "Bearer synthetic-user"})
        role = ""
        if r.status == 200:
            try:
                role = str(json.loads(r.text).get("role", ""))
            except Exception:
                role = ""
        if role == "admin":
            found += 1
            _finding(
                ctx, "EDGE-PARSE-001", "Conflicting parser inputs elevated a synthetic user role",
                base + "/role?role=admin", "role selection",
                ("Documented property: role selection for an authenticated synthetic user must come "
                 "from the authenticated identity, not a query parameter. Adding role=admin changed "
                 "the effective role to admin."),
                [_evidence(base + "/role?role=admin", "role response for synthetic user", _short(r),
                           "EDGE-PARSE-001:role")],
                State.CONFIRMED, Severity.HIGH, Confidence.HIGH,
                ["parser-precedence", "authorization", "synthetic-data"],
                "Single active request against a loopback lab; no real identity was used.")
    except Exception as exc:
        ctx.mark("EDGE-PARSE-001", "ERROR", f"role parser probe failed: {type(exc).__name__}")
        summary.setdefault("errors", []).append({"probe": "EDGE-PARSE-001", "error": type(exc).__name__})

    # 25.2 documented property: concurrent withdrawals must not exceed the synthetic balance.
    try:
        fresh = await ctx.client.request("POST", base + "/reset", content=b"{}",
                                         headers={"Content-Type": "application/json"})
        _ = fresh
        payload = b'{"amount": 80}'
        results = await asyncio.gather(*[
            ctx.client.request("POST", base + "/balance/withdraw", content=payload,
                               headers={"Content-Type": "application/json"})
            for _ in range(4)
        ], return_exceptions=True)
        ok = [r for r in results if not isinstance(r, Exception) and r.status == 200]
        if len(ok) > 1:
            found += 1
            _finding(
                ctx, "EDGE-RACE-001", "Concurrent withdrawals exceeded the synthetic balance",
                base + "/balance/withdraw", "withdrawal check/use",
                ("Documented property: total successful withdrawals must not exceed the starting "
                 f"synthetic balance of 100. Four concurrent withdrawals of 80 produced {len(ok)} "
                 "successful responses."),
                [_evidence(base + "/balance/withdraw", f"concurrent withdrawal {i + 1}",
                           _short(r), f"EDGE-RACE-001:withdraw:{i + 1}")
                 for i, r in enumerate(ok)],
                State.CONFIRMED, Severity.MEDIUM, Confidence.HIGH,
                ["race-condition", "check-use", "synthetic-data"],
                "Four concurrent active requests against a loopback lab with synthetic balance data.",
                "The demonstrated impact is on synthetic lab state; real-world impact requires a "
                "separate authorized assessment.")
    except Exception as exc:
        ctx.mark("EDGE-RACE-001", "ERROR", f"concurrency probe failed: {type(exc).__name__}")
        summary.setdefault("errors", []).append({"probe": "EDGE-RACE-001", "error": type(exc).__name__})

    # 25.4: cache key consistency. A stale cross-tenant banner is recorded as an
    # anomaly only; no security impact is claimed from this observation.
    try:
        a = await ctx.client.get(base + "/cache/banner?tenant=a")
        b = await ctx.client.get(base + "/cache/banner?tenant=b")
        try:
            banner_b = str(json.loads(b.text).get("banner", ""))
        except Exception:
            banner_b = ""
        if b.status == 200 and "banner-for-a" in banner_b:
            anomalies += 1
            _finding(
                ctx, "EDGE-CACHE-001", "Cache key omitted a varying tenant parameter (correctness anomaly)",
                base + "/cache/banner", "response cache",
                ("Documented property: a cached response must not be served for a different tenant "
                 "key. The tenant=b request returned the banner previously generated for tenant=a. "
                 "This is recorded as a correctness anomaly; no security impact has been established."),
                [_evidence(base + "/cache/banner?tenant=a", "first tenant response", _short(a),
                           "EDGE-CACHE-001:a"),
                 _evidence(base + "/cache/banner?tenant=b", "second tenant response", _short(b),
                           "EDGE-CACHE-001:b")],
                State.INFORMATIONAL, Severity.INFO, Confidence.MEDIUM,
                ["cache-key", "anomaly", "not-a-vulnerability"],
                "Two sequential synthetic requests against a loopback lab.",
                "Only a stale banner was observed. Cross-tenant private data was not requested or read.")
    except Exception as exc:
        ctx.mark("EDGE-CACHE-001", "ERROR", f"cache probe failed: {type(exc).__name__}")
        summary.setdefault("errors", []).append({"probe": "EDGE-CACHE-001", "error": type(exc).__name__})

    elapsed = time.monotonic() - started
    summary.update({"status": "completed", "findings": found, "anomalies": anomalies,
                    "elapsed_seconds": round(elapsed, 3)})
    ctx.mark("EDGE-RESEARCH-001", "PASS",
             f"{found} confirmed property violation(s), {anomalies} anomaly observation(s)")
