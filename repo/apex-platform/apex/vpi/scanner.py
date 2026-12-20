"""VPI scan-lifecycle module.

Runs *active, approved* VPI rules against safe observation bundles supplied by
the scan, plus authorization observations already collected by the existing
``api_authz`` module. It never sends a network request, never executes a rule
that is not active, and never publishes a proposal. Findings go through the
normal ScanContext -> FindingStore -> verification gate -> checkpoint -> report
path, and the finding-to-pattern link is persisted in ``vpi_finding_links``.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from ..core.findings import Confidence, Evidence, Finding, Severity, State

VPI_TEST_ID = "VPI-CASE-001"
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


def _authz_cases(ctx) -> list[dict]:
    """Adapt identity-based authorization observations into Engine A cases."""
    out: list[dict] = []
    for i, obs in enumerate(ctx.shared.get("authorization_observations") or []):
        if not isinstance(obs, dict):
            continue
        expected = str(obs.get("expected") or "").lower()
        status = obs.get("status")
        if expected != "deny" or not isinstance(status, int) or not (200 <= status < 300):
            continue
        out.append({
            "id": f"scan-authz-{i + 1}",
            "kind": "authz.permission_matrix",
            "target": ctx.target,
            "source": str(obs.get("resource") or ctx.target)[:300],
            "data": {
                "pattern": "authz.permission_matrix",
                "source": str(obs.get("resource") or ctx.target),
                "policy": {"expected": "deny"},
                "identity": {"id": obs.get("identity"), "role": obs.get("role")},
                "observations": [{"identity": obs.get("identity"), "role": obs.get("role"), "expected": "deny",
                                  "status": status, "action": obs.get("check") or obs.get("resource") or "authorized action",
                                  "method": obs.get("method") or "GET"}],
            },
        })
    return out


def _clean_cases(raw: Any) -> tuple[list[dict], list[str]]:
    cases: list[dict] = []
    errors: list[str] = []
    if raw is None:
        return cases, errors
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return [], ["vpi_cases is not valid JSON"]
    if isinstance(raw, dict) and isinstance(raw.get("cases"), list):
        raw = raw["cases"]
    if not isinstance(raw, list):
        return [], ["vpi_cases must be a list of observation bundles"]
    for i, c in enumerate(raw[:500]):
        if isinstance(c, dict):
            cases.append(c)
        else:
            errors.append(f"case #{i + 1} is not an object and was skipped")
    if len(raw) > 500:
        errors.append("only the first 500 VPI cases were kept (resource budget)")
    return cases, errors


def _findings_for(ctx, tenant: str, cases: list[dict]) -> dict:
    from . import pipeline, store
    started = time.perf_counter()
    if ctx.engine is not None:
        store.ensure_builtin_rules(ctx.engine, tenant)
        result = pipeline.run_active_rules(ctx.engine, tenant, cases, scan_id=ctx.scan_id, target=ctx.target)
    else:
        # No database (rare unit-test context): evaluate built-in rules in memory.
        from .rules import builtin_rules
        from .engines import evaluate_case
        matches = []
        rules = [{"rule": r, "version": r["version"]} for r in builtin_rules()]
        for case in cases:
            pattern = case.get("kind") or (case.get("data") or {}).get("pattern")
            for rv in rules:
                if rv["rule"].get("pattern") != pattern:
                    continue
                res = evaluate_case(rv["rule"], case)
                if res.get("matched"):
                    matches.append({"rule": rv["rule"], "rule_version": rv["version"], "pattern_id": store.pattern_for_pattern(pattern),
                                    "case_id": str(case.get("id") or case.get("case_id") or "case"), "target": ctx.target,
                                    "source": str(case.get("source") or ""), "reason": res.get("reason", ""),
                                    "evidence": res.get("evidence") or [], "facts": res.get("facts") or {}, "duration_ms": 0})
        result = {"matches": matches, "cases_total": len(cases), "evaluations": len(matches), "rules_active": len(rules),
                  "duration_ms": round((time.perf_counter() - started) * 1000, 3), "errors": []}
    emitted = 0
    for m in result.get("matches") or []:
        rule = m["rule"]
        ev: list[Evidence] = []
        for item in (m.get("evidence") or [])[:6]:
            ev.append(Evidence(kind="vpi_observation", summary=str(item.get("summary") or "VPI observation"),
                               detail=str(item.get("detail") or m.get("reason") or ""), source=str(item.get("source") or m.get("source") or m.get("target") or ctx.target),
                               independent_key=str(item.get("key") or item.get("summary") or "vpi")))
        if not ev:
            ev.append(Evidence(kind="vpi_observation", summary=f"{rule['rule_id']} observation", detail=m.get("reason") or "",
                               source=m.get("source") or m.get("target") or ctx.target, independent_key=f"vpi:{rule['rule_id']}:{m.get('case_id')}"))
        finding = Finding(
            rule_id=rule["rule_id"],
            title=f"{rule['name']} (VPI pattern observation)",
            asset=ctx.target,
            component=f"{rule['rule_id']}@{m.get('rule_version')}:{m.get('case_id')}",
            category=f"vpi-{rule.get('category', 'pattern')}",
            cwe=list(rule.get("cwe") or []),
            cve=[],
            observation=(f"{m.get('reason')}. Rule version {m.get('rule_version')}. Pattern {rule.get('pattern')}. "
                         "The rule evaluated a safe observation bundle; a matching finding is a potential issue and needs analyst review."),
            test_conditions=f"Engine {rule.get('engine')} / {rule.get('detector')} on a bounded observation bundle",
            evidence=ev,
            state=State.POTENTIAL,
            confidence=Confidence.MEDIUM,
            severity=_SEV.get(str(rule.get("severity") or "medium").lower(), Severity.MEDIUM),
            remediation=str(rule.get("remediation") or ""),
            references=[str(x) for x in (rule.get("source_refs") or [])][:10],
            limitations="VPI rules evaluate supplied observations. A finding is not confirmed without analyst review of the observation context.",
            domain="vpi",
            tags=["vpi", f"engine-{rule.get('engine', '').lower()}", rule.get("pattern", ""), "safe-observation"],
            verification_method="Deterministic rule evaluation on a bounded observation bundle; no exploit or network request by the rule.",
        )
        try:
            stored = ctx.report(finding)
        except Exception as exc:  # never fail the whole scan because one rule finding failed
            result.setdefault("errors", []).append(f"{rule['rule_id']} finding failed: {type(exc).__name__}: {exc}")
            continue
        emitted += 1
        if ctx.engine is not None:
            sha = hashlib.sha256("|".join(e.sha256 for e in stored.evidence).encode()).hexdigest()
            try:
                store.link_finding(ctx.engine, tenant, ctx.scan_id, stored.id, rule["rule_id"], str(m.get("rule_version") or rule.get("version") or ""),
                                   m.get("pattern_id"), sha)
            except Exception as exc:
                result.setdefault("errors", []).append(f"link persistence failed for {rule['rule_id']}: {type(exc).__name__}: {exc}")
    result["findings"] = emitted
    return result


async def run(ctx) -> None:
    options = ctx.options or {}
    tenant = str(options.get("tenant_id") or "default")[:64]
    raw_cases = []
    for source in (options.get("vpi_cases"), ctx.shared.get("vpi_cases")):
        if source:
            parsed, errors = _clean_cases(source)
            raw_cases.extend(parsed)
            if errors:
                ctx.shared.setdefault("vpi_case_errors", []).extend(errors)
    raw_cases.extend(_authz_cases(ctx))
    # Never let a scan run more than the bounded case set.
    cases = raw_cases[:500]
    if not cases:
        ctx.mark(VPI_TEST_ID, "skipped", "no VPI observation bundle was supplied; use options.vpi_cases or run the api_authz module")
        ctx.shared["vpi"] = {"status": "skipped", "cases": 0, "findings": 0, "tenant_id": tenant,
                             "note": "VPI rules are active in the database but were not evaluated because this scan supplied no safe observation bundle."}
        return
    if not ctx.test_allowed(VPI_TEST_ID):
        return
    started = time.monotonic()
    result = _findings_for(ctx, tenant, cases)
    result.update({"status": "executed", "tenant_id": tenant, "duration_ms": round((time.monotonic() - started) * 1000, 3)})
    ctx.shared["vpi"] = result
    ctx.mark(VPI_TEST_ID, "executed", f"evaluated {result.get('evaluations', 0)} rule/case pair(s); {result.get('findings', 0)} finding(s)",
             result.get("findings", 0))
