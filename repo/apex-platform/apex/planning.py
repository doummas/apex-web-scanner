"""Context-aware test planning metadata.

The planner evaluates the registered tests against the application inventory
that was actually recorded.  It produces a transparent rationale for each
test and identifies tests that require operator input or asset types that were
not observed.

For profiles that crawl, the observed inventory is also enforced at test
dispatch: a rule whose required asset type was not observed is skipped with an
explicit reason instead of being silently executed.  Discovery rules (API
document/schema and WordPress detection) are exempt because they create the
asset type they use.  Operator exclusions and scope/mode checks remain
authoritative.
"""
from __future__ import annotations

from collections import Counter

from .core.context import ScanContext
from .core.registry import REGISTRY


def _observed_types(app: dict) -> set[str]:
    types = {"webapp"}
    if app.get("pages"):
        types.add("page")
    if app.get("forms"):
        types.add("form")
    if app.get("endpoints"):
        types.add("endpoint")
    if app.get("api_documents") or any("api" in (e.get("sources") or []) for e in app.get("endpoints", [])):
        types.add("api")
    if app.get("technologies"):
        types.add("technology")
    if any(t.get("component_type") in ("plugin",) for t in app.get("technologies", [])):
        types.add("plugin")
    if any(t.get("component_type") in ("theme",) for t in app.get("technologies", [])):
        types.add("theme")
    if any(t.get("component_type") in ("core",) for t in app.get("technologies", [])):
        types.add("cms")
    if any(t.get("component_type") == "source_file" for t in app.get("technologies", [])):
        types.add("source_file")
    return types


def _live_types(ctx: ScanContext) -> set[str]:
    """Observed asset types available at test-dispatch time.

    This is built only from records already persisted in the scan context.  It
    never predicts assets or treats a module's intent as an observation.
    """
    types = {"webapp"} if ctx.shared.get("pages") or ctx.shared.get("crawl") else set()
    if ctx.shared.get("pages"):
        types.add("page")
    if any((p.get("form_details") or []) for p in (ctx.shared.get("pages") or {}).values()):
        types.add("form")
    if ctx.shared.get("endpoints"):
        types.add("endpoint")
    if ctx.shared.get("api_documents") or any(
            "api" in (e.get("sources") or []) or e.get("kind") == "api"
            for e in (ctx.shared.get("endpoints") or [])):
        types.add("api")
    if ctx.shared.get("scripts") or ctx.shared.get("js_endpoints"):
        types.add("script")
    if ctx.shared.get("tech"):
        types.add("technology")
    if ctx.shared.get("dns"):
        types.update({"domain", "subdomain"})
    if ctx.shared.get("open_ports"):
        types.update({"ip", "service"})
    for a in getattr(ctx.graph, "assets", {}).values():
        at = getattr(a, "asset_type", "")
        if at in ("cms", "plugin", "theme", "source_file"):
            types.add(at)
    if ctx.options.get("source_paths"):
        types.add("source_file")
    return types


# These tests intentionally establish the asset category they then assess.
# Suppressing them before discovery would make the inventory permanently blind
# to that category.
DISCOVERY_RULES = {"API-DOC-001", "API-GQL-001", "WP-DET-001", "WP-REST-001"}

# These tests assess operator-supplied targets rather than assets discovered in
# the application inventory.  When the operator supplies those targets, lack of
# a matching crawled asset is not a reason to skip the assessment.
OPERATOR_CONTEXT_RULES = {"NET-SEG-001": "expected_blocked"}


def enforcement_decision(ctx: ScanContext, test_id: str) -> tuple[bool, str]:
    """Return (allowed, reason) for inventory-aware dispatch.

    Enforcement is enabled only after a crawl has established an inventory.
    Non-crawl profiles retain their existing profile/module gating.
    """
    if not ctx.shared.get("plan_enforcement"):
        return True, ""
    t = REGISTRY.tests.get(test_id)
    if not t or test_id in DISCOVERY_RULES:
        return True, ""
    if t.id in set(ctx.options.get("exclude_tests") or []):
        return False, "excluded by options.exclude_tests"
    if not ctx.scope.allows(t.mode):
        return False, f"requires mode {t.mode.name}; scope mode is {ctx.scope.mode.name}"
    if t.asset_types:
        option = OPERATOR_CONTEXT_RULES.get(test_id)
        if option and ctx.options.get(option):
            return True, f"operator supplied options.{option}; inventory asset type not required"
        observed = _live_types(ctx)
        if not (set(t.asset_types) & observed):
            return False, ("required asset type(s) not observed: " + ", ".join(t.asset_types) +
                           f"; observed: {', '.join(sorted(observed)) or 'none'}")
    return True, ""


def _cost(t) -> str:
    m = t.mode.name
    return {"PASSIVE": "none", "READ_ONLY": "low", "SAFE_ACTIVE": "medium",
            "AUTHENTICATED_AUDIT": "elevated", "LAB_ONLY": "laboratory-only"}.get(m, "unknown")


def build(ctx: ScanContext, app: dict) -> dict:
    observed = _observed_types(app)
    identities = ctx.options.get("identities") or {}
    artifacts = ctx.options.get("artifacts") or {}
    excludes = set(ctx.options.get("exclude_tests") or [])
    rules = []
    counts = Counter()
    for t in sorted(REGISTRY.tests.values(), key=lambda x: (x.domain, x.id)):
        reasons = []
        decision = "selected"
        selected = True
        if not t.implemented:
            decision, selected = "unavailable", False
            reasons.append("No implementation is registered; the test remains a coverage gap.")
        elif not ctx.scope.allows(t.mode):
            decision, selected = "blocked_by_scope", False
            reasons.append(f"Requires mode {t.mode.name}; scan scope is {ctx.scope.mode.name}.")
        elif t.id in excludes:
            decision, selected = "excluded_by_operator", False
            reasons.append("Excluded by options.exclude_tests.")
        elif t.asset_types and not (set(t.asset_types) & observed):
            decision, selected = "context_not_observed", False
            reasons.append("Required asset type(s) not present in the recorded inventory: " + ", ".join(t.asset_types) + ".")
        if t.preconditions and ("identity" in t.preconditions.lower() or "artifact" in t.preconditions.lower()):
            have_ids = bool(identities)
            have_art = bool(artifacts)
            if not (have_ids or have_art):
                reasons.append("Requires operator-supplied identities or artifacts, which were not provided.")
                if selected:
                    decision = "needs_operator_input"
        if selected:
            if t.asset_types:
                reasons.append("Applicable asset type observed: " + ", ".join(sorted(set(t.asset_types) & observed)) + ".")
            else:
                reasons.append("No specific asset precondition; applicability follows profile/module selection.")
            if t.lab_only:
                reasons.append("Lab-only test; scope controls still apply.")
            if t.manual_review:
                reasons.append("Results require manual review.")
        counts[decision] += 1
        rules.append({
            "id": t.id, "name": t.name, "domain": t.domain, "category": t.category,
            "mode": t.mode.name, "asset_types": t.asset_types, "preconditions": t.preconditions,
            "required_permissions": t.required_permissions,
            "estimated_cost": _cost(t), "selected": selected, "decision": decision,
            "reasons": reasons, "lab_only": t.lab_only, "manual_review": t.manual_review,
            "implemented": t.implemented,
        })
    return {
        "schema": "apex-plan/1",
        "generated_at": app.get("generated_at"),
        "inventory_basis": {
            "observed_asset_types": sorted(observed),
            "pages": len(app.get("pages") or []), "forms": len(app.get("forms") or []),
            "endpoints": len(app.get("endpoints") or []), "technologies": len(app.get("technologies") or []),
            "api_documents": len(app.get("api_documents") or []),
        },
        "summary": {"registered": len(rules), "selected": sum(1 for r in rules if r["selected"]),
                    "decisions": dict(counts)},
        "rules": rules,
        "execution_note": ("This plan explains applicability from recorded inventory. For crawl profiles, "
                           "required asset types are enforced at test dispatch; rules whose context was not "
                           "observed are skipped with the reason recorded in test runs. Discovery rules for "
                           "API documents and WordPress detection are exempt so they can establish their own "
                           "asset category. Scope and operator exclusions remain authoritative."),
        "enforcement": {"inventory_aware_dispatch": bool(ctx.shared.get("plan_enforcement")),
                        "discovery_exemptions": sorted(DISCOVERY_RULES)},
        "safety_note": ("Selection does not expand scope. Every active test still passes through scope, "
                        "request-budget and mode enforcement."),
    }
