"""Lab ground-truth evaluation.

Ground truth is hand-labelled from the design of each lab fixture (what weakness was deliberately built in),
NOT derived from tool output. Per (target, rule) we record whether the rule SHOULD fire. Metrics are rule-level
presence metrics (TP/FP/FN/TN per target-rule pair), which is coarse: they do not measure per-instance accuracy
and say nothing about real-world precision/recall. They exist to catch regressions and to back the claim that
each evaluated rule has at least one positive and one negative lab case.
"""
from __future__ import annotations
import asyncio
from pathlib import Path
from . import catalogue
from .core.registry import REGISTRY
from .core.scope import Scope, AuthorizationProfile, Mode

FIX = Path(__file__).parent / "lab" / "fixtures"

WEB_VULN = {"API-DOC-001", "API-GQL-001", "WEB-COOKIE-001", "WEB-CORS-001", "WEB-EXPOSE-001", "WEB-HDR-001", "WEB-INFO-001", "WEB-JS-001", "WEB-JS-002",
            "WEB-JS-003", "WEB-METH-001", "WEB-REDIR-001", "WEB-SQLI-001", "WEB-XSS-001"}
WEB_RULES = WEB_VULN | {"WEB-HTTPS-001"}
WP_RULES = {"WP-DET-001", "WP-CORE-001", "WP-PLG-001", "WP-CFG-001", "WP-CFG-002", "WP-CFG-003", "WP-CFG-004", "WP-CFG-005", "WP-REST-001"}
PHP_RULES = {"WP-PHP-SQLI", "WP-PHP-XSS", "WP-PHP-CAP", "WP-PHP-NONCE", "WP-PHP-REST", "WP-PHP-INCL", "WP-PHP-DESER", "WP-PHP-UPLOAD", "WP-PHP-SECRET"}
PY_RULES = {f"SRC-PY-00{i}" for i in range(1, 8)}
IAC_RULES = {"IAC-DOCKER-001", "IAC-K8S-001", "IAC-TF-001", "CLOUD-IAM-001", "CI-GHA-001"}

ACTIVE_RULES = {"WEB-NOSQL-001", "WEB-LDAP-001", "WEB-XPATH-001", "WEB-SSTI-001", "WEB-CRLF-001", "WEB-HOST-001", "WEB-TRAV-001", "WEB-XXE-001", "WEB-CMDI-001", "WEB-DESER-001",
                "WEB-SSRF-001", "WEB-UPLOAD-001", "WEB-DOMXSS-001", "WEB-PMSG-001", "WEB-PROTO-001", "WEB-SMUG-001", "WEB-SXSS-001"}
API_RULES = {"API-OIDC-001", "API-SAML-001", "API-WS-001"}

# target -> (evaluated rules, rules that should fire)
GROUND_TRUTH: dict[str, tuple[set[str], set[str]]] = {
    "web:vuln": (WEB_RULES, WEB_VULN),
    "web:clean": (WEB_RULES, set()),
    "web:soft404": (WEB_RULES, set()),
    "wp:wp-vuln": (WP_RULES | WEB_RULES, WP_RULES | {"WEB-COOKIE-001", "WEB-CORS-001", "WEB-HDR-001", "WEB-INFO-001", "WEB-METH-001"}),
    "wp:wp-clean": (WP_RULES | WEB_RULES, {"WP-DET-001", "WP-REST-001"}),
    "php:vuln": (PHP_RULES, PHP_RULES),
    "php:clean": (PHP_RULES, set()),
    "py:vuln": (PY_RULES, PY_RULES),
    "py:clean": (PY_RULES, set()),
    "iac:vuln": (IAC_RULES, IAC_RULES),
    "iac:clean": (IAC_RULES, set()),
    # Active web checks and unauthenticated API/protocol checks, run against the lab (WEB-SSRF-001 is a parameter-name heuristic and is not evaluated on clean)
    "active:vuln": (ACTIVE_RULES | API_RULES, ACTIVE_RULES | API_RULES),
    "active:clean": ((ACTIVE_RULES - {"WEB-SSRF-001"}) | API_RULES, set()),
}
ART = FIX / "artifacts"
ART_EXPECT: dict = {}
if (ART / "EXPECT.json").exists():
    import json as _json
    ART_EXPECT = _json.loads((ART / "EXPECT.json").read_text())
    for _tid in ART_EXPECT.get("expect", {}):
        GROUND_TRUTH[f"art:{_tid}:bad"] = ({_tid}, {_tid})
        GROUND_TRUTH[f"art:{_tid}:good"] = ({_tid}, set())


def _scope() -> Scope:
    return Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.LAB_ONLY, max_rps=50, max_concurrency=4,
                 authorization=AuthorizationProfile(authorized_by="apex-quality", reference="local lab", confirmed=True))


async def observe() -> dict[str, set[str]]:
    from .lab.apps import LabServer
    from .scanner import run_scan
    from .db import make_engine
    import tempfile
    catalogue.load()
    adv = str(FIX / "advisories.json")
    obs: dict[str, set[str]] = {}
    with tempfile.TemporaryDirectory() as td:
        eng = make_engine(f"sqlite:///{td}/q.db")
        for key in GROUND_TRUTH:
            fam, name = key.split(":")[0], key.split(":")[1]
            if fam == "art":
                from .artifacts import run_reviewer
                _, tid, which = key.split(":")
                _, issues = run_reviewer(tid, [ART / tid / which], {"advisory_file": str(ART / "advisories_artifacts.json")})
                allowed = set(ART_EXPECT.get("good_allowed", {}).get(tid, [])) if which == "good" else set()
                obs[key] = {tid} if [i for i in issues if i.rule not in allowed] else set()
                continue
            if fam == "active":
                with LabServer(name) as s:
                    r = await run_scan(s.url, _scope(), "active", {"offline": True}, engine=eng)
                obs[key] = {f["rule_id"] for f in r["findings"]}
                continue
            if fam in ("web", "wp"):
                prof = "web" if fam == "web" else "wordpress"
                with LabServer(name) as s:
                    r = await run_scan(s.url, _scope(), prof, {"offline": True, "advisory_file": adv, "latest_core": "6.5.0"}, engine=eng)
                obs[key] = {f["rule_id"] for f in r["findings"]}
            else:
                path = {"php": FIX / "php" / name, "py": FIX / "py" / f"{name}_app.py", "iac": None}[fam]
                paths = [str(path)] if path else [str(p) for p in sorted((FIX / "iac").iterdir()) if name in p.name]
                src_scope = Scope(allow_cidrs=["127.0.0.0/8"], mode=Mode.READ_ONLY, authorization=AuthorizationProfile(authorized_by="apex-quality", reference="local fixtures", confirmed=True))
                r = await run_scan("source", src_scope, "source", {"source_paths": paths}, engine=eng)
                obs[key] = {f["rule_id"] for f in r["findings"]}
    return obs


async def evaluate() -> dict:
    obs = await observe()
    per_rule: dict[str, dict] = {}
    for key, (rules, expected) in GROUND_TRUTH.items():
        for rule in rules:
            d = per_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "positive_cases": 0, "negative_cases": 0, "errors": []})
            fired = rule in obs[key]
            should = rule in expected
            d["positive_cases" if should else "negative_cases"] += 1
            if fired and should:
                d["tp"] += 1
            elif fired and not should:
                d["fp"] += 1
                d["errors"].append(f"FP on {key}")
            elif should and not fired:
                d["fn"] += 1
                d["errors"].append(f"FN on {key}")
            else:
                d["tn"] += 1
    for d in per_rule.values():
        d["precision"] = d["tp"] / (d["tp"] + d["fp"]) if (d["tp"] + d["fp"]) else None
        d["recall"] = d["tp"] / (d["tp"] + d["fn"]) if (d["tp"] + d["fn"]) else None
    tp = sum(d["tp"] for d in per_rule.values()); fp = sum(d["fp"] for d in per_rule.values()); fn = sum(d["fn"] for d in per_rule.values())
    return {"granularity": "rule presence per lab target (coarse)", "per_rule": per_rule,
            "overall": {"tp": tp, "fp": fp, "fn": fn, "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None},
            "caveat": "Ground truth is hand-labelled from lab design. Results describe the lab only, not real-world accuracy."}


def mark_registry(result: dict) -> None:
    """Set has_positive_negative_tests only for rules with >=1 positive and >=1 negative lab case."""
    for rid, d in result["per_rule"].items():
        t = REGISTRY.tests.get(rid)
        if t and d["positive_cases"] and d["negative_cases"]:
            t.has_positive_negative_tests = True


def format_table(r: dict) -> str:
    lines = [f"{'rule':16} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'prec':>6} {'rec':>6}  notes"]
    for rid, d in sorted(r["per_rule"].items()):
        f = lambda x: "-" if x is None else f"{x:.2f}"
        lines.append(f"{rid:16} {d['tp']:>3} {d['fp']:>3} {d['fn']:>3} {d['tn']:>3} {f(d['precision']):>6} {f(d['recall']):>6}  {'; '.join(d['errors'])}")
    o = r["overall"]
    lines.append(f"overall TP={o['tp']} FP={o['fp']} FN={o['fn']} precision={o['precision']} recall={o['recall']}")
    lines.append(r["caveat"])
    return "\n".join(lines)


def rules_with_pos_neg() -> set[str]:
    """Static derivation from GROUND_TRUTH: rules with >=1 positive and >=1 negative lab case."""
    pos: set[str] = set(); neg: set[str] = set()
    for rules, expected in GROUND_TRUTH.values():
        pos |= expected
        neg |= rules - expected
    return pos & neg


# ---------------------------------------------------------------------------
# Instance-level evaluation helpers
# ---------------------------------------------------------------------------
# The legacy evaluate() above measures rule presence per lab target.  That is
# useful for regression detection but cannot express "this component is the
# vulnerable instance and that similar component is a decoy".  The helpers below
# accept explicit, hand-labelled instances; they do not infer labels from tool
# output and do not turn unlabelled findings into ground truth.

def _finding_component(f: dict) -> str:
    return str(f.get("component") or "")


def evaluate_instances(labels: list[dict], findings: list[dict]) -> dict:
    """Compare hand-labelled instances with observed findings.

    Each label requires: id, target, rule_id, component, expected (bool).
    Optional: expected_states (list), category, notes.
    A finding matches a label on target + rule_id + exact component.  A label for
    a non-vulnerable decoy with expected=False measures false positives at the
    instance level.  This still describes only the labelled fixture set.
    """
    by_key: dict[tuple[str, str, str], list[dict]] = {}
    for f in findings:
        key = (str(f.get("target") or f.get("asset") or ""), str(f.get("rule_id") or ""), _finding_component(f))
        by_key.setdefault(key, []).append(f)
    rows = []
    for lab in labels:
        key = (str(lab.get("target") or ""), str(lab.get("rule_id") or ""), str(lab.get("component") or ""))
        matches = by_key.get(key, [])
        present = bool(matches)
        expected = bool(lab.get("expected"))
        states = [str(m.get("state") or "") for m in matches]
        expected_states = set(lab.get("expected_states") or [])
        state_ok = (not expected_states) or any(s in expected_states for s in states)
        if expected and present:
            outcome = "TP"
        elif expected and not present:
            outcome = "FN"
        elif not expected and present:
            outcome = "FP"
        else:
            outcome = "TN"
        rows.append({"id": lab.get("id"), "target": key[0], "rule_id": key[1], "component": key[2],
                     "category": lab.get("category") or "unlabelled", "expected": expected,
                     "observed": present, "observed_states": states, "expected_states": sorted(expected_states),
                     "state_agreement": state_ok if present else None, "outcome": outcome,
                     "notes": lab.get("notes") or ""})

    def agg(rs: list[dict]) -> dict:
        tp = sum(r["outcome"] == "TP" for r in rs)
        fp = sum(r["outcome"] == "FP" for r in rs)
        fn = sum(r["outcome"] == "FN" for r in rs)
        tn = sum(r["outcome"] == "TN" for r in rs)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        specificity = tn / (tn + fp) if tn + fp else None
        f1 = (2 * precision * recall / (precision + recall)) if precision is not None and recall is not None and (precision + recall) else None
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
                "specificity": specificity, "f1": f1, "accuracy": (tp + tn) / len(rs) if rs else None,
                "state_agreement": (sum(r["state_agreement"] is True for r in rs if r["observed"]) /
                                    max(1, sum(r["observed"] for r in rs))) if any(r["observed"] for r in rs) else None}

    per_rule: dict[str, dict] = {}
    per_category: dict[str, dict] = {}
    for r in rows:
        per_rule.setdefault(r["rule_id"], []).append(r)
        per_category.setdefault(r["category"], []).append(r)
    return {"granularity": "labelled finding instances matched by target+rule+component",
            "rows": rows, "overall": agg(rows),
            "per_rule": {k: agg(v) for k, v in sorted(per_rule.items())},
            "per_category": {k: agg(v) for k, v in sorted(per_category.items())},
            "caveat": ("Instance labels are hand-authored for the fixture set. Results describe only those labelled instances; "
                       "they are not an estimate of real-world precision or recall.")}


def state_summary(findings: list[dict]) -> dict:
    """Descriptive state/confidence/evidence counts for stored findings.

    These are counts, not accuracy metrics.  In particular, a count of POTENTIAL
    findings is not a count of false positives, and CONFIRMED is not a statistical
    probability of exploitation.
    """
    states: dict[str, int] = {}
    confidences: dict[str, int] = {}
    rules: dict[str, dict] = {}
    evidence_total = 0
    downgraded = 0
    for f in findings:
        state = str(f.get("state") or "UNKNOWN")
        conf = str(f.get("confidence") or "UNKNOWN")
        rid = str(f.get("rule_id") or "UNKNOWN")
        states[state] = states.get(state, 0) + 1
        confidences[conf] = confidences.get(conf, 0) + 1
        ev = f.get("evidence") or []
        evidence_total += len(ev)
        dq = f.get("detection_quality") or {}
        if isinstance(dq, dict) and dq.get("downgraded"):
            downgraded += 1
        r = rules.setdefault(rid, {"total": 0, "states": {}, "confidence": {}, "evidence": 0})
        r["total"] += 1
        r["states"][state] = r["states"].get(state, 0) + 1
        r["confidence"][conf] = r["confidence"].get(conf, 0) + 1
        r["evidence"] += len(ev)
    return {"total_findings": len(findings), "states": dict(sorted(states.items())),
            "confidence": dict(sorted(confidences.items())), "evidence_items": evidence_total,
            "quality_gate_downgrades": downgraded, "per_rule": dict(sorted(rules.items())),
            "caveat": ("Descriptive counts only. Confidence labels are ordinal and are not calibrated probabilities; "
                       "POTENTIAL is not synonymous with false positive.")}
