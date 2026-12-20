"""Versioned VPI detection rule format, validation and safe built-in rules."""
from __future__ import annotations

import re
from copy import deepcopy
from .catalog import PATTERNS, fixture_pair
from .engines import ENGINES

RULE_SCHEMA_VERSION = "apex.vpi.rule/v1"
RULE_COMPATIBILITY = {"min_apex": "0.14.0", "rule_schema": RULE_SCHEMA_VERSION, "engines": sorted(ENGINES)}
REVIEW_STATES = ("draft", "validated", "pending_review", "approved", "rejected", "needs_revision")
REQUIRED_FIELDS = ("rule_id", "name", "description", "category", "cwe", "source_refs", "detection_conditions",
                   "required_context", "safe_verification", "confidence", "severity", "false_positive_conditions",
                   "remediation", "test_fixtures", "version", "compatibility", "author", "review_status")
_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
_RULE_ID = re.compile(r"^VPI-[A-Z]+-\d{3}$")
# Markers that must never appear in a VPI rule. Rules are declarative; they do
# not carry exploit payloads, unbounded loops or network fetchers.
_DANGEROUS = [
    (re.compile(r"(?i)\b(?:rm\s+-rf|mkfs|shutdown|reboot|format\s+c:)\b"), "destructive command marker"),
    (re.compile(r"(?i)\b(?:while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\))"), "unbounded loop marker"),
    (re.compile(r"(?i)\b(?:curl|wget|requests\.get|httpx\.(?:get|post)|socket\.connect|subprocess|os\.system|eval\s*\(|exec\s*\()"), "executable or network-fetching marker"),
    (re.compile(r"(?i)169\.254\.169\.254|metadata\.google\.internal"), "cloud metadata target marker"),
]


class RuleValidationError(ValueError):
    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


def validate_rule_spec(rule: dict) -> list[str]:
    problems: list[str] = []
    if not isinstance(rule, dict):
        return ["rule must be an object"]
    for field in REQUIRED_FIELDS:
        value = rule.get(field)
        if value is None or value == "" or value == []:
            problems.append(f"missing required field: {field}")
    if rule.get("schema") not in (None, RULE_SCHEMA_VERSION):
        problems.append(f"schema must be {RULE_SCHEMA_VERSION}")
    if not _RULE_ID.match(str(rule.get("rule_id") or "")):
        problems.append("rule_id must match VPI-<ENGINE>-<NNN>")
    if not _SEMVER.match(str(rule.get("version") or "")):
        problems.append("version must be semantic (x.y.z)")
    if rule.get("engine") not in ENGINES:
        problems.append(f"engine must be one of {sorted(ENGINES)}")
    if not rule.get("pattern"):
        problems.append("pattern is required")
    cwe = rule.get("cwe")
    if not isinstance(cwe, list) or not cwe or not all(isinstance(x, str) and x.startswith("CWE-") for x in cwe):
        problems.append("cwe must be a non-empty list of CWE identifiers")
    if rule.get("review_status") not in REVIEW_STATES:
        problems.append(f"review_status must be one of {list(REVIEW_STATES)}")
    fixtures = rule.get("test_fixtures")
    if not isinstance(fixtures, list) or not fixtures:
        problems.append("test_fixtures must contain positive and negative fixtures")
    else:
        exps = {str(f.get("expected")) for f in fixtures if isinstance(f, dict)}
        if not {"positive", "negative"} <= exps:
            problems.append("test_fixtures must include at least one positive and one negative fixture")
        for f in fixtures:
            if not isinstance(f, dict) or not isinstance(f.get("case"), dict):
                problems.append("each fixture needs an observation case object")
                break
    if rule.get("safe_verification") and ("remote" in str(rule.get("safe_verification")).lower() and "never" not in str(rule.get("safe_verification")).lower()):
        # Remote live verification is not forbidden for authorized scans, but a
        # rule must say what is forbidden. This catches vague unsafe wording.
        problems.append("safe_verification must state bounded/local constraints explicitly")
    serialized = str(rule)
    for regex, label in _DANGEROUS:
        if regex.search(serialized):
            problems.append(f"unsafe rule content: {label}")
    if rule.get("required_context") is not None and not isinstance(rule.get("required_context"), (str, list)):
        problems.append("required_context must be text or a list")
    return problems


def make_builtin_rule(pattern: str, *, version: str = "1.0.0", review_status: str = "approved", author: str = "APEX VPI maintainers",
                      source_refs: list[str] | None = None) -> dict:
    meta = PATTERNS[pattern]
    cwe = list(meta["cwe"])
    rule = {
        "schema": RULE_SCHEMA_VERSION,
        "rule_id": meta["rule_id"],
        "name": meta["name"],
        "description": (f"Detects the {meta['family'].replace('-', ' ')} pattern in observations collected by APEX. "
                        "The rule compares deterministic, bounded evidence with the declared security policy."),
        "category": meta["category"],
        "vulnerability_class": meta["family"],
        "cwe": cwe,
        "pattern": pattern,
        "engine": meta["engine"],
        "detector": meta["detector"],
        "source_refs": source_refs or [f"APEX VPI built-in pattern catalogue: {pattern}"],
        "detection_conditions": [
            f"engine={meta['engine']} detector={meta['detector']} pattern={pattern}",
            "observation bundle is structurally complete and within the declared budget",
            "the observed security decision differs from the declared policy or invariant",
        ],
        "required_context": ["safe observation bundle from a local fixture, VPI lab adapter, or an APEX module"],
        "safe_verification": ("Offline evaluation of bounded synthetic observations. No network request, exploit payload, "
                              "unbounded resource allocation or denial-of-service test is executed by the rule."),
        "confidence": "medium",
        "severity": meta["severity"],
        "false_positive_conditions": [
            "the observation bundle is stale or was collected outside the declared authorization scope",
            "a compensating control outside the observation enforces the missing check",
            "the declared policy itself is wrong or obsolete",
        ],
        "remediation": meta["remediation"],
        "test_fixtures": fixture_pair(pattern),
        "version": version,
        "compatibility": deepcopy(RULE_COMPATIBILITY),
        "author": author,
        "review_status": review_status,
        "params": {},
    }
    problems = validate_rule_spec(rule)
    if problems:
        raise RuleValidationError([f"{pattern}: {p}" for p in problems])
    return rule


_BUILTIN_CACHE: dict[str, list[dict]] | None = None


def builtin_rules() -> list[dict]:
    """Return the reviewed, active seed rules. Versions are stable."""
    global _BUILTIN_CACHE
    if _BUILTIN_CACHE is None:
        _BUILTIN_CACHE = [make_builtin_rule(p) for p in PATTERNS]
    return deepcopy(_BUILTIN_CACHE)


def builtin_rule(rule_id: str) -> dict | None:
    return next((r for r in builtin_rules() if r["rule_id"] == rule_id), None)


def rule_id_for_pattern(pattern: str) -> str:
    return PATTERNS[pattern]["rule_id"]


def next_version(version: str) -> str:
    """A new rule revision is a minor version. Published versions are immutable."""
    m = _SEMVER.match(version or "")
    if not m:
        return "1.0.0"
    a, b, c = (int(x) for x in version.split("."))
    return f"{a}.{b + 1}.0"
