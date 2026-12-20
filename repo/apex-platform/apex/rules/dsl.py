"""Declarative custom detection-rule DSL (stdlib only).

A rule is a mapping (usually YAML, loaded with the hardened loader):

    id: acme.debug-header            # [a-z0-9][a-z0-9._-]{0,63}
    version: 1.0.0
    title: Debug header exposed
    severity: low                    # info|low|medium|high|critical
    confidence: medium               # low|medium|high
    required_mode: PASSIVE           # engagement ceiling gate
    intrusiveness: none              # none|low|medium|elevated
    cwe: [CWE-200]
    references: ["https://..."]
    remediation: "Remove the header in production."
    evidence: [matched_header]       # at least one evidence requirement
    kind: http | source
    match:
      all|any|none: [ <condition>, ... ]
    fixtures:                        # REQUIRED, >=1 positive and >=1 negative
      positive: [ {name, response|source} ]
      negative: [ {name, response|source} ]

HTTP conditions: status, header (name + equals/contains/regex/present),
json_path (dotted path + equals/present), body_regex, body_contains.
Source conditions: regex, contains, language.

Safety: regexes are statically checked (length, nested unbounded repeats,
backreferences, lookarounds) and only ever run on inputs truncated to
MAX_INPUT bytes. A rule cannot name URLs or perform requests; it only
inspects data that APEX's scope-checked engine already collected. policy_gate
enforces the engagement ceiling: rules may need less than the ceiling, never
more.
"""
from __future__ import annotations

import re
import re._parser as _sre  # type: ignore[import-not-found]  # py>=3.11
from typing import Any

MAX_REGEX_LEN = 200
MAX_INPUT = 256 * 1024
MAX_CONDITIONS = 25
MAX_DEPTH = 4
MAX_FIXTURES = 50
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")
INTRUSIVENESS = ("none", "low", "medium", "elevated")
MODES = ("PASSIVE", "SAFE_ACTIVE", "ACTIVE", "LAB_ONLY")
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CWE = re.compile(r"^CWE-\d{1,5}$")
_KEYS = {"id", "version", "title", "description", "severity", "confidence", "required_mode",
         "intrusiveness", "cwe", "references", "remediation", "evidence", "kind", "match",
         "fixtures", "frameworks", "languages", "apiVersion"}


class RuleError(ValueError):
    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


# ---------------------------------------------------------------- regex safety
def _unbounded(node) -> bool:
    op, av = node
    if op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT):
        return av[1] == _sre.MAXREPEAT or av[1] > 1000
    return False


def _walk(parsed, in_rep: bool, problems: list[str]) -> None:
    for op, av in parsed:
        name = str(op)
        if name in ("GROUPREF", "GROUPREF_EXISTS"):
            problems.append("backreferences are not allowed")
        elif name in ("ASSERT", "ASSERT_NOT"):
            problems.append("lookaround assertions are not allowed")
        if op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT):
            if in_rep and _unbounded((op, av)):
                problems.append("nested unbounded repetition (catastrophic backtracking risk)")
            _walk(av[2], in_rep or _unbounded((op, av)), problems)
        elif op == _sre.SUBPATTERN:
            _walk(av[3], in_rep, problems)
        elif op == _sre.BRANCH:
            if in_rep:
                problems.append("alternation inside an unbounded repetition is not allowed")
            for br in av[1]:
                _walk(br, in_rep, problems)


def check_regex(pattern: Any) -> list[str]:
    if not isinstance(pattern, str) or not pattern:
        return ["regex must be a non-empty string"]
    if len(pattern) > MAX_REGEX_LEN:
        return [f"regex exceeds {MAX_REGEX_LEN} characters"]
    try:
        parsed = _sre.parse(pattern)
        re.compile(pattern)
    except (re.error, RecursionError, OverflowError) as e:
        return [f"invalid regex: {e}"]
    problems: list[str] = []
    _walk(parsed, False, problems)
    return sorted(set(problems))


def _search(pattern: str, text: str) -> bool:
    if check_regex(pattern):
        raise RuleError(f"unsafe regex refused at runtime: {pattern!r}")
    return re.search(pattern, text[:MAX_INPUT], re.S) is not None


# ----------------------------------------------------------------- validation
def _lint_cond(c, kind: str, depth: int, count: list[int], out: list[str], where: str) -> None:
    count[0] += 1
    if count[0] > MAX_CONDITIONS:
        out.append(f"more than {MAX_CONDITIONS} conditions")
        return
    if depth > MAX_DEPTH:
        out.append(f"{where}: nesting deeper than {MAX_DEPTH}")
        return
    if not isinstance(c, dict) or len(c) != 1:
        out.append(f"{where}: a condition must be a mapping with exactly one key")
        return
    (k, v), = c.items()
    if k in ("all", "any", "none"):
        if not isinstance(v, list) or not v:
            out.append(f"{where}.{k}: must be a non-empty list")
            return
        for i, sub in enumerate(v):
            _lint_cond(sub, kind, depth + 1, count, out, f"{where}.{k}[{i}]")
        return
    http_ok = {"status", "header", "json_path", "body_regex", "body_contains"}
    src_ok = {"regex", "contains", "language"}
    if k not in (http_ok if kind == "http" else src_ok):
        out.append(f"{where}: condition {k!r} is not valid for kind {kind!r}")
        return
    if k in ("body_regex", "regex"):
        out.extend(f"{where}.{k}: {p}" for p in check_regex(v))
    elif k == "status":
        vals = v if isinstance(v, list) else [v]
        if not vals or not all(isinstance(x, int) and not isinstance(x, bool) and 100 <= x <= 599 for x in vals):
            out.append(f"{where}.status: integers 100-599 required")
    elif k == "header":
        if not isinstance(v, dict) or not isinstance(v.get("name"), str):
            out.append(f"{where}.header: needs 'name'")
        else:
            ops = [o for o in ("equals", "contains", "regex", "present") if o in v]
            if len(ops) != 1:
                out.append(f"{where}.header: exactly one of equals/contains/regex/present")
            elif ops[0] == "regex":
                out.extend(f"{where}.header.regex: {p}" for p in check_regex(v["regex"]))
    elif k == "json_path":
        if not isinstance(v, dict) or not isinstance(v.get("path"), str) or not re.match(r"^[A-Za-z0-9_.\[\]-]{1,120}$", v["path"]):
            out.append(f"{where}.json_path: needs a simple dotted 'path'")
        elif ("equals" in v) == ("present" in v):
            out.append(f"{where}.json_path: exactly one of equals/present")
    elif k in ("body_contains", "contains"):
        if not isinstance(v, str) or not v or len(v) > 500:
            out.append(f"{where}.{k}: non-empty string up to 500 chars")
    elif k == "language":
        if not isinstance(v, str):
            out.append(f"{where}.language: string required")


def lint_rule(rule: Any) -> list[str]:
    """Return a list of problems; empty means the rule is well-formed and safe."""
    if not isinstance(rule, dict):
        return ["rule must be a mapping"]
    out: list[str] = []
    for k in rule:
        if k not in _KEYS:
            out.append(f"unknown field {k!r}")
    if not isinstance(rule.get("id"), str) or not _ID.match(rule["id"]):
        out.append("id must match [a-z0-9][a-z0-9._-]{0,63}")
    if not re.match(r"^\d+\.\d+\.\d+$", str(rule.get("version", ""))):
        out.append("version must be semantic MAJOR.MINOR.PATCH")
    for f in ("title", "remediation"):
        if not isinstance(rule.get(f), str) or not rule[f].strip():
            out.append(f"{f} is required")
    for f, allowed in (("severity", SEVERITIES), ("confidence", CONFIDENCES),
                       ("intrusiveness", INTRUSIVENESS), ("required_mode", MODES)):
        if rule.get(f) not in allowed:
            out.append(f"{f} must be one of {list(allowed)}")
    cwe = rule.get("cwe", [])
    if not isinstance(cwe, list) or not all(isinstance(c, str) and _CWE.match(c) for c in cwe):
        out.append("cwe must be a list like ['CWE-79']")
    refs = rule.get("references", [])
    if not isinstance(refs, list) or not all(isinstance(r, str) and r.startswith("https://") for r in refs):
        out.append("references must be https:// URLs")
    ev = rule.get("evidence")
    if not isinstance(ev, list) or not ev or not all(isinstance(e, str) and e for e in ev):
        out.append("evidence: at least one evidence requirement is required")
    kind = rule.get("kind")
    if kind not in ("http", "source"):
        out.append("kind must be 'http' or 'source'")
    elif not isinstance(rule.get("match"), dict):
        out.append("match is required")
    else:
        _lint_cond(rule["match"], kind, 0, [0], out, "match")
    fx = rule.get("fixtures")
    if not isinstance(fx, dict):
        out.append("fixtures with positive and negative cases are required")
    else:
        for side in ("positive", "negative"):
            cases = fx.get(side)
            if not isinstance(cases, list) or not cases:
                out.append(f"fixtures.{side}: at least one case required")
            elif len(cases) > MAX_FIXTURES:
                out.append(f"fixtures.{side}: more than {MAX_FIXTURES} cases")
    if rule.get("intrusiveness") in ("medium", "elevated") and rule.get("required_mode") == "PASSIVE":
        out.append("intrusiveness medium/elevated is inconsistent with required_mode PASSIVE")
    return out


def load_rule(doc: Any) -> dict:
    problems = lint_rule(doc)
    if problems:
        raise RuleError(problems)
    return doc


def policy_gate(rule: dict, ceiling_mode: str, ceiling_intrusiveness: str = "low") -> tuple[bool, str]:
    """Central gate: a rule may never need more than the engagement allows."""
    if rule["required_mode"] == "LAB_ONLY" and ceiling_mode != "LAB_ONLY":
        return False, "LAB_ONLY rule outside a laboratory engagement"
    if MODES.index(rule["required_mode"]) > MODES.index(ceiling_mode):
        return False, f"requires {rule['required_mode']}, engagement ceiling is {ceiling_mode}"
    if INTRUSIVENESS.index(rule["intrusiveness"]) > INTRUSIVENESS.index(ceiling_intrusiveness):
        return False, f"intrusiveness {rule['intrusiveness']} exceeds ceiling {ceiling_intrusiveness}"
    return True, "allowed"


# ----------------------------------------------------------------- evaluation
def _json_get(obj: Any, path: str):
    cur = obj
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path):
        if part.startswith("["):
            i = int(part[1:-1])
            if not isinstance(cur, list) or i >= len(cur):
                return None, False
            cur = cur[i]
        else:
            if not isinstance(cur, dict) or part not in cur:
                return None, False
            cur = cur[part]
    return cur, True


def _eval(c: dict, ctx: dict, kind: str, evidence: list) -> bool:
    (k, v), = c.items()
    if k == "all":
        return all(_eval(s, ctx, kind, evidence) for s in v)
    if k == "any":
        return any(_eval(s, ctx, kind, evidence) for s in v)
    if k == "none":
        return not any(_eval(s, ctx, kind, [] ) for s in v)
    if k == "status":
        ok = ctx["status"] in (v if isinstance(v, list) else [v])
        if ok:
            evidence.append({"type": "status", "value": ctx["status"]})
        return ok
    if k == "header":
        hv = ctx["headers"].get(v["name"].lower())
        if hv is None:
            return False
        if "present" in v:
            ok = bool(v["present"])
        elif "equals" in v:
            ok = hv == v["equals"]
        elif "contains" in v:
            ok = v["contains"] in hv
        else:
            ok = _search(v["regex"], hv)
        if ok:
            evidence.append({"type": "matched_header", "name": v["name"], "value": hv[:200]})
        return ok
    if k == "json_path":
        val, found = _json_get(ctx["json"], v["path"])
        ok = found if "present" in v else (found and val == v["equals"])
        if ok:
            evidence.append({"type": "json_path", "path": v["path"]})
        return ok
    if k in ("body_regex", "regex"):
        if check_regex(v):
            raise RuleError(f"unsafe regex refused at runtime: {v!r}")
        m = re.search(v, ctx["body"][:MAX_INPUT], re.S)
        if m:
            evidence.append({"type": "pattern", "offset": m.start(), "excerpt": m.group(0)[:120]})
        return m is not None
    if k in ("body_contains", "contains"):
        i = ctx["body"][:MAX_INPUT].find(v)
        if i >= 0:
            evidence.append({"type": "substring", "offset": i})
        return i >= 0
    if k == "language":
        return ctx.get("language") == v
    return False


def _json_body(body: str):
    import json
    try:
        return json.loads(body[:MAX_INPUT])
    except (ValueError, RecursionError):
        return None


def evaluate_http(rule: dict, response: dict) -> dict:
    """response: {status:int, headers:{name:value}, body:str}. Pure; no I/O."""
    load_rule(rule)
    body = str(response.get("body", ""))
    ctx = {"status": response.get("status"), "body": body,
           "headers": {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()},
           "json": _json_body(body)}
    ev: list = []
    hit = _eval(rule["match"], ctx, "http", ev)
    return {"matched": hit, "evidence": ev if hit else [], "rule": rule["id"]}


def evaluate_source(rule: dict, source: str, language: str | None = None) -> dict:
    load_rule(rule)
    ctx = {"body": source, "language": language}
    ev: list = []
    hit = _eval(rule["match"], ctx, "source", ev)
    return {"matched": hit, "evidence": ev if hit else [], "rule": rule["id"]}


def run_fixtures(rule: dict) -> dict:
    """Run positive/negative fixtures. Passing needs all positives to match and no negatives to."""
    load_rule(rule)
    results, ok = [], True
    for side, want in (("positive", True), ("negative", False)):
        for i, case in enumerate(rule["fixtures"][side]):
            try:
                if rule["kind"] == "http":
                    got = evaluate_http(rule, case.get("response") or {})["matched"]
                else:
                    got = evaluate_source(rule, str(case.get("source", "")), case.get("language"))["matched"]
                err = None
            except RuleError as e:
                got, err = None, str(e)
            passed = got is want
            ok &= passed
            results.append({"side": side, "name": case.get("name", f"{side}-{i}"), "passed": passed, "error": err})
    return {"rule": rule["id"], "passed": ok, "results": results}
