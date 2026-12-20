"""Interprocedural taint engine over the language-neutral IR.

Algorithm
---------
1. Summarise every function: which parameters reach which sinks, and which
   parameters reach the return value. Summaries are iterated to a fixpoint so
   flows through chains of helpers are found (a -> b -> sink).
2. Re-run each function with explicit request sources only. Call sites consult
   the summaries and splice the callee's path into the caller's path, producing
   a complete source-to-sink provenance chain.
3. Mark functions reachable from a registered trust boundary (route, AJAX
   handler, REST callback, CLI entry). Unreachable flows are still reported but
   labelled as such and with lower confidence.

Limits (intentional, recorded on every result): statement order instead of a
full CFG, no object-property/field taint except explicit assignments, no
reflection, lexical sanitizer recognition. Approximate adapters are flagged
``heuristic`` and their flows can never be auto-promoted.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field

from .ir import ALL_CONTEXTS, AnalysisUnit, Flow, FlowPoint, FunctionIR, Step

MAX_PATH = 40
MAX_SUMMARY_ROUNDS = 6


@dataclass
class Taint:
    paths: dict[str, list[FlowPoint]] = field(default_factory=dict)
    origins: dict[str, set[str]] = field(default_factory=dict)

    def contexts(self) -> set[str]:
        return set(self.paths)

    def merge_from(self, other: "Taint") -> None:
        for ctx, path in other.paths.items():
            if ctx not in self.paths or len(path) < len(self.paths[ctx]):
                self.paths[ctx] = path[:MAX_PATH]
            self.origins.setdefault(ctx, set()).update(other.origins.get(ctx, set()))

    def without(self, contexts: set[str]) -> "Taint":
        if not contexts:
            return self
        return Taint({c: p for c, p in self.paths.items() if c not in contexts},
                     {c: o for c, o in self.origins.items() if c not in contexts})


@dataclass
class Summary:
    param_flows: dict[int, dict[str, list[FlowPoint]]] = field(default_factory=dict)
    returns: dict[str, list[FlowPoint]] = field(default_factory=dict)
    sanitized_params: dict[int, set[str]] = field(default_factory=dict)

    def signature(self) -> tuple:
        pf = tuple((i, tuple(sorted(v))) for i, v in sorted(self.param_flows.items()))
        rt = tuple(sorted(self.returns))
        sp = tuple((i, tuple(sorted(v))) for i, v in sorted(self.sanitized_params.items()))
        return (pf, rt, sp)


_VAR_RE = re.compile(r"\$([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\b")


def _mask_literals(expr: str) -> str:
    """Remove quoted literal text before looking for variable names.

    SQL text such as ``'... WHERE name = ?'`` contains identifier-like words
    that are data, not variable references.  Scanning it as code caused a
    parameterised query to look tainted.  Interpolated segments are preserved:
    ``f"...{name}..."`` and JS ``${name}`` remain visible to taint analysis.
    """
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        is_f = ch in "fF" and i + 1 < n and expr[i + 1] in "'\""
        if ch in "'\"" or is_f or ch == "`":
            qpos = i + 1 if is_f else i
            quote = expr[qpos]
            j = qpos + 1
            body: list[str] = []
            while j < n:
                if expr[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if expr[j] == quote:
                    break
                body.append(expr[j])
                j += 1
            text = "".join(body)
            if is_f:
                # Keep only interpolation expressions, not literal SQL prose.
                for m in re.finditer(r"\{([^{}]*)\}", text):
                    out.append(" " + m.group(1) + " ")
            elif quote == "`":
                for m in re.finditer(r"\$\{([^{}]*)\}", text):
                    out.append(" " + m.group(1) + " ")
            out.append(" ")
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _vars_in(expr: str, env: dict[str, Taint]) -> list[str]:
    found: list[str] = []
    code = _mask_literals(expr)
    for m in _VAR_RE.finditer(code):
        name = m.group(1) or m.group(2)
        if name in env and name not in found:
            found.append(name)
    return found


def _short(s: str, n: int = 120) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _expr_taint(expr: str, env: dict[str, Taint], unit: AnalysisUnit, sanitizers: list[str]) -> Taint:
    out = Taint()
    for name in _vars_in(expr, env):
        out.merge_from(env[name])
    removed: set[str] = set()
    for sname in sanitizers:
        spec = unit.sanitizers.get(sname)
        if spec:
            removed |= spec.contexts
    # Also recognise sanitizer calls textually when the adapter did not attach them
    for sname, spec in unit.sanitizers.items():
        if re.search(rf"(?<![\w>]){re.escape(sname)}\s*\(", expr):
            removed |= spec.contexts
    return out.without(removed)


def _call_point(fn: FunctionIR, step: Step) -> FlowPoint:
    return FlowPoint(fn.file, step.line, fn.name, "call", f"{step.callee}(...) receives tainted data")


class _Sim:
    """One simulation pass over a function body."""

    def __init__(self, fn: FunctionIR, unit: AnalysisUnit, summaries: dict[str, Summary],
                 params_tainted: bool = False) -> None:
        self.fn, self.unit, self.summaries = fn, unit, summaries
        self.env: dict[str, Taint] = {}
        self.flows: list[Flow] = []
        self.returned = Taint()
        self.param_taint: dict[str, int] = {}
        self.sanitized: dict[int, set[str]] = {}
        if params_tainted:
            for i, p in enumerate(fn.params):
                t = Taint({c: [FlowPoint(fn.file, fn.line, fn.name, "parameter", f"parameter ${p}")] for c in ALL_CONTEXTS},
                          {c: {f"param:{i}"} for c in ALL_CONTEXTS})
                self.env[p] = t
                self.param_taint[p] = i

    def run(self) -> "_Sim":
        for step in self.fn.steps:
            if step.kind == "source":
                ctxs = ALL_CONTEXTS
                path = [FlowPoint(self.fn.file, step.line, self.fn.name, "source", _short(step.detail or step.expr or "request data"))]
                t = Taint({c: list(path) for c in ctxs}, {c: {f"src:{self.fn.file}:{step.line}"} for c in ctxs})
                self.env[step.var] = t
            elif step.kind == "assign":
                t = _expr_taint(step.expr, self.env, self.unit, step.sanitizers)
                if step.from_source:
                    ctxs = ALL_CONTEXTS
                    src_path = [FlowPoint(self.fn.file, step.line, self.fn.name, "source", _short(step.detail or step.expr or "request data"))]
                    t = Taint({c: list(src_path) for c in ctxs}, {c: {f"src:{self.fn.file}:{step.line}"} for c in ctxs})
                    t = t.without({c for sname in step.sanitizers for c in (self.unit.sanitizers.get(sname).contexts if self.unit.sanitizers.get(sname) else set())})
                if step.var in self.param_taint:
                    self.sanitized.setdefault(self.param_taint[step.var], set()).update(
                        c for s in step.sanitizers for c in (self.unit.sanitizers.get(s).contexts if self.unit.sanitizers.get(s) else set()))
                # interprocedural return propagation
                if step.callee:
                    summ = self.summaries.get(step.callee)
                    if summ and summ.returns:
                        base = _expr_taint(" ".join(step.args), self.env, self.unit, [])
                        for ctx, cpath in summ.returns.items():
                            if ctx in base.paths:
                                merged = Taint({ctx: (base.paths[ctx] + [FlowPoint(self.fn.file, step.line, self.fn.name, "call", f"{step.callee}() returns tainted data")] + cpath[1:])[:MAX_PATH]},
                                               {ctx: base.origins.get(ctx, set())})
                                t.merge_from(merged)
                if t.paths:
                    for ctx in t.paths:
                        t.paths[ctx] = (t.paths[ctx] + [FlowPoint(self.fn.file, step.line, self.fn.name, "assign", _short(step.expr))])[:MAX_PATH]
                    self.env[step.var] = t
                else:
                    self.env.pop(step.var, None)
            elif step.kind == "call":
                self._handle_call(step)
            elif step.kind == "sink":
                t = _expr_taint(step.expr, self.env, self.unit, step.sanitizers)
                if step.context in t.paths:
                    path = (t.paths[step.context] + [FlowPoint(self.fn.file, step.line, self.fn.name, "sink",
                                                               f"{step.sink or step.context} {step.detail}".strip())])[:MAX_PATH]
                    origins = t.origins.get(step.context, set())
                    self.flows.append(Flow(
                        file=self.fn.file, line=step.line, function=self.fn.name, sink=step.sink or step.context,
                        context=step.context, path=path, entry=self.fn.entry, reachable=bool(self.fn.entry),
                        heuristic=self.unit.heuristic or self.fn.heuristic, auth_checks=list(self.fn.auth_checks),
                        nonce_checks=list(self.fn.nonce_checks)))
                    for pname, idx in self.param_taint.items():
                        if f"param:{idx}" in origins or any(o.startswith(f"param:{idx}") for o in origins):
                            self._record_param(idx, step.context, path)
            elif step.kind == "return":
                t = _expr_taint(step.expr, self.env, self.unit, [])
                self.returned.merge_from(t)
        return self

    def _record_param(self, idx: int, ctx: str, path: list[FlowPoint]) -> None:
        # path begins with the parameter marker; keep it for callers to splice after.
        self._pending_param = getattr(self, "_pending_param", [])
        self._pending_param.append((idx, ctx, path))

    def _handle_call(self, step: Step) -> None:
        summ = self.summaries.get(step.callee)
        if not summ:
            return
        argtaint = _expr_taint(" ".join(step.args), self.env, self.unit, [])
        for idx, flows in summ.param_flows.items():
            if idx >= len(step.args):
                continue
            at = _expr_taint(step.args[idx], self.env, self.unit, [])
            for ctx, cpath in flows.items():
                if ctx not in at.paths:
                    continue
                path = (at.paths[ctx] + [FlowPoint(self.fn.file, step.line, self.fn.name, "call",
                                                    f"{step.callee}() argument {idx + 1}")] + cpath[1:])[:MAX_PATH]
                self.flows.append(Flow(file=self.fn.file, line=step.line, function=self.fn.name,
                                        sink=step.callee, context=ctx, path=path, entry=self.fn.entry,
                                        reachable=bool(self.fn.entry), heuristic=self.unit.heuristic or self.fn.heuristic,
                                        auth_checks=list(self.fn.auth_checks), nonce_checks=list(self.fn.nonce_checks)))
                origins = at.origins.get(ctx, set())
                for pname, pidx in self.param_taint.items():
                    if f"param:{pidx}" in origins:
                        self._record_param(pidx, ctx, path)
        _ = argtaint


def _summarise(unit: AnalysisUnit) -> tuple[dict[str, Summary], list[Flow]]:
    by_name = unit.by_name()
    summaries: dict[str, Summary] = {name: Summary() for name in by_name}
    for _ in range(MAX_SUMMARY_ROUNDS):
        changed = False
        for name, fns in by_name.items():
            merged = Summary()
            for fn in fns:
                sim = _Sim(fn, unit, summaries, params_tainted=True).run()
                for idx, ctx, path in getattr(sim, "_pending_param", []):
                    merged.param_flows.setdefault(idx, {})[ctx] = path
                for ctx, path in sim.returned.paths.items():
                    merged.returns.setdefault(ctx, path)
                for idx, ctxs in sim.sanitized.items():
                    merged.sanitized_params.setdefault(idx, set()).update(ctxs)
            if merged.signature() != summaries[name].signature():
                changed = True
            summaries[name] = merged
        if not changed:
            break
    # Final findings pass: explicit sources only.
    flows: list[Flow] = []
    for fns in by_name.values():
        for fn in fns:
            sim = _Sim(fn, unit, summaries, params_tainted=False).run()
            flows.extend(sim.flows)
    return summaries, flows


def _reachable_from_entries(unit: AnalysisUnit) -> set[str]:
    calls: dict[str, set[str]] = {}
    for fn in unit.functions:
        for s in fn.steps:
            if s.callee:
                calls.setdefault(fn.name, set()).add(s.callee)
            if s.kind == "call":
                calls.setdefault(fn.name, set()).add(s.callee)
    reach = {fn.name for fn in unit.functions if fn.entry}
    frontier = list(reach)
    while frontier:
        n = frontier.pop()
        for c in calls.get(n, set()):
            if c not in reach:
                reach.add(c)
                frontier.append(c)
    return reach


def analyze_unit(unit: AnalysisUnit) -> list[Flow]:
    """Return de-duplicated source-to-sink flows with full provenance."""
    summaries, flows = _summarise(unit)
    reach = _reachable_from_entries(unit)
    seen: set[tuple] = set()
    out: list[Flow] = []
    for flow in flows:
        flow.reachable = flow.reachable or flow.function in reach
        # Attach the nearest trust boundary description if the function itself is not an entry.
        if not flow.entry:
            for fn in unit.functions:
                if fn.name == flow.function and fn.entry:
                    flow.entry = fn.entry
                    break
        sig = flow.signature()
        if sig in seen:
            continue
        seen.add(sig)
        out.append(flow)
    out.sort(key=lambda f: (not f.reachable, f.file, f.line, f.context))
    return out
