"""Language-neutral intermediate representation for semantic security analysis.

Adapters translate source code into FunctionIR objects. The taint engine in
``engine.py`` only understands this IR, so a new language only needs an adapter.

The IR is deliberately explicit about its limits: it records statement order, not
full control-flow graphs for every language. ``heuristic`` marks adapters whose
parsing is approximate; flows from those adapters can never be promoted to a
validated research finding without independent dynamic reproduction.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Literal

StepKind = Literal["source", "assign", "sink", "call", "return", "auth", "note"]

# Every taint context the engine tracks. Adapters map their sinks onto these.
ALL_CONTEXTS = ("sql", "html", "file", "exec", "deser", "ssrf", "include", "redirect", "ldap", "memory", "xxe")


@dataclass
class Step:
    line: int
    kind: StepKind
    var: str = ""
    expr: str = ""
    context: str = ""              # sql | html | file | exec | deser | ssrf | include | redirect | ldap
    sink: str = ""
    callee: str = ""
    args: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    from_source: bool = False     # assignment whose right-hand side reads request data
    detail: str = ""


@dataclass
class FunctionIR:
    name: str
    file: str
    line: int
    language: str
    params: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    entry: str = ""                 # trust boundary description, e.g. "HTTP route /login"
    auth_checks: list[str] = field(default_factory=list)
    nonce_checks: list[str] = field(default_factory=list)
    heuristic: bool = False
    source_kind: str = ""           # e.g. "wp_ajax_nopriv_save"


@dataclass
class SanitizerSpec:
    name: str
    contexts: set[str]            # contexts escaped/neutralised
    note: str = ""


@dataclass
class AnalysisUnit:
    """All functions found in one project/source tree plus language metadata."""
    language: str
    functions: list[FunctionIR] = field(default_factory=list)
    sanitizers: dict[str, SanitizerSpec] = field(default_factory=dict)
    heuristic: bool = False
    parse_errors: list[str] = field(default_factory=list)

    def by_name(self) -> dict[str, list[FunctionIR]]:
        out: dict[str, list[FunctionIR]] = {}
        for f in self.functions:
            out.setdefault(f.name, []).append(f)
        return out


@dataclass
class FlowPoint:
    file: str
    line: int
    function: str
    kind: str
    detail: str


@dataclass
class Flow:
    """A source-to-sink data flow with provenance for every hop."""
    file: str
    line: int
    function: str
    sink: str
    context: str
    path: list[FlowPoint]
    entry: str = ""
    reachable: bool = False
    heuristic: bool = False
    auth_checks: list[str] = field(default_factory=list)
    nonce_checks: list[str] = field(default_factory=list)
    sanitizers_seen: list[str] = field(default_factory=list)

    def signature(self) -> tuple:
        return (self.file, self.function, self.sink, self.context, self.line, tuple((p.file, p.line, p.kind) for p in self.path))
