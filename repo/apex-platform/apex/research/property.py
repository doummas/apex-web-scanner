"""Property-based and differential testing for authorized local code.

Properties are operator-declared. Each generated case runs in a separate
resource-limited process; the runner records the exact seed and input that
falsified a property. A falsified property is a research observation, not a
vulnerability.
"""
from __future__ import annotations
import hashlib
import json
import random
import string
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from .fuzzing.base import run_isolated

MAX_CASES = 200
WORKER = r'''
import importlib.util, json, sys

spec = json.loads(sys.argv[1])

def load(path, name):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m

def decode(v):
    if isinstance(v, dict) and set(v) == {"__bytes__"}:
        return bytes.fromhex(v["__bytes__"])
    if isinstance(v, list):
        return [decode(x) for x in v]
    if isinstance(v, dict):
        return {k: decode(x) for k, x in v.items()}
    return v

out = {"status": "ok"}
try:
    payload = decode(spec["input"])
    if spec["kind"] == "differential":
        a = load(spec["target"], "apex_prop_a")
        b = load(spec["target_b"], "apex_prop_b")
        ra = repr(getattr(a, spec["function"])(payload))
        rb = repr(getattr(b, spec["function_b"])(payload))
        out["equal"] = ra == rb
        out["left"] = ra[:400]
        out["right"] = rb[:400]
    else:
        m = load(spec["target"], "apex_prop_target")
        result = getattr(m, spec["function"])(payload)
        if spec["kind"] == "invariant":
            pm = load(spec["property_file"], "apex_prop_pred")
            ok = getattr(pm, spec["property_function"])(payload, result)
            out["holds"] = bool(ok)
        out["result"] = repr(result)[:400]
except Exception as e:
    out = {"status": "exception", "type": type(e).__name__, "message": str(e)[:300]}
sys.stdout.write("APEX_RESULT:" + json.dumps(out) + "\n")
'''


@dataclass
class PropertySpec:
    name: str
    target: str
    function: str
    kind: str = "no_crash"          # no_crash | no_exception | invariant | differential
    property_file: str = ""
    property_function: str = ""
    target_b: str = ""
    function_b: str = ""
    seed: int = 0
    cases: int = 40
    memory_mb: int = 512

    def validate(self) -> None:
        if self.kind not in ("no_crash", "no_exception", "invariant", "differential"):
            raise ValueError(f"unknown property kind {self.kind!r}")
        if not (1 <= self.cases <= MAX_CASES):
            raise ValueError(f"cases must be 1..{MAX_CASES}")
        for p in filter(None, (self.target, self.property_file, self.target_b)):
            if str(p).startswith(("http://", "https://")):
                raise ValueError("property testing only runs against local files")
            if not Path(p).exists():
                raise ValueError(f"target does not exist: {p}")
        if self.kind == "invariant" and not (self.property_file and self.property_function):
            raise ValueError("invariant requires property_file and property_function")
        if self.kind == "differential" and not (self.target_b and self.function_b):
            raise ValueError("differential requires target_b and function_b")

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class PropertyResult:
    name: str
    status: str                     # passed | falsified | error | timeout | unavailable
    runs: int = 0
    seed: int = 0
    failing_input: object = None
    has_failing_input: bool = False
    detail: str = ""
    kind: str = ""
    duration: float = 0.0
    id: str = ""
    observations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def generate_cases(seed: int, n: int) -> list:
    """Deterministic boundary-heavy inputs plus seeded random values."""
    rng = random.Random(seed)
    fixed: list = [None, 0, -1, 1, 2**31, "", "a", "A" * 300, [], {}, b"", b"\x00\xff", "\x00'\"<>", "../../etc/passwd"]
    out = list(fixed[:n])
    def rand_scalar():
        return rng.choice([
            rng.randint(-10**6, 10**6), rng.random(), "".join(rng.choices(string.printable, k=rng.randint(0, 40))),
            rng.choice([True, False]),
        ])
    while len(out) < n:
        shape = rng.random()
        if shape < 0.5:
            out.append(rand_scalar())
        elif shape < 0.75:
            out.append([rand_scalar() for _ in range(rng.randint(0, 4))])
        elif shape < 0.9:
            out.append({f"k{i}": rand_scalar() for i in range(rng.randint(0, 3))})
        else:
            out.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 32))))
    return out[:n]


def _enc(v) -> object:
    if isinstance(v, (bytes, bytearray)):
        return {"__bytes__": bytes(v).hex()}
    if isinstance(v, list):
        return [_enc(x) for x in v]
    if isinstance(v, dict):
        return {k: _enc(x) for k, x in v.items()}
    return v


def _run_case(spec: PropertySpec, case, workdir: Path) -> dict:
    payload = {
        "kind": spec.kind, "target": str(Path(spec.target).resolve()), "function": spec.function,
        "property_file": str(Path(spec.property_file).resolve()) if spec.property_file else "",
        "property_function": spec.property_function,
        "target_b": str(Path(spec.target_b).resolve()) if spec.target_b else "", "function_b": spec.function_b,
        "input": _enc(case),
    }
    worker = workdir / "worker.py"
    if not worker.exists():
        worker.write_text(WORKER, encoding="utf-8")
    res = run_isolated([sys.executable, str(worker), json.dumps(payload)], cwd=str(workdir), timeout=30,
                       cpu_seconds=20, memory_mb=spec.memory_mb, allow_network=False)
    if res.timed_out:
        return {"outcome": "timeout", "detail": "case exceeded 30s"}
    for line in res.stdout.splitlines():
        if line.startswith("APEX_RESULT:"):
            try:
                return {"outcome": "ran", "data": json.loads(line[len("APEX_RESULT:"):])}
            except json.JSONDecodeError:
                return {"outcome": "error", "detail": "worker returned malformed JSON"}
    if res.exit_code is not None and res.exit_code < 0:
        return {"outcome": "crash", "detail": f"signal {-res.exit_code}"}
    return {"outcome": "error", "detail": (res.stderr or "no result from worker")[-400:]}


def run_property(spec: PropertySpec, workdir: str) -> PropertyResult:
    """Execute one property over generated cases. Deterministic given the seed."""
    spec.validate()
    started = time.time()
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    cases = generate_cases(spec.seed, spec.cases)
    result = PropertyResult(name=spec.name, status="passed", seed=spec.seed, kind=spec.kind,
                            id="PR-" + hashlib.sha256(f"{spec.name}|{spec.target}|{spec.seed}".encode()).hexdigest()[:14].upper())
    for case in cases:
        result.runs += 1
        r = _run_case(spec, case, wd)
        bad = False
        why = ""
        if r["outcome"] == "timeout":
            bad, why = True, "timeout"
        elif r["outcome"] == "crash":
            bad, why = True, "process crashed"
        elif r["outcome"] == "error":
            result.status = "error"
            result.detail = str(r.get("detail", ""))[:500]
            break
        else:
            d = r["data"]
            if d.get("status") == "exception":
                if spec.kind == "no_exception":
                    bad, why = True, f"raised {d.get('type')}: {d.get('message')}"
                else:
                    result.observations.append(f"input raised {d.get('type')} (expected for malformed input)")
            elif spec.kind == "invariant" and not d.get("holds", True):
                bad, why = True, "property returned false"
            elif spec.kind == "differential" and not d.get("equal", True):
                bad, why = True, f"left={d.get('left')} right={d.get('right')}"
        if bad:
            result.status = "falsified"
            result.failing_input = case if not isinstance(case, (bytes, bytearray)) else {"__bytes__": bytes(case).hex()}
            result.has_failing_input = True
            result.detail = why
            break
    result.duration = time.time() - started
    return result


def run_properties(specs: list[PropertySpec], workdir: str) -> list[PropertyResult]:
    out = []
    for s in specs:
        try:
            out.append(run_property(s, workdir))
        except Exception as e:
            out.append(PropertyResult(name=s.name, status="unavailable", kind=s.kind, detail=f"{type(e).__name__}: {e}"))
    return out
