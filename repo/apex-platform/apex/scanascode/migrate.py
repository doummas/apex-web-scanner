"""Schema migration for scan-as-code documents.

A migration is a pure function dict -> dict registered for one hop
``from_version -> to_version``. ``migrate`` finds the chain, applies it to a
deep copy, and records every hop. Downgrades, unknown versions and cycles are
refused. A migration can only rewrite shape; it never adds authorization, so
the result must still pass the normal resolver (narrowing-only inheritance)
before it can run.

Compatibility policy: additive, optional fields stay within the same
apiVersion (no migration needed). A new apiVersion is introduced only for a
breaking change, and must ship a registered migration plus a test.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Callable

from .loader import ConfigError

CURRENT = "apex.scan/v1"
_VER = re.compile(r"^apex\.scan/v(\d+)$")

Migration = Callable[[dict], dict]
_REGISTRY: dict[tuple[str, str], tuple[Migration, str]] = {}


def register(src: str, dst: str, description: str = "") -> Callable[[Migration], Migration]:
    for v in (src, dst):
        if not _VER.match(v):
            raise ValueError(f"invalid apiVersion {v!r}")
    if int(_VER.match(dst).group(1)) <= int(_VER.match(src).group(1)):  # type: ignore[union-attr]
        raise ValueError("migrations must move forward")

    def deco(fn: Migration) -> Migration:
        _REGISTRY[(src, dst)] = (fn, description)
        return fn
    return deco


@dataclass
class MigrationResult:
    document: dict
    from_version: str
    to_version: str
    steps: list[dict] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.steps)


def _chain(src: str, dst: str) -> list[tuple[str, str]]:
    path, cur, seen = [], src, {src}
    while cur != dst:
        nxt = sorted(k for k in _REGISTRY if k[0] == cur)
        if not nxt:
            raise ConfigError(f"no migration path from {src} to {dst} (stuck at {cur})")
        hop = max(nxt, key=lambda k: int(_VER.match(k[1]).group(1)))  # type: ignore[union-attr]
        if int(_VER.match(hop[1]).group(1)) > int(_VER.match(dst).group(1)):  # type: ignore[union-attr]
            raise ConfigError(f"no migration path from {src} to {dst}")
        if hop[1] in seen:
            raise ConfigError("migration cycle detected")
        seen.add(hop[1])
        path.append(hop)
        cur = hop[1]
    return path


def migrate(doc: dict, target: str = CURRENT) -> MigrationResult:
    if not isinstance(doc, dict):
        raise ConfigError("configuration root must be a mapping")
    src = doc.get("apiVersion")
    if not isinstance(src, str) or not _VER.match(src):
        raise ConfigError(f"missing or unrecognised apiVersion {src!r}")
    if not _VER.match(target):
        raise ConfigError(f"invalid target apiVersion {target!r}")
    sn, tn = int(_VER.match(src).group(1)), int(_VER.match(target).group(1))  # type: ignore[union-attr]
    if sn > tn:
        raise ConfigError(f"refusing to downgrade {src} to {target}")
    out = copy.deepcopy(doc)
    res = MigrationResult(out, src, target)
    if src == target:
        return res
    for a, b in _chain(src, target):
        fn, desc = _REGISTRY[(a, b)]
        out = fn(out)
        if not isinstance(out, dict):
            raise ConfigError(f"migration {a}->{b} returned a non-mapping")
        out["apiVersion"] = b
        res.steps.append({"from": a, "to": b, "description": desc})
    res.document = out
    return res


def available() -> list[dict]:
    return [{"from": a, "to": b, "description": d} for (a, b), (_f, d) in sorted(_REGISTRY.items())]
