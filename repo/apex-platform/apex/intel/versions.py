"""Version parsing and affected-range matching with explicit uncertainty."""
from __future__ import annotations
import re
from dataclasses import dataclass
from enum import Enum


class Verdict(str, Enum):
    AFFECTED = "confirmed_affected_version"        # exact version inside an affected range
    POTENTIAL = "potentially_affected"             # inferred/uncertain version inside range, or open-ended range
    UNKNOWN = "version_unknown"
    NOT_AFFECTED = "not_affected_on_evidence"      # version outside every range (backports not considered)


_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "pre": -1}


def parse_version(v: str) -> tuple:
    """Tolerant parser: '6.4.2', '1.0-beta2', '2.1.0.1' -> comparable tuple. Raises ValueError if unparseable."""
    v = v.strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(?:[-_.]?([A-Za-z]+)[-_.]?(\d*))?", v)
    if not m:
        raise ValueError(f"unparseable version {v!r}")
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    tag = m.group(2).lower() if m.group(2) else None
    if tag is None:
        pre = (0, 0)
    elif tag in _PRE:
        pre = (_PRE[tag], int(m.group(3) or 0))
    else:
        raise ValueError(f"unknown suffix in {v!r}")
    return (tuple(nums), pre)


def cmp(a: str, b: str) -> int:
    pa, pb = parse_version(a), parse_version(b)
    return (pa > pb) - (pa < pb)


@dataclass
class Range:
    introduced: str | None = None      # inclusive; None/'0' = from the beginning
    fixed: str | None = None           # exclusive
    last_affected: str | None = None   # inclusive

    def open_ended(self) -> bool:
        return self.fixed is None and self.last_affected is None

    def contains(self, ver: str) -> bool:
        if self.introduced not in (None, "0", "") and cmp(ver, self.introduced) < 0:
            return False
        if self.fixed and cmp(ver, self.fixed) >= 0:
            return False
        if self.last_affected and cmp(ver, self.last_affected) > 0:
            return False
        return True


def match(version: str | None, version_status: str, ranges: list[Range]) -> tuple[Verdict, str]:
    """Return (verdict, human explanation). version_status: exact|inferred|uncertain|unknown."""
    if not version or version_status in ("unknown",):
        return Verdict.UNKNOWN, "no usable version evidence; no claim is made"
    if version_status == "uncertain":
        return Verdict.UNKNOWN, "conflicting version evidence; no claim is made"
    if not ranges:
        return Verdict.UNKNOWN, "advisory has no machine-readable range"
    try:
        hit = [r for r in ranges if r.contains(version)]
    except ValueError as e:
        return Verdict.UNKNOWN, f"version not comparable: {e}"
    if not hit:
        return Verdict.NOT_AFFECTED, f"version {version} is outside all advisory ranges (vendor backports not considered)"
    if any(r.open_ended() for r in hit):
        return Verdict.POTENTIAL, "range has no known fix; applicability uncertain"
    if version_status == "exact":
        r = hit[0]
        return Verdict.AFFECTED, f"version {version} (exact) is inside affected range" + (f", fixed in {r.fixed}" if r.fixed else "")
    return Verdict.POTENTIAL, f"version {version} ({version_status}) falls inside an affected range; version evidence is not exact"
