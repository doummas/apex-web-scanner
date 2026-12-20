"""Scan-to-scan comparison that never resolves findings automatically.

A finding absent from a later scan is reported as ``not_observed``.  Only a
positive verification record can change a lifecycle state, and this module does
not create one.
"""
from __future__ import annotations

from typing import Any


def _by_id(scan: dict) -> dict[str, dict]:
    return {str(f.get("id")): f for f in scan.get("findings") or [] if f.get("id")}


def _assets(scan: dict) -> dict[str, dict]:
    out = {}
    for n in (scan.get("graph") or {}).get("nodes", []) or []:
        key = f"{n.get('asset_type')}:{n.get('key')}"
        out[key] = n
    return out


def _endpoints(scan: dict) -> dict[str, dict]:
    out = {}
    for e in (scan.get("state") or {}).get("endpoints", []) or []:
        if isinstance(e, dict) and e.get("url"):
            out[f"{e.get('method', '')}:{e['url']}"] = e
    return out


def _tech(scan: dict) -> dict[str, dict]:
    out = {}
    for t in (scan.get("state") or {}).get("tech", []) or []:
        if isinstance(t, dict) and t.get("product"):
            out[str(t["product"])] = t
    return out


def compare_scans(baseline: dict, current: dict) -> dict:
    a, b = _by_id(baseline), _by_id(current)
    new, not_observed, unchanged, changed = [], [], [], []
    for fid, f in b.items():
        if fid not in a:
            new.append(_brief(f, "new"))
            continue
        old = a[fid]
        deltas = {}
        for field in ("state", "severity", "confidence", "title", "component", "cve"):
            if old.get(field) != f.get(field):
                deltas[field] = {"baseline": old.get(field), "current": f.get(field)}
        if deltas:
            item = _brief(f, "changed")
            item["changes"] = deltas
            item["baseline_state"] = old.get("state")
            changed.append(item)
        else:
            unchanged.append(_brief(f, "unchanged"))
    for fid, f in a.items():
        if fid not in b:
            item = _brief(f, "not_observed")
            item["lifecycle_note"] = ("Not observed in the later scan. This is not a resolution; "
                                      "no positive verification of remediation was recorded.")
            not_observed.append(item)

    aa, ba = _assets(baseline), _assets(current)
    at, bt = _tech(baseline), _tech(current)
    ae, be = _endpoints(baseline), _endpoints(current)
    return {
        "baseline": {k: baseline.get(k) for k in ("id", "target", "profile", "status", "started_at", "finished_at")},
        "current": {k: current.get(k) for k in ("id", "target", "profile", "status", "started_at", "finished_at")},
        "findings": {
            "new": sorted(new, key=lambda x: x["id"]),
            "changed": sorted(changed, key=lambda x: x["id"]),
            "unchanged": sorted(unchanged, key=lambda x: x["id"]),
            "not_observed": sorted(not_observed, key=lambda x: x["id"]),
            "resolved": [],
            "counts": {"baseline": len(a), "current": len(b), "new": len(new), "changed": len(changed),
                       "unchanged": len(unchanged), "not_observed": len(not_observed), "resolved": 0},
            "resolution_policy": "A finding is never marked resolved solely because a later scan did not observe it.",
        },
        "assets": {
            "added": sorted(set(ba) - set(aa)), "removed": sorted(set(aa) - set(ba)),
            "common": len(set(aa) & set(ba)),
        },
        "technologies": {
            "added": sorted(set(bt) - set(at)), "removed": sorted(set(at) - set(bt)),
            "changed": sorted(k for k in set(at) & set(bt) if at[k].get("version") != bt[k].get("version")),
        },
        "endpoints": {
            "added": sorted(set(be) - set(ae)), "removed": sorted(set(ae) - set(be)),
        },
        "coverage": {
            "baseline_executed": ((baseline.get("coverage") or {}).get("totals") or {}).get("executed"),
            "current_executed": ((current.get("coverage") or {}).get("totals") or {}).get("executed"),
            "note": "Different executed tests can explain differences; compare coverage before drawing conclusions.",
        },
    }


def _brief(f: dict, status: str) -> dict:
    return {
        "id": f.get("id"), "rule_id": f.get("rule_id"), "title": f.get("title"),
        "asset": f.get("asset"), "component": f.get("component"),
        "state": f.get("state"), "severity": f.get("severity"), "confidence": f.get("confidence"),
        "cve": f.get("cve") or [], "status": status,
        "first_seen": f.get("first_seen"),
    }
