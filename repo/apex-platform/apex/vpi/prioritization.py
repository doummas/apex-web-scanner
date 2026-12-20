"""Transparent VPI prioritization.

The score is a deterministic sum of declared factors. It is an ordering aid, not
a probability and not a severity rating. Popularity, bounty amount and social
metrics are deliberately not inputs. Confirmed published vulnerability records,
research hypotheses and derived patterns keep their own labels and are never
merged into one "confirmed" count.
"""
from __future__ import annotations

import datetime as _dt
import time

SEV_WEIGHT = {"critical": 25, "high": 20, "medium": 12, "low": 5, "info": 1, "unknown": 2}
CONF_WEIGHT = {"high": 5, "medium": 3, "low": 1}
KIND_LABEL = {
    "confirmed_vulnerability": "Published vulnerability record",
    "research_hypothesis": "Research hypothesis",
    "potential_pattern": "Potential pattern",
}
WEIGHTS = {"recency": 20, "severity": 25, "exploitability": 15, "prevalence": 10, "technology_relevance": 15, "confidence": 5, "coverage_gap": 10}


def _age_days(disclosure_date: str | None, now: float) -> float | None:
    if not disclosure_date:
        return None
    text = str(disclosure_date)[:10]
    try:
        d = _dt.date.fromisoformat(text)
    except ValueError:
        return None
    today = _dt.datetime.fromtimestamp(now, _dt.timezone.utc).date()
    return max(0.0, (today - d).days)


def prioritize(rows: list[dict], *, now: float | None = None, scanned_products: list[str] | None = None) -> list[dict]:
    now = time.time() if now is None else now
    scanned = [s.lower() for s in (scanned_products or []) if s]
    out = []
    for row in rows:
        parts: dict[str, float] = {}
        reasons: list[str] = []
        age = _age_days(row.get("disclosure_date"), now)
        if age is None:
            parts["recency"] = 0.0
            reasons.append("recency: no disclosure date recorded")
        else:
            rec = max(0.0, WEIGHTS["recency"] - (age / 7.0) * 2.0)
            rec = min(WEIGHTS["recency"], rec)
            parts["recency"] = round(rec, 2)
            reasons.append(f"recency: {age:.0f} day(s) since disclosure")
        sev = str(row.get("severity") or "unknown").lower()
        parts["severity"] = float(SEV_WEIGHT.get(sev, 2))
        reasons.append(f"severity: {sev} (source score mapped to {parts['severity']:.0f}/25; not a probability)")
        exploit = 0.0
        if row.get("kev"):
            exploit += 10.0
            reasons.append("exploitability: listed in CISA KEV (observed exploitation evidence)")
        if row.get("ransomware"):
            exploit += 3.0
            reasons.append("exploitability: known ransomware campaign use recorded by source")
        try:
            cvss = float(row.get("cvss")) if row.get("cvss") is not None else None
        except (TypeError, ValueError):
            cvss = None
        if cvss is not None:
            exploit = max(exploit, min(10.0, cvss))
            reasons.append(f"exploitability: published CVSS base {cvss:g}")
        parts["exploitability"] = round(min(WEIGHTS["exploitability"], exploit), 2)
        n = int(row.get("report_count_same_cause") or 1)
        parts["prevalence"] = round(min(float(WEIGHTS["prevalence"]), max(0.0, float(n - 1) * 2.5)), 2)
        reasons.append(f"prevalence: {n} record(s) share this root-cause pattern")
        if scanned:
            rel = bool(row.get("product_relevance"))
            parts["technology_relevance"] = float(WEIGHTS["technology_relevance"]) if rel else 0.0
            reasons.append("technology relevance: " + ("affected product overlaps scanned assets" if rel else "no overlap with scanned assets"))
        else:
            parts["technology_relevance"] = 0.0
            reasons.append("technology relevance: no scanned asset inventory supplied")
        parts["confidence"] = float(CONF_WEIGHT.get(str(row.get("confidence") or "low"), 1))
        reasons.append(f"confidence: {row.get('confidence') or 'low'} (ordinal)")
        parts["coverage_gap"] = 0.0 if row.get("has_active_rule") else float(WEIGHTS["coverage_gap"])
        reasons.append("coverage: active rule exists" if row.get("has_active_rule") else "coverage: no active APEX rule for this manifestation")
        total = round(sum(parts.values()), 2)
        kind = row.get("evidence_level") or "research_hypothesis"
        out.append({**row, "evidence_kind": kind, "evidence_label": KIND_LABEL.get(kind, kind),
                    "priority_score": total, "priority_breakdown": parts, "priority_reasons": reasons,
                    "priority_max": sum(WEIGHTS.values()),
                    "note": "Ordering aid only. Bounty amounts and popularity are not inputs. A research hypothesis is not a confirmed vulnerability."})
    out.sort(key=lambda r: (-r["priority_score"], str(r.get("disclosure_date") or ""), str(r.get("id") or "")))
    return out
