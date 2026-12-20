"""Append-only analyst review dispositions.

A review records what an analyst decided about one finding instance.  It is not
a detector verdict, does not rewrite evidence, and does not remove the finding
from reports or counts.  This prevents one rejection from silently suppressing a
rule everywhere.
"""
from __future__ import annotations
import json
import time
from sqlalchemy import text
from sqlalchemy.engine import Engine
from .core.findings import ReviewDisposition
from .db import audit

ALLOWED_SCOPES = {"instance"}


class ReviewError(ValueError):
    pass


def add_review(engine: Engine, scan_id: str, finding_id: str, reviewer: str,
               disposition: str, reason: str, scope: str = "instance") -> dict:
    try:
        disp = ReviewDisposition(disposition)
    except ValueError as exc:
        raise ReviewError(f"unknown disposition: {disposition}") from exc
    reviewer = reviewer.strip()
    reason = reason.strip()
    if len(reviewer) < 2:
        raise ReviewError("reviewer must be at least 2 characters")
    if len(reason) < 3:
        raise ReviewError("a short reason is required for an analyst disposition")
    if scope not in ALLOWED_SCOPES:
        raise ReviewError("reviews are instance-scoped; global or rule-wide suppression is not supported")
    with engine.begin() as c:
        row = c.execute(text("SELECT body_json FROM findings WHERE scan_id=:s AND id=:f"),
                        {"s": scan_id, "f": finding_id}).first()
        if not row:
            raise ReviewError("finding not found in this scan")
        now = time.time()
        r = c.execute(text("""INSERT INTO finding_reviews(scan_id,finding_id,reviewer,disposition,reason,scope,created_at)
                              VALUES (:s,:f,:r,:d,:why,:sc,:t)"""),
                      {"s": scan_id, "f": finding_id, "r": reviewer, "d": disp.value,
                       "why": reason, "sc": scope, "t": now})
        rid = r.lastrowid
        body = json.loads(row[0])
        body["review_disposition"] = disp.value
        c.execute(text("UPDATE findings SET body_json=:b WHERE scan_id=:s AND id=:f"),
                  {"b": json.dumps(body), "s": scan_id, "f": finding_id})
    audit(engine, scan_id, "finding_reviewed",
          {"finding_id": finding_id, "review_id": rid, "reviewer": reviewer,
           "disposition": disp.value, "scope": scope, "state_unchanged": True})
    return {"id": rid, "scan_id": scan_id, "finding_id": finding_id, "reviewer": reviewer,
            "disposition": disp.value, "reason": reason, "scope": scope, "created_at": now}


def list_reviews(engine: Engine, scan_id: str, finding_id: str | None = None) -> list[dict]:
    q = "SELECT id,scan_id,finding_id,reviewer,disposition,reason,scope,created_at FROM finding_reviews WHERE scan_id=:s"
    params: dict = {"s": scan_id}
    if finding_id:
        q += " AND finding_id=:f"
        params["f"] = finding_id
    q += " ORDER BY id"
    with engine.connect() as c:
        return [dict(r) for r in c.execute(text(q), params).mappings()]
