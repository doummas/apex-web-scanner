"""Measure report-model construction and export on a persisted scan.

Usage:
    python scripts/benchmark_reporting.py [--scan-id ID] [--template technical] [--runs 3] [--json]

This is a regression measurement for the reporting engine only.  It performs no
network access, changes no stored record, and makes no scanner-capacity claim.
A PDF or DOCX format is reported as unavailable when its optional dependency is
absent; it is never timed as a successful export.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import text

from apex import __version__
from apex.config import get_settings
from apex.db import make_engine
from apex.reporting import FORMATS, build, render
from apex.store import load_scan


def _default_scan(engine) -> str | None:
    with engine.connect() as c:
        row = c.execute(text("""
            SELECT scan_id, COUNT(*) AS n FROM findings
            GROUP BY scan_id ORDER BY n DESC LIMIT 1
        """)).first()
    return row[0] if row else None


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark report build and export on one persisted scan.")
    parser.add_argument("--scan-id", help="persisted scan identifier; defaults to the scan with most findings")
    parser.add_argument("--template", default="technical", help="report template (default: technical)")
    parser.add_argument("--runs", type=int, default=3, help="timed repetitions per format (default: 3)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be at least 1")

    engine = make_engine()
    scan_id = args.scan_id or _default_scan(engine)
    if not scan_id:
        print("No persisted scan is available to benchmark.", file=sys.stderr)
        return 2
    scan = load_scan(engine, scan_id)
    if not scan:
        print(f"Unknown scan: {scan_id}", file=sys.stderr)
        return 2

    # Build once outside the timed loop so import and first-use costs are not
    # mixed into the steady-state timings.
    built = build(scan, args.template)
    result = {
        "app_version": __version__,
        "scan_id": scan_id,
        "template": args.template,
        "runs": args.runs,
        "findings": len(built.get("findings") or []),
        "database": get_settings().database_url.split("?", 1)[0],
        "formats": {},
        "note": "Reporting-engine regression measurement on persisted data; not scanner capacity.",
    }
    for fmt in FORMATS:
        times: list[float] = []
        size = 0
        error = None
        for _ in range(args.runs):
            started = time.perf_counter()
            try:
                body, _media = render(scan, fmt, template=args.template)
            except RuntimeError as exc:
                error = str(exc)
                break
            times.append(time.perf_counter() - started)
            size = len(body)
        if error:
            result["formats"][fmt] = {"available": False, "reason": error}
            continue
        result["formats"][fmt] = {
            "available": True,
            "median_seconds": round(statistics.median(times), 4),
            "min_seconds": round(min(times), 4),
            "max_seconds": round(max(times), 4),
            "bytes": size,
        }

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"APEX {result['app_version']} reporting benchmark")
    print(f"Scan {scan_id} | template {args.template} | findings {result['findings']} | runs {args.runs}")
    print(f"Database {result['database']}")
    print("")
    print(f"{'Format':8} {'Median':>10} {'Min':>10} {'Max':>10} {'Bytes':>12}")
    for fmt, row in result["formats"].items():
        if not row["available"]:
            print(f"{fmt:8} unavailable: {row['reason']}")
            continue
        print(f"{fmt:8} {row['median_seconds']:>9.4f}s {row['min_seconds']:>9.4f}s "
              f"{row['max_seconds']:>9.4f}s {row['bytes']:>12}")
    print("")
    print(result["note"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
