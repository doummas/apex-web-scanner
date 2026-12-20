"""Run real scans against the local lab and write the resulting reports to examples/. Nothing here is hand-written."""
import asyncio, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apex import quality
from apex.lab.apps import LabServer
from apex.reporting import render, build
from apex.reporting.model import TEMPLATES
from apex.scanner import run_scan
from apex.db import make_engine
import tempfile

EX = ROOT / "examples"; EX.mkdir(exist_ok=True)
FIX = ROOT / "apex/lab/fixtures"


async def main():
    eng = make_engine(f"sqlite:///{tempfile.mkdtemp()}/ex.db")
    runs = [("lab-vulnerable-web", "vuln", "web"), ("lab-clean-web", "clean", "web"), ("lab-wordpress-vulnerable", "wp-vuln", "wordpress"), ("lab-wordpress-clean", "wp-clean", "wordpress")]
    primary = None
    for name, kind, prof in runs:
        with LabServer(kind) as s:
            r = await run_scan(s.url, quality._scope(), prof, {"offline": True, "advisory_file": str(FIX / "advisories.json"), "latest_core": "6.5.0"}, engine=eng)
        for fmt, ext in (("json", "json"), ("md", "md"), ("html", "html"), ("sarif", "sarif"), ("pdf", "pdf")):
            body, _ = render(r, fmt)
            (EX / f"{name}.{ext}").write_bytes(body if isinstance(body, bytes) else body.encode())
        if name == "lab-vulnerable-web":
            primary = r
            for fmt, ext in (("csv", "csv"), ("docx", "docx")):
                body, _ = render(r, fmt)
                (EX / f"{name}.{ext}").write_bytes(body if isinstance(body, bytes) else body.encode())
        print(name, len(r["findings"]), r["status"])

    # Exercise every report template and both rich export formats against a
    # real laboratory scan.  Domain-specific templates with no matching data
    # explicitly report that absence rather than inventing an assessment.
    assert primary is not None
    tdir = EX / "templates"; tdir.mkdir(exist_ok=True)
    manifest = []
    finding_id = (primary.get("findings") or [{}])[0].get("id")
    for tid, tname in TEMPLATES.items():
        fid = finding_id if tid == "finding" else None
        b = build(primary, tid, fid)
        for fmt in ("html", "pdf"):
            body, _ = render(primary, fmt, tid, fid)
            (tdir / f"{tid}.{fmt}").write_bytes(body if isinstance(body, bytes) else body.encode())
        manifest.append({"template": tid, "name": tname, "findings_included": len(b["findings"]),
                         "quality_passed": b["quality"]["passed"], "quality_errors": b["quality"]["errors"],
                         "sections": b["sections"]})
        print("template", tid, len(b["findings"]), b["quality"]["passed"])
    (tdir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    res = await quality.evaluate()
    (EX / "lab-quality-evaluation.json").write_text(json.dumps(res, indent=2))
    (EX / "lab-quality-evaluation.txt").write_text(quality.format_table(res) + "\n")

asyncio.run(main())
