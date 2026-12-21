"""Differential SQL injection detection engine.

Techniques (all bounded, no data extraction, no stacked queries):
* error-based: a database error signature appears for a quote probe but not in
  the baseline or a benign control, on two repeated probes;
* boolean-based differential: a true condition matches the baseline and benign
  control while a false condition produces a materially different response, on
  two repeated rounds;
* time-based differential: repeated paired measurements comparing baseline,
  non-sleeping control and sleeping payload; every round must show the delay
  and baseline jitter must be small. A single slow response never counts.

Every conclusion is POTENTIAL except when the rule policy permits confirmation;
a database error message alone is never treated as confirmed injection.
"""
from __future__ import annotations

import asyncio
import re
import statistics
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..core.baseline import capture as capture_baseline, similarity
from ..core.client import TargetThrottled
from ..core.context import ScanContext
from ..core.findings import Confidence, Evidence, Finding, Severity, State
from ..core.scope import EmergencyStop, OutOfScope, ScopeViolation
from .insertions import discover_points

SQL_ERROR_SIGS: list[tuple[str, re.Pattern]] = [
    ("MySQL", re.compile(r"you have an error in your sql syntax|check the manual that corresponds to your|warning:\s*mysql|mysqli?_", re.I)),
    ("PostgreSQL", re.compile(r"pg_query\(\)|postgresql.*error|unterminated quoted string at or near|syntax error at or near", re.I)),
    ("MSSQL", re.compile(r"microsoft ole db provider for sql server|unclosed quotation mark after the character string|incorrect syntax near|sqlserver jdbc", re.I)),
    ("Oracle", re.compile(r"ORA-\d{5}|quoted string not properly terminated", re.I)),
    ("SQLite", re.compile(r"sqlite3?\.(operational|programming)error|near \".*\": syntax error", re.I)),
    ("generic", re.compile(r"SQLSTATE\[|syntax error in your sql", re.I)),
]
# Backwards-compatible union pattern (old checks.py export).
SQL_ERR = re.compile("(" + "|".join(rx.pattern for _, rx in SQL_ERROR_SIGS) + ")", re.I)
_MATERIAL_DIFF = 0.93


def fingerprint_sql_error(text: str) -> tuple[str, str] | None:
    """Return (database family, matched snippet) when a DB error signature is present."""
    for family, rx in SQL_ERROR_SIGS:
        m = rx.search(text or "")
        if m:
            return family, m.group(0)[:80]
    return None


def _origin(url: str) -> str:
    sp = urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}"


def _with_param(url: str, key: str, value: str) -> str:
    sp = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True) if k != key] + [(key, value)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q, safe="<>\"'"), ""))


def _ev(resp, summary: str, extra: str = "") -> Evidence:
    return Evidence(kind="http_exchange", summary=summary,
                    detail=f"HTTP {resp.status} {resp.url}\n{extra}".strip(), source=resp.url)


async def _get(ctx: ScanContext, url: str):
    try:
        return await ctx.client.get(url)
    except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
        raise
    except TargetThrottled as e:
        ctx.note_throttle(str(e))
        return None
    except Exception:
        return None


def candidate_points(endpoints: list[dict], limit: int = 20) -> list:
    """GET query insertion points from the shared insertion-point engine."""
    points = discover_points(endpoints or [], max_points=400)
    out, seen = [], set()
    for p in points:
        if p.location != "query" or p.method != "GET" or not p.name:
            continue
        key = (urlsplit(p.url).path, p.name)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
        if len(out) >= limit:
            break
    return out


async def _test_point(ctx: ScanContext, point, *, sleep_s: float, allow_timing: bool) -> dict:
    url, p, orig = point.url, point.name, (point.value or "1")
    base = await capture_baseline(ctx, url, samples=2)
    if base is None:
        return {"baseline_failed": True, "findings": [], "timing_tested": False, "inconclusive": False}
    findings: list[Finding] = []
    inconclusive = False
    timing_tested = False
    component = f"{urlsplit(url).path}?{p}"
    asset = _origin(url)

    ctl = await _get(ctx, _with_param(url, p, orig + "apexcontrol"))
    if ctl is None:
        return {"baseline_failed": False, "findings": [], "timing_tested": False, "inconclusive": True}

    # ---- 1. error-based differential -----------------------------------
    ctl_sig = fingerprint_sql_error(ctl.text)
    base_sig = fingerprint_sql_error(base.text)
    if not ctl_sig and not base_sig:
        probes = []
        for _ in range(2):
            r = await _get(ctx, _with_param(url, p, orig + "'"))
            if r is None:
                probes = []
                break
            probes.append(r)
        sigs = [fingerprint_sql_error(r.text) for r in probes]
        if len(probes) == 2 and all(sigs) and sigs[0][0] == sigs[1][0]:
            family, snippet = sigs[0]
            evs = [
                Evidence(kind="http_exchange", summary="Baseline response has no SQL error signature",
                         detail=f"stable={base.stable} similarity={base.similarity:.2f}; HTTP {base.status}",
                         source=url, independent_key=f"sqli:baseline:{component}"),
                Evidence(kind="http_exchange", summary="Benign control value has no SQL error signature",
                         detail=f"control value appended without SQL metacharacters; HTTP {ctl.status}",
                         source=ctl.url, independent_key=f"sqli:control:{component}"),
            ]
            for idx, r in enumerate(probes, 1):
                evs.append(Evidence(kind="http_exchange", summary=f"error signature on quote probe {idx}: {snippet}",
                                    detail=f"HTTP {r.status}; repeated probe checks reproducibility",
                                    source=r.url, independent_key=f"sqli:error-{idx}:{component}"))
            findings.append(Finding(
                rule_id="WEB-SQLI-001", title=f"SQL error message triggered via '{p}' ({family})", asset=asset,
                component=component, category="injection",
                observation=(f"A trailing single quote produced a {family} database error signature on two repeated probes; "
                             "the baseline and a benign control did not. This is an error-based injection signal, "
                             "not proof that data can be extracted."),
                evidence=evs, state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.HIGH,
                tags=["error-based", "error-signature"],
                quality_context={"baseline_stable": base.stable, "control": "clean", "interference": base.interference},
                limitations=("Baseline responses were unstable between samples. " if not base.stable else "") +
                            "No data extraction or stacked query was attempted."))

    # ---- 2. boolean-based differential ---------------------------------
    if not findings and base.stable:
        true_url = _with_param(url, p, orig + "' AND '1'='1")
        false_url = _with_param(url, p, orig + "' AND '1'='2")
        quote_url = _with_param(url, p, orig + "'")
        rounds = []
        for _ in range(2):
            rt = await _get(ctx, true_url)
            rq = await _get(ctx, quote_url)
            rf = await _get(ctx, false_url)
            if rt is None or rq is None or rf is None:
                rounds = []
                break
            rounds.append((rt, rq, rf))
        if len(rounds) == 2:
            ok_rounds = []
            for rt, rq, rf in rounds:
                # A quote-only control suppresses apps that fail on any quote.
                # Short HTML pages keep a high SequenceMatcher ratio even when
                # the message changes, so the material-difference threshold is
                # 0.93: an echoed value changed by one character scores ~0.98,
                # while a different result/error message scores below 0.90.
                true_close = similarity(rt.text, base.text) >= 0.85
                false_differs = (similarity(rf.text, base.text) < _MATERIAL_DIFF
                                 and similarity(rf.text, rt.text) < _MATERIAL_DIFF)
                quote_ctl_differs = similarity(rq.text, rf.text) < _MATERIAL_DIFF
                no_error = not any(fingerprint_sql_error(x.text) for x in (ctl, rt, rq, rf))
                ok_rounds.append(true_close and false_differs and quote_ctl_differs and no_error)
            if all(ok_rounds):
                rt, rq, rf = rounds[0]
                evs = [
                    Evidence(kind="http_exchange", summary="Baseline captured; benign control matches baseline",
                             detail=f"stable={base.stable} similarity={base.similarity:.2f}; HTTP {base.status}/{ctl.status}",
                             source=url, independent_key=f"sqli:bool-baseline:{component}"),
                    Evidence(kind="http_exchange", summary="True condition response stays close to baseline",
                             detail=f"similarity={similarity(rt.text, base.text):.2f}; HTTP {rt.status}",
                             source=rt.url, independent_key=f"sqli:bool-true:{component}"),
                    Evidence(kind="http_exchange", summary="False condition response differs materially",
                             detail=f"similarity_to_baseline={similarity(rf.text, base.text):.2f}; "
                                    f"similarity_to_true={similarity(rf.text, rt.text):.2f}; "
                                    f"similarity_to_quote_control={similarity(rf.text, rq.text):.2f}; HTTP {rf.status}",
                             source=rf.url, independent_key=f"sqli:bool-false:{component}"),
                ]
                findings.append(Finding(
                    rule_id="WEB-SQLI-001", title=f"Boolean-based SQL injection differential via '{p}'", asset=asset,
                    component=component, category="injection",
                    observation=("A tautology payload ('1'='1') stayed close to the baseline and benign control, "
                                 "while a contradiction ('1'='2') produced a materially different response than the tautology, "
                                 "the baseline and a quote-only control, in two repeated rounds. No data was extracted."),
                    evidence=evs, state=State.POTENTIAL, confidence=Confidence.HIGH, severity=Severity.HIGH,
                    tags=["boolean-differential"],
                    quality_context={"baseline_stable": True, "control": "clean", "interference": base.interference},
                    limitations="Response-shape differential only; database engine and data are not identified."))

    # ---- 3. time-based differential ------------------------------------
    if not findings and allow_timing and re.fullmatch(r"\d{1,10}", orig or ""):
        timing_tested = True
        pay_url = _with_param(url, p, f"{orig}' AND SLEEP({sleep_s:g})-- ")
        ctl_url = _with_param(url, p, f"{orig}' AND '1'='1'-- ")
        bases: list[float] = []
        ctls: list[float] = []
        pays: list[float] = []
        for _ in range(3):
            rb = await _get(ctx, url)
            rc = await _get(ctx, ctl_url)
            rp = await _get(ctx, pay_url)
            if rb is None or rc is None or rp is None:
                bases = []
                break
            bases.append(rb.elapsed)
            ctls.append(rc.elapsed)
            pays.append(rp.elapsed)
        if len(bases) == 3:
            jitter = max(bases) - min(bases)
            paired = [pay - b for pay, b in zip(pays, bases)]
            ctl_delay = statistics.median(ctls) - statistics.median(bases)
            max_jitter = max(0.25, 0.5 * sleep_s)
            delayed = (statistics.median(paired) >= 0.75 * sleep_s
                       and min(paired) >= 0.5 * sleep_s
                       and ctl_delay < 0.5 * sleep_s
                       and jitter < max_jitter)
            if delayed:
                evs = [
                    Evidence(kind="http_exchange",
                             summary=f"Repeated paired timing: payload median delay {statistics.median(paired):.2f}s",
                             detail=(f"baseline={[round(x, 3) for x in bases]}; control={[round(x, 3) for x in ctls]}; "
                                     f"payload={[round(x, 3) for x in pays]}; sleep={sleep_s:g}s; jitter={jitter:.3f}s"),
                             source=url, independent_key=f"sqli:time:{component}"),
                    Evidence(kind="http_exchange", summary="Non-sleeping control did not delay",
                             detail=f"control median delay {ctl_delay:.3f}s", source=ctl_url,
                             independent_key=f"sqli:time-control:{component}"),
                ]
                findings.append(Finding(
                    rule_id="WEB-SQLI-001", title=f"Time-based SQL injection differential via '{p}'", asset=asset,
                    component=component, category="injection",
                    observation=(f"Three paired measurements showed the SLEEP({sleep_s:g}) payload delayed every response "
                                 f"(median +{statistics.median(paired):.2f}s) while the non-sleeping control and baseline did not; "
                                 "baseline jitter was small."),
                    evidence=evs, state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.HIGH,
                    tags=["timing-differential"],
                    quality_context={"baseline_stable": True, "control": "clean", "interference": base.interference},
                    limitations="Timing can be affected by caching or load; repeated paired measurement reduces but does not remove that risk."))
            elif jitter >= max_jitter or ctl_delay >= 0.5 * sleep_s:
                inconclusive = True
        else:
            inconclusive = True
    return {"baseline_failed": False, "findings": findings, "timing_tested": timing_tested,
            "inconclusive": inconclusive}


async def run(ctx: ScanContext, endpoints: list[dict], limit: int = 20) -> None:
    tid = "WEB-SQLI-001"
    if not ctx.test_allowed(tid):
        return
    cands = candidate_points(endpoints, limit)
    if not cands:
        ctx.mark(tid, "not_applicable", "no parameterised GET insertion points")
        return
    try:
        sleep_s = float(ctx.options.get("sqli_sleep_seconds", 2.0) or 2.0)
    except (TypeError, ValueError):
        sleep_s = 2.0
    if not 0 < sleep_s <= 10:
        sleep_s = 2.0
    timing_limit = max(0, int(ctx.options.get("sqli_timing_candidates", 2)))
    tested = findings = timing_tested = inconclusive_count = 0
    for point in cands:
        res = await _test_point(ctx, point, sleep_s=sleep_s, allow_timing=timing_tested < timing_limit)
        if res["baseline_failed"]:
            continue
        tested += 1
        if res["timing_tested"]:
            timing_tested += 1
        if res["inconclusive"]:
            inconclusive_count += 1
        for f in res["findings"]:
            ctx.report(f)
            findings += 1
    if tested == 0:
        ctx.mark(tid, "inconclusive", "baseline request failed for every insertion point")
    elif findings:
        ctx.mark(tid, "executed", "", findings)
    elif inconclusive_count:
        ctx.mark(tid, "inconclusive",
                 f"{inconclusive_count} assessment(s) had unstable timing or missing control responses; absence of a signal is not proof")
    else:
        ctx.mark(tid, "executed", "", 0)
