/* APEX Vulnerability Intelligence workspace. Vanilla ES2020, no build step.
   Every value shown here comes from the persisted VPI API for the current tenant. */
(function () {
  "use strict";

  const TABS = [
    ["overview", "Overview"],
    ["reports", "Intelligence"],
    ["patterns", "Root-cause patterns"],
    ["coverage", "Detection coverage"],
    ["proposals", "Rule proposals"],
    ["tests", "Regression tests"],
    ["graph", "Relationship graph"],
    ["history", "Pipeline history"],
  ];
  const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
  const CONFIDENCES = ["high", "medium", "low"];
  const ENGINE_NAMES = {
    A: "Authorization Drift", B: "Parser & Resource Complexity", C: "Content & Trust Boundary",
    D: "Protocol & Canonicalization", E: "Business Logic & Concurrency", F: "Patch Regression",
  };
  const state = {
    tab: "overview",
    filters: { q: "", vuln_type: "", cwe: "", technology: "", severity: "", source: "", confidence: "", date_from: "", date_to: "" },
    patterns: null,
    graphFocus: "",
  };

  const escAttr = s => esc(s);

  function option(value, label, current) {
    return `<option value="${escAttr(value)}"${value === current ? " selected" : ""}>${esc(label)}</option>`;
  }

  function kindBadge(kind) {
    const k = String(kind || "unknown");
    return `<span class="badge ${k === "confirmed_vulnerability" ? "published" : k}">${esc(k.replace(/_/g, " "))}</span>`;
  }

  function kindShort(kind) {
    const k = String(kind || "unknown");
    const label = { confirmed_vulnerability: "Published", research_hypothesis: "Research", potential_pattern: "Pattern" }[k] || k.replace(/_/g, " ");
    return `<span class="badge ${k === "confirmed_vulnerability" ? "published" : k}" title="${escAttr(k.replace(/_/g, " "))}">${esc(label)}</span>`;
  }

  function pct(v) { return (Number(v || 0) * 100).toFixed(1) + "%"; }

  function testSummary(t) {
    if (!t) return `<span class="muted">Not tested</span>`;
    return `<span class="status ${esc(t.status)}">${esc(t.status)}</span> <span class="mono">TPR ${pct(t.tpr)} · FPR ${pct(t.fpr)} · FNR ${pct(t.fnr)}</span>`;
  }

  function tabNav() {
    return `<div class="segmented vpi-tabs" role="tablist" aria-label="Vulnerability intelligence sections">${TABS.map(([id, label]) =>
      `<button type="button" role="tab" aria-selected="${state.tab === id}" data-vpi-tab="${id}" class="${state.tab === id ? "active" : ""}">${esc(label)}</button>`).join("")}</div>`;
  }

  function wireTabs() {
    document.querySelectorAll("[data-vpi-tab]").forEach(b => {
      b.onclick = () => { state.tab = b.dataset.vpiTab; document.querySelectorAll("[data-vpi-tab]").forEach(x => { x.classList.toggle("active", x === b); x.setAttribute("aria-selected", x === b ? "true" : "false"); }); loadTab(); };
    });
  }

  async function loadTab() {
    const host = document.querySelector("#vpiTab");
    if (!host) return;
    host.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading VPI records…</span></div>`;
    try {
      if (state.tab === "overview") host.innerHTML = await overviewTab();
      else if (state.tab === "reports") { await reportsTab(); }
      else if (state.tab === "patterns") host.innerHTML = await patternsTab();
      else if (state.tab === "coverage") host.innerHTML = await coverageTab();
      else if (state.tab === "proposals") host.innerHTML = await proposalsTab();
      else if (state.tab === "tests") host.innerHTML = await testsTab();
      else if (state.tab === "graph") host.innerHTML = await graphTab();
      else if (state.tab === "history") host.innerHTML = await historyTab();
      wireTabActions();
    } catch (e) {
      host.innerHTML = errorState(e.message || String(e));
    }
  }

  async function overviewTab() {
    const ov = await api("/vpi/overview");
    const c = ov.counts || {};
    const cov = ov.catalog_coverage || {};
    const bySev = Object.entries(ov.by_severity || {}).map(([k, v]) => ({ label: titleCase(k), value: v, cls: k === "unknown" ? "" : k }));
    const byEngine = Object.entries(ov.by_engine || {}).map(([k, v]) => ({ label: `${k} · ${ENGINE_NAMES[k] || k}`, value: v }));
    const bySource = Object.entries(ov.by_source || []).map(([k, v]) => ({ label: k, value: v }));
    const trends = ov.trends || [];
    const priority = await api("/vpi/prioritized");
    const findings = await api("/vpi/findings?limit=20");
    const latest = ov.latest_reports || [];
    const props = ov.proposals || [];
    const trendChart = trends.length
      ? columnChart(trends.map(t => t.date.slice(5)), trends.map(t => t.count), { label: "Disclosed vulnerability records per day", height: 230 })
      : `<p class="empty">No dated disclosures are stored yet.</p>`;
    const recentTests = ov.recent_tests || [];
    return `
      <div class="callout research section"><b>Intelligence-to-detection pipeline.</b> Public records are normalized into root-cause patterns, grouped, checked for coverage gaps and turned into deterministic rule proposals. Automated analysis stops at <code>pending_review</code>. A named human reviewer must approve a rule before it becomes active. Summaries stay marked <code>reported_summary_unverified</code>.</div>
      <div class="grid grid-main-side section">
        <div class="card"><div class="chart-head"><div><h3>Latest disclosed vulnerability records</h3><div class="chart-sub">Newest by disclosure date, from persisted source records</div></div><button class="btnlink" type="button" data-vpi-go="reports">Open intelligence</button></div>
          ${latest.length ? tbl(["Record", "Class / severity", "Evidence"], latest.slice(0, 8).map(r => [
            { h: `<b>${esc(r.title)}</b>${r.cve_id ? `<div class="muted mono">${esc(r.cve_id)}</div>` : ""}<div class="muted">${esc(dateOnly(r.disclosure_date))} · ${esc(r.source_id)} · ${esc(r.external_id)}${r.synthetic ? " · synthetic" : ""}</div>`, v: r.title },
            { h: `<span class="mono">${esc(r.vulnerability_class || "unclassified")}</span><div>${sev(r.severity)}${r.kev ? ` <span class="badge critical">KEV</span>` : ""}</div>`, v: r.vulnerability_class || "unclassified" },
            { h: `${kindShort(r.evidence_level)}<div>${confidence(r.confidence)}</div>`, v: r.evidence_level },
          ]), { empty: "No vulnerability records are stored. Ingest a public source to begin.", cls: "responsive vpi-table vpi-latest" }) : emptyState("No intelligence yet", "No VPI records are stored for this tenant. Ingest the synthetic sample for an offline demonstration, or a configured official source.", "", "radar")}
        </div>
        <div class="stack">
          <div class="card"><div class="chart-head"><div><h3>Coverage of the built-in pattern catalogue</h3><div class="chart-sub">Derived from active versioned rules only</div></div></div>
            <div class="meta-list"><div><span>Built-in patterns</span><span>${num(cov.catalog_patterns)}</span></div><div><span>Active rules</span><span>${num(cov.active_rules)}</span></div><div><span>Catalog patterns covered</span><span>${num(cov.covered_catalog_patterns)} (${esc(cov.percent_of_catalog_covered)}%)</span></div><div><span>Uncovered</span><span>${num((cov.uncovered_catalog_patterns || []).length)}</span></div></div>
            <p class="muted" style="font-size:12px;line-height:1.6;margin-top:10px">${esc(cov.note || "")}</p>
          </div>
          <div class="card"><div class="chart-head"><div><h3>Rule approval queue</h3></div><button class="btnlink" type="button" data-vpi-go="proposals">Review queue</button></div>
            ${props.length ? props.slice(0, 6).map(p => `<div class="check-row"><span class="check-mark ${p.status === "published" ? "pass" : "warn"}">·</span><span>${esc(p.rule_id)} · ${esc(p.name)}<span class="check-detail">${esc(p.status.replace(/_/g, " "))}</span></span></div>`).join("") : `<p class="empty">No rule proposals. Run gap analysis to create proposals for uncovered patterns.</p>`}
          </div>
          <div class="card"><div class="chart-head"><div><h3>Recent regression measurements</h3></div><button class="btnlink" type="button" data-vpi-go="tests">All tests</button></div>
            ${recentTests.length ? recentTests.slice(0, 5).map(t => `<div class="check-row"><span class="check-mark ${t.status === "pass" ? "pass" : "warn"}">·</span><span class="mono">${esc(t.rule_id)}</span><span>${testSummary(t)}</span></div>`).join("") : `<p class="empty">No regression fixtures have been run for proposals yet.</p>`}
          </div>
        </div>
      </div>
      <div class="grid grid-2 section">
        <div class="card chart-card"><div class="chart-head"><div><h3>Disclosures over time</h3><div class="chart-sub">Records stored, by disclosure date</div></div></div>${trendChart}</div>
        <div class="card chart-card"><div class="chart-head"><div><h3>Records by engine</h3><div class="chart-sub">Mapped during normalization; not a vulnerability count</div></div></div>${barList(byEngine)}</div>
      </div>
      <div class="grid grid-2 section">
        <div class="card"><div class="chart-head"><div><h3>Severity distribution</h3><div class="chart-sub">Source-published severity or CVSS band; unknown is kept separate</div></div></div>${barList(bySev)}</div>
        <div class="card"><div class="chart-head"><div><h3>Records by source</h3><div class="chart-sub">Configured public sources only</div></div></div>${barList(bySource)}</div>
      </div>
      <div class="card section"><div class="chart-head"><div><h3>Priority intelligence</h3><div class="chart-sub">Transparent ordering aid. Bounty amounts and popularity are not inputs. A research hypothesis is not a confirmed vulnerability.</div></div></div>
        ${tbl(["Score", "Kind", "Record", "Class", "Why"], (priority.items || []).slice(0, 12).map(r => [
          { h: `<b>${esc(r.priority_score)}</b><span class="muted"> / ${esc(r.priority_max)}</span>`, v: r.priority_score },
          { h: kindBadge(r.evidence_kind), v: r.evidence_label },
          { h: `<b>${esc(r.title)}</b>${r.cve_id ? `<div class="mono muted">${esc(r.cve_id)}</div>` : ""}`, v: r.title },
          { h: `<span class="mono">${esc(r.vulnerability_class || "—")}</span>`, v: r.vulnerability_class || "" },
          { h: `<details><summary>${esc((r.priority_reasons || []).slice(0, 2).join("; "))}</summary><ul>${(r.priority_reasons || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul></details>`, v: (r.priority_reasons || []).join(" ") },
        ]), { empty: "No normalized records to rank yet.", cls: "responsive vpi-table" })}
      </div>
      <div class="card section"><div class="chart-head"><div><h3>Related APEX findings</h3><div class="chart-sub">Findings emitted by active VPI rules through the scan lifecycle</div></div></div>
        ${tbl(["Scan", "Rule", "Finding", "State", "Severity", "Version"], findings.map(f => [
          { h: `<span class="mono">${esc(f.scan_id)}</span>`, v: f.scan_id },
          { h: `<span class="mono">${esc(f.rule_id)}</span>`, v: f.rule_id },
          { h: `${esc(f.title || "Finding record missing")}<div class="muted">${esc(f.scan_target || "")} · ${esc(f.asset || "")}</div>`, v: f.title || "" },
          { h: stateBadge(f.state), v: f.state },
          { h: sev(f.severity), v: f.severity },
          { h: `<span class="mono">${esc(f.rule_version || "—")}</span>`, v: f.rule_version || "" },
        ]), { empty: "No VPI findings are linked yet. Run a scan with the vpi module and a safe observation bundle.", cls: "responsive vpi-table" })}
      </div>
      <div class="callout section"><b>Labels are kept separate.</b> <span class="badge published">confirmed vulnerability</span> means a published record from an official source, not an APEX-verified exploit. <span class="badge research_hypothesis">research hypothesis</span> and <span class="badge potential_pattern">potential pattern</span> are never added to confirmed-vulnerability totals. Counts: ${num(c.reports)} records, ${num(c.patterns)} patterns, ${num(c.active_rules)} active rules, ${num(c.pending_review)} awaiting human review, ${num(c.findings_linked)} linked findings.</div>`;
  }

  async function ensurePatterns() {
    if (!state.patterns) state.patterns = (await api("/vpi/patterns")).patterns || [];
    return state.patterns;
  }

  async function reportsTab() {
    const host = document.querySelector("#vpiTab");
    const [patterns, sources, allReports] = await Promise.all([ensurePatterns(), api("/vpi/sources"), api("/vpi/reports?limit=500")]);
    const types = [...new Set(patterns.flatMap(p => (p.manifestations || []).map(m => m.vulnerability_class)).filter(Boolean))].sort();
    const cwes = [...new Set((allReports.reports || []).flatMap(r => r.cwe || []))].sort();
    const f = state.filters;
    host.innerHTML = `
      <div class="card section"><div class="chart-head"><div><h3>Latest disclosed vulnerabilities</h3><div class="chart-sub">Filtered on the server from persisted VPI records</div></div></div>
        <div class="vpi-filters">
          <label>Search<input id="vfq" placeholder="Title, CVE or external id" value="${escAttr(f.q)}"></label>
          <label>Vulnerability type<select id="vftype"><option value="">All types</option>${types.map(t => option(t, t, f.vuln_type)).join("")}</select></label>
          <label>CWE<select id="vfcwe"><option value="">All CWEs</option>${cwes.map(t => option(t, t, f.cwe)).join("")}</select></label>
          <label>Technology / product<input id="vftech" placeholder="e.g. synthetic-tenant-api" value="${escAttr(f.technology)}"></label>
          <label>Severity<select id="vfsev"><option value="">All severities</option>${SEVERITIES.map(t => option(t, titleCase(t), f.severity)).join("")}</select></label>
          <label>Source<select id="vfsrc"><option value="">All sources</option>${sources.map(s => option(s.id, s.name || s.id, f.source)).join("")}</select></label>
          <label>Confidence<select id="vfconf"><option value="">All confidence levels</option>${CONFIDENCES.map(t => option(t, titleCase(t), f.confidence)).join("")}</select></label>
          <label>Disclosed from<input id="vffrom" type="date" value="${escAttr(f.date_from)}"></label>
          <label>Disclosed to<input id="vfto" type="date" value="${escAttr(f.date_to)}"></label>
          <div class="flex vpi-filter-actions"><button class="btn primary sm" id="vfapply" type="button">Apply filters</button><button class="btn secondary sm" id="vfreset" type="button">Reset</button></div>
        </div>
        <div id="vpiReportResults"><div class="page-loading"><span class="spinner"></span><span>Reading intelligence records…</span></div></div>
      </div>`;
    const apply = async () => {
      state.filters = {
        q: document.querySelector("#vfq").value.trim(), vuln_type: document.querySelector("#vftype").value,
        cwe: document.querySelector("#vfcwe").value, technology: document.querySelector("#vftech").value.trim(),
        severity: document.querySelector("#vfsev").value, source: document.querySelector("#vfsrc").value,
        confidence: document.querySelector("#vfconf").value, date_from: document.querySelector("#vffrom").value,
        date_to: document.querySelector("#vfto").value,
      };
      const q = new URLSearchParams(Object.entries(state.filters).filter(([, v]) => v)).toString();
      const data = await api("/vpi/reports" + (q ? "?" + q : ""));
      const box = document.querySelector("#vpiReportResults");
      box.innerHTML = `<div class="section-meta" style="margin:8px 0 12px">${num(data.count)} record(s). Summaries are stored as reported; derived fields are hypotheses.</div>` + tbl(
        ["Record", "Class / CWE", "Products", "Severity / evidence", "Status"],
        (data.reports || []).map(r => [
          { h: `<b>${esc(r.title)}</b><div class="muted mono">${esc(dateOnly(r.disclosure_date))} · ${esc(r.cve_id || r.external_id)} · ${esc(r.source_id)}${r.synthetic ? " · synthetic" : ""}</div><div class="muted vpi-summary">${esc(r.summary || "")}</div>`, v: r.title },
          { h: `<span class="mono">${esc(r.vulnerability_class || "unclassified")}</span><div class="muted">${esc((r.cwe || []).join(", ") || "—")}</div>`, v: r.vulnerability_class || "" },
          { h: `${(r.products || []).slice(0, 3).map(p => `<span class="badge">${esc(p)}</span>`).join(" ")}${(r.products || []).length > 3 ? ` <span class="muted">+${r.products.length - 3}</span>` : ""}`, v: (r.products || []).join(", ") },
          { h: `${sev(r.severity)}${r.kev ? ` <span class="badge critical">KEV</span>` : ""}<div>${kindShort(r.evidence_level)}</div>`, v: r.severity },
          { h: `<span class="status ${esc(r.processing_status)}">${esc(r.processing_status)}</span><div>${confidence(r.confidence)}</div><div class="muted">${r.has_active_rule ? "active rule" : "no active rule"}</div>`, v: r.processing_status },
        ]), { empty: "No records match these filters. Ingest a source or clear the filters.", cls: "responsive vpi-table vpi-reports" });
    };
    document.querySelector("#vfapply").onclick = () => apply().catch(e => { document.querySelector("#vpiReportResults").innerHTML = errorState(e.message); });
    document.querySelector("#vfreset").onclick = () => { state.filters = { q: "", vuln_type: "", cwe: "", technology: "", severity: "", source: "", confidence: "", date_from: "", date_to: "" }; reportsTab().catch(e => { host.innerHTML = errorState(e.message); }); };
    await apply();
  }

  async function patternsTab() {
    const patterns = await ensurePatterns();
    if (!patterns.length) return emptyState("No root-cause patterns yet", "Patterns appear after records are normalized. Ingest a source first.", "", "layers");
    return `<div class="callout section"><b>Correlation by root cause.</b> Records that share a root-cause family are linked even when their vulnerability classifications differ. For example, UI/API mismatches, IDOR, permission drift and cross-tenant access in the authorization family point to one underlying authorization-check gap.</div>
      <div class="vpi-pattern-list">${patterns.map(p => `
        <div class="card section vpi-pattern">
          <div class="chart-head"><div><h3>${esc(p.name)} <span class="badge">Engine ${esc(p.engine)}</span></h3><div class="chart-sub">${esc(p.root_cause_family)} · ${num(p.report_count)} linked record(s) · signature <span class="mono">${esc(p.signature)}</span></div></div><span class="mono">${esc(p.id)}</span></div>
          <div class="grid grid-2">
            <div class="meta-list"><div><span>Root cause (inferred summary)</span><span>${esc(p.root_cause)}</span></div><div><span>Affected component</span><span>${esc(p.affected_component)}</span></div><div><span>Trust boundary</span><span>${esc(p.trust_boundary)}</span></div><div><span>Input source</span><span>${esc(p.input_source)}</span></div><div><span>Validation weakness</span><span>${esc(p.validation_weakness)}</span></div><div><span>Authorization context</span><span>${esc(p.authorization_context)}</span></div></div>
            <div class="meta-list"><div><span>Impact</span><span>${esc(p.impact)}</span></div><div><span>Remediation pattern</span><span>${esc(p.remediation_pattern)}</span></div><div><span>Detection opportunity</span><span>${esc(p.detection_opportunity)}</span></div><div><span>Required conditions</span><span>${esc((p.required_conditions || []).join("; "))}</span></div><div><span>Potential false positives</span><span>${esc((p.false_positive_conditions || []).join("; "))}</span></div><div><span>Evidence / confidence</span><span>${kindBadge(p.evidence_level)} ${confidence(p.confidence)}</span></div></div>
          </div>
          <div class="section"><h4 style="margin-bottom:8px">Manifestations and source references</h4>
            ${tbl(["Record", "Classification", "CWE", "Severity", "Proposed rule", "Confidence"], (p.manifestations || []).map(m => [
              { h: `<b>${esc(m.title || m.external_id)}</b><div class="muted mono">${esc(m.cve_id || m.external_id)} · ${esc(m.source_id)}</div>`, v: m.title || "" },
              { h: `<span class="mono">${esc(m.vulnerability_class || "unclassified")}</span>`, v: m.vulnerability_class || "" },
              { h: `<span class="mono">${esc((m.cwe || []).join(", ") || "—")}</span>`, v: (m.cwe || []).join(", ") },
              { h: sev(m.severity), v: m.severity },
              { h: `<span class="mono">${esc(m.suggested_rule_id || "—")}</span>`, v: m.suggested_rule_id || "" },
              { h: confidence(m.confidence), v: m.confidence },
            ]), { empty: "No manifestations recorded.", cls: "responsive vpi-table" })}
          </div>
        </div>`).join("")}</div>`;
  }

  async function coverageTab() {
    const [ov, rules, monitor] = await Promise.all([api("/vpi/overview"), api("/vpi/rules"), api("/vpi/monitor")]);
    const cov = ov.catalog_coverage || {};
    const engines = "ABCDEF".split("").map(e => ({ label: `${e} · ${ENGINE_NAMES[e]}`, value: (ov.by_engine || {})[e] || 0 }));
    const runsByRule = monitor.by_rule || {};
    return `
      <div class="kpi-strip section">${stat("Catalog patterns", num(cov.catalog_patterns), "built-in positive/negative fixture sets")}${stat("Active rules", num(cov.active_rules), "human-approved versions only")}${stat("Catalog coverage", esc(cov.percent_of_catalog_covered || 0) + "%", `${num(cov.covered_catalog_patterns)} of ${num(cov.catalog_patterns)} patterns`)}${stat("Rule runs", num(monitor.rule_runs_total), `${num(monitor.findings_linked_total)} linked findings`)}</div>
      <div class="callout section">${esc(cov.note || "")} Coverage percentages are computed from persisted active rules against the built-in catalogue. They are not a claim about real-world detection coverage.</div>
      <div class="grid grid-main-side section">
        <div class="card"><div class="chart-head"><div><h3>Active versioned rules</h3><div class="chart-sub">Only active rules are callable from the scan lifecycle</div></div></div>
          ${tbl(["Rule", "Version", "Engine", "Severity", "Runs / findings"], rules.map(r => {
            const m = runsByRule[r.rule_id] || {};
            return [
              { h: `<b>${esc(r.rule_id)}</b><div class="muted">${esc(r.name || "")}</div><div class="muted mono">${esc(r.pattern || "")}</div><div class="muted">Approved by ${esc(r.approved_by || "not recorded")}</div>`, v: r.rule_id },
              { h: `<span class="mono">${esc(r.version)}</span>${(r.versions || []).length > 1 ? `<div class="muted">${r.versions.length} versions</div>` : ""}`, v: r.version },
              { h: `${esc(r.engine)} · ${esc(ENGINE_NAMES[r.engine] || "")}`, v: r.engine },
              { h: sev(r.severity), v: r.severity },
              { h: `${num(m.executions || 0)} runs<div class="muted">${num(m.findings || 0)} findings</div>`, v: m.executions || 0 },
            ];
          }), { empty: "No active rules. Built-in reviewed rules should be present after migration.", cls: "responsive vpi-table vpi-rules" })}
        </div>
        <div class="stack">
          <div class="card"><div class="chart-head"><div><h3>Engine effectiveness</h3><div class="chart-sub">Embedded fixture status per active rule</div></div></div>
            ${barList(engines)}${Object.entries(runsByRule).filter(([, m]) => m.latest_test).slice(0, 8).map(([rid, m]) => `<div class="check-row"><span class="check-mark ${m.latest_test.status === "pass" ? "pass" : "warn"}">·</span><span class="mono">${esc(rid)}</span><span>${testSummary(m.latest_test)}</span></div>`).join("")}
            <p class="muted" style="font-size:12px;margin-top:10px">Effectiveness values come from recorded fixture measurements and rule runs only.</p>
          </div>
          <div class="card"><div class="chart-head"><div><h3>Uncovered catalog rules</h3><div class="chart-sub">Patterns without an active rule; gap analysis can propose them</div></div></div>
            ${(cov.uncovered_catalog_patterns || []).length ? (cov.uncovered_catalog_patterns || []).map(x => `<span class="badge">${esc(x)}</span> `).join("") : `<p class="empty">Every built-in catalog pattern has an active rule for this tenant.</p>`}
          </div>
        </div>
      </div>`;
  }

  async function proposalsTab() {
    const props = await api("/vpi/proposals");
    return `<div class="section-head"><div><h2>Rule approval workflow</h2></div><div class="section-meta"><button class="btn primary sm" id="vpiGap" type="button">Run gap analysis</button></div></div>
      <div class="callout section"><b>Human review is mandatory.</b> Proposals are generated deterministically from normalized patterns and validated with embedded positive and negative fixtures. Validation and submission stop at <code>pending_review</code>. Only a named human reviewer can approve; an approval publishes a new immutable rule version. AI output is never auto-deployed.</div>
      ${props.length ? `<div class="vpi-pattern-list">${props.map(p => {
        const t = p.latest_test || {};
        const canValidate = !["published", "rejected"].includes(p.status);
        const reviewable = ["pending_review", "validated", "needs_revision"].includes(p.status);
        return `<div class="card section vpi-pattern"><div class="chart-head"><div><h3>${esc(p.rule_id)} · ${esc(p.name)} <span class="status ${esc(p.status)}">${esc(p.status)}</span></h3><div class="chart-sub">Proposal <span class="mono">${esc(p.id)}</span> · Engine ${esc(p.engine)} · ${esc(p.detector)} · generated by ${esc(p.generated_by)}</div></div><span class="mono">${esc(p.rule.version || "")}</span></div>
          <p class="muted" style="font-size:12.5px;line-height:1.6">${esc(p.rationale)}</p>
          <div class="grid grid-2"><div class="meta-list"><div><span>Root cause pattern</span><span class="mono">${esc(p.pattern_id || "—")}</span></div><div><span>Severity / confidence</span><span>${sev(p.rule.severity)} ${confidence(p.rule.confidence)}</span></div><div><span>Source references</span><span>${esc((p.source_refs || []).slice(0, 4).join("; ") || "Not recorded")}</span></div></div>
          <div class="meta-list"><div><span>Regression measurements</span><span>${testSummary(t)}</span></div><div><span>False-positive rate / FNR</span><span>${t.status ? pct(t.fpr) + " / " + pct(t.fnr) : "Not measured"}</span></div><div><span>Latency / execution cost</span><span>${t.status ? esc(t.detection_latency_ms) + " ms / " + esc(t.execution_cost_ms) + " ms" : "Not recorded"}</span></div><div><span>Evidence completeness</span><span>${t.status ? pct(t.evidence_completeness) : "Not measured"}</span></div></div></div>
          <div class="section"><details><summary>Detection conditions, safe verification and fixtures</summary><div class="meta-list" style="margin-top:10px"><div><span>Conditions</span><span>${esc((p.rule.detection_conditions || []).join("; "))}</span></div><div><span>Required context</span><span>${esc(Array.isArray(p.rule.required_context) ? p.rule.required_context.join("; ") : p.rule.required_context)}</span></div><div><span>Safe verification</span><span>${esc(p.rule.safe_verification)}</span></div><div><span>False-positive conditions</span><span>${esc((p.rule.false_positive_conditions || []).join("; "))}</span></div><div><span>Embedded fixtures</span><span>${num((p.rule.test_fixtures || []).length)} (positive and negative)</span></div></div></details></div>
          <div class="flex flex-wrap section"><button class="btn secondary sm" data-vpi-act="validate" data-id="${escAttr(p.id)}" ${canValidate ? "" : "disabled"}>Validate fixtures</button><button class="btn secondary sm" data-vpi-act="submit" data-id="${escAttr(p.id)}" ${p.status === "validated" ? "" : "disabled"}>Submit for review</button><button class="btn primary sm" data-vpi-review="approve" data-id="${escAttr(p.id)}" ${p.status === "pending_review" ? "" : "disabled"}>Approve &amp; publish</button><button class="btn secondary sm" data-vpi-review="request_changes" data-id="${escAttr(p.id)}" ${reviewable ? "" : "disabled"}>Request changes</button><button class="btn danger sm" data-vpi-review="reject" data-id="${escAttr(p.id)}" ${reviewable ? "" : "disabled"}>Reject</button></div>
          ${(p.reviews || []).length ? `<div class="section"><h4 style="margin-bottom:8px">Review history</h4>${p.reviews.map(r => `<div class="evidence-item"><b>${esc(r.decision)}</b> by ${esc(r.reviewer)} · ${esc(dateTime(r.created_at))}<p>${esc(r.note)}</p></div>`).join("")}</div>` : ""}
        </div>`; }).join("")}</div>` : emptyState("No rule proposals", "Run gap analysis to compare normalized patterns with active detection coverage. Proposals require validation and human review before publication.", "", "shield")}`;
  }

  async function testsTab() {
    const [tests, monitor] = await Promise.all([api("/vpi/tests"), api("/vpi/monitor")]);
    return `<div class="callout section"><b>Measured on safe embedded fixtures.</b> True-positive, false-positive and false-negative rates come from the positive and negative observation bundles stored with each rule. Latency and execution cost are measured locally. These figures do not claim real-world accuracy.</div>
      ${tbl(["Test", "Rule", "Status", "Positive / negative", "TP / FN", "FP / TN", "TPR / FPR / FNR", "Latency (ms)", "Evidence completeness", "Cost (ms)"], tests.map(t => [
        { h: `<span class="mono">${esc(t.id)}</span><div class="muted">${esc(dateTime(t.created_at))}</div>`, v: t.id },
        { h: `<span class="mono">${esc(t.rule_id)}</span><div class="muted">v${esc(t.rule_version || "—")} · ${esc(t.suite)}</div>`, v: t.rule_id },
        { h: `<span class="status ${esc(t.status)}">${esc(t.status)}</span>`, v: t.status },
        { h: `${num(t.positive_total)} / ${num(t.negative_total)}`, v: `${t.positive_total}/${t.negative_total}` },
        { h: `${num(t.true_positive)} / ${num(t.false_negative)}`, v: `${t.true_positive}/${t.false_negative}` },
        { h: `${num(t.false_positive)} / ${num(t.true_negative)}`, v: `${t.false_positive}/${t.true_negative}` },
        { h: `<span class="mono">${pct(t.tpr)} / ${pct(t.fpr)} / ${pct(t.fnr)}</span>`, v: pct(t.tpr) },
        { h: esc(t.detection_latency_ms), v: t.detection_latency_ms },
        { h: pct(t.evidence_completeness), v: t.evidence_completeness },
        { h: esc(t.execution_cost_ms), v: t.execution_cost_ms },
      ]), { empty: "No regression tests recorded yet. Validate a proposal or run the analyzer.", cls: "responsive vpi-table" })}
      <div class="card section"><div class="chart-head"><div><h3>Active-rule execution summary</h3><div class="chart-sub">Recorded rule runs from the scan lifecycle and API</div></div></div>
        ${tbl(["Rule", "Version", "Approved by", "Runs", "Cases evaluated", "Findings", "Latest test", "Last run"], Object.entries(monitor.by_rule || {}).map(([rid, m]) => [
          { h: `<b>${esc(rid)}</b>`, v: rid }, { h: `<span class="mono">${esc(m.version)}</span>`, v: m.version }, { h: esc(m.approved_by || "—"), v: m.approved_by || "" },
          { h: num(m.executions || 0), v: m.executions || 0 }, { h: num(m.cases_evaluated || 0), v: m.cases_evaluated || 0 }, { h: num(m.findings || 0), v: m.findings || 0 },
          { h: testSummary(m.latest_test), v: m.latest_test ? m.latest_test.status : "not tested" }, { h: esc(m.last_executed_at ? dateTime(m.last_executed_at) : "Not recorded"), v: m.last_executed_at || "" },
        ]), { empty: "No active rules recorded.", cls: "responsive vpi-table" })}
      </div>`;
  }

  async function graphTab() {
    const focus = state.graphFocus || "";
    const data = await api("/vpi/graph" + (focus ? "?focus=" + encodeURIComponent(focus) : ""));
    const nodes = (data.nodes || []).slice(0, 120), edges = data.edges || [];
    const colors = { report: "var(--node-entry)", pattern: "var(--node-api)", rule: "var(--node-source)", rule_test: "var(--node-identity)", rule_version: "var(--node-component)", cwe: "var(--node-boundary)", product: "var(--node-third-party)", detection_engine: "var(--node-identity)", proposal: "var(--node-hypothesis)", finding: "var(--node-boundary)", findings: "var(--node-boundary)", reference: "var(--node-third-party)" };
    const W = 1160, H = Math.max(360, 120 + Math.ceil(nodes.length / 3) * 34);
    const pos = {};
    nodes.forEach((n, i) => { pos[n.id] = { x: 30 + (i % 3) * 375, y: 50 + Math.floor(i / 3) * 34 }; });
    let svg = `<rect width="${W}" height="${H}" fill="var(--surface)"/>`;
    edges.forEach(e => {
      if (!pos[e.source] || !pos[e.target]) return;
      const a = pos[e.source], b = pos[e.target];
      svg += `<line x1="${a.x + 150}" y1="${a.y - 4}" x2="${b.x + 150}" y2="${b.y - 4}" stroke="var(--graph-edge)" stroke-opacity=".45" stroke-width="1"><title>${esc(e.rel + ": " + e.source + " -> " + e.target)}</title></line>`;
    });
    nodes.forEach(n => {
      const p = pos[n.id];
      svg += `<g transform="translate(${p.x},${p.y})"><rect width="340" height="25" rx="4" fill="var(--surface-2, var(--surface))" stroke="var(--border)" stroke-opacity=".6"/><circle cx="11" cy="12.5" r="4" fill="${colors[n.type] || "var(--accent)"}"/><text x="21" y="16" font-size="11" fill="var(--text)">${esc(String(n.label).slice(0, 46))}</text><title>${esc(n.type + ": " + n.label)}</title></g>`;
    });
    const types = [...new Set(nodes.map(n => n.type))];
    return `<div class="callout section"><b>Intelligence relationship graph.</b> Connects reports, root-cause patterns, CWEs, products, engines, rules, regression tests, proposals and linked APEX findings. Focus on a term such as an IPv6 pattern, a CVE or a rule id to discover related items.</div>
      <div class="card section"><div class="vpi-filters"><label>Focus term<input id="vpiGraphFocus" placeholder="CVE, rule id, pattern, product…" value="${escAttr(focus)}"></label><div class="flex vpi-filter-actions"><button class="btn primary sm" id="vpiGraphGo" type="button">Show neighborhood</button><button class="btn secondary sm" id="vpiGraphClear" type="button">Clear</button></div></div>
        <div class="flex flex-wrap" style="margin-bottom:10px">${types.map(t => `<span class="badge"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${colors[t] || "var(--accent)"};margin-right:5px"></i>${esc(t)}</span>`).join(" ") || `<span class="muted">No nodes.</span>`}</div>
        <div class="scrollbox"><svg class="srcgraph" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="VPI relationship graph with ${nodes.length} nodes and ${edges.length} edges">${svg}</svg></div>
        <p class="muted">Displaying ${num(nodes.length)} of ${num((data.nodes || []).length)} nodes and ${num(edges.length)} edges. ${nodes.length < (data.nodes || []).length ? "The view is capped at 120 nodes; use a focus term to narrow it." : ""}</p>
      </div>
      <div class="card section"><div class="chart-head"><div><h3>Relationships</h3></div></div>
        ${tbl(["Source", "Relation", "Target", "Reason"], edges.slice(0, 80).map(e => [
          { h: `<span class="mono">${esc(e.source)}</span>`, v: e.source }, { h: `<span class="badge">${esc(e.rel)}</span>`, v: e.rel },
          { h: `<span class="mono">${esc(e.target)}</span>`, v: e.target }, { h: esc(e.reason || ""), v: e.reason || "" },
        ]), { empty: "No relationships yet. Ingest and normalize records first.", cls: "responsive vpi-table" })}
      </div>`;
  }

  async function historyTab() {
    const events = await api("/vpi/history?limit=300");
    return `<div class="callout section">Every pipeline stage is recorded per tenant: discovery, normalization, gap analysis, proposal generation, validation, submission, human review, publication and rule runs.</div>
      ${tbl(["When", "Stage", "Subject", "Actor", "Detail"], events.map(e => [
        { h: esc(dateTime(e.created_at)), v: e.created_at }, { h: `<span class="badge">${esc(e.stage)}</span>`, v: e.stage },
        { h: `<span class="mono">${esc(e.subject_type)}:${esc(e.subject_id)}</span>`, v: e.subject_id }, { h: esc(e.actor || "system"), v: e.actor || "" },
        { h: `<span class="muted">${esc(JSON.stringify(e.detail || {}).slice(0, 220))}</span>`, v: JSON.stringify(e.detail || {}) },
      ]), { empty: "No VPI pipeline events recorded yet.", cls: "responsive vpi-table" })}`;
  }

  function wireTabActions() {
    document.querySelectorAll("[data-vpi-go]").forEach(b => { b.onclick = () => { state.tab = b.dataset.vpiGo; document.querySelectorAll("[data-vpi-tab]").forEach(x => { x.classList.toggle("active", x.dataset.vpiTab === state.tab); x.setAttribute("aria-selected", x.dataset.vpiTab === state.tab ? "true" : "false"); }); loadTab(); }; });
    document.querySelectorAll("[data-vpi-act]").forEach(b => { b.onclick = async () => { try { await api(`/vpi/proposals/${b.dataset.id}/${b.dataset.vpiAct}`, { method: "POST" }); toast(`Proposal ${b.dataset.vpiAct} completed.`, "success"); await loadTab(); } catch (e) { toast(e.message, "error"); } }; });
    document.querySelectorAll("[data-vpi-review]").forEach(b => { b.onclick = async () => {
      const id = b.dataset.id, decision = b.dataset.vpiReview;
      const reviewer = prompt("Human reviewer name (automated names are refused). It is recorded in the approval audit trail."); if (!reviewer) return;
      const note = prompt("Review note (required):"); if (!note) return;
      if (decision === "approve" && !confirm("Approve and publish this versioned rule into the active detection engine?")) return;
      try { const r = await api(`/vpi/proposals/${id}/review`, { method: "POST", body: JSON.stringify({ decision, reviewer, note }) }); toast(`Proposal ${r.status}${r.version ? " as version " + r.version : ""}.`, "success"); await loadTab(); } catch (e) { toast(e.message, "error"); }
    }; });
    const gap = document.querySelector("#vpiGap"); if (gap) gap.onclick = async () => {
      if (!confirm("Run gap analysis, validate embedded fixtures and submit proposals for human review? Nothing is published automatically.")) return;
      try { const r = await api("/vpi/analyze", { method: "POST", body: JSON.stringify({ validate: true, submit: true }) }); toast(`Gap analysis created ${r.proposals_created} proposal(s) and submitted ${r.submitted.length} for review.`, "success"); await loadTab(); } catch (e) { toast(e.message, "error"); }
    };
    const go = document.querySelector("#vpiGraphGo"); if (go) go.onclick = () => { state.graphFocus = document.querySelector("#vpiGraphFocus").value.trim(); loadTab(); };
    const clr = document.querySelector("#vpiGraphClear"); if (clr) clr.onclick = () => { state.graphFocus = ""; loadTab(); };
  }

  window.renderVpi = async function renderVpi() {
    state.patterns = null;
    main.innerHTML = pageHead("Vulnerability intelligence", "From public disclosures to normalized root causes, versioned detection rules, regression tests and APEX findings — with human approval for every executable rule.", `<button class="btn secondary" type="button" id="vpiIngestSample">Ingest synthetic sample</button><button class="btn primary" type="button" id="vpiAnalyzeBtn">Run gap analysis</button>`) +
      `<div id="vpiRoot"><div class="page-loading"><span class="spinner"></span><span>Reading VPI overview…</span></div></div>`;
    try {
      const ov = await api("/vpi/overview");
      const c = ov.counts || {};
      document.querySelector("#vpiRoot").innerHTML = `
        <div class="kpi-strip">${stat("Stored records", num(c.reports), `${num(c.sources)} configured sources`)}${stat("Root-cause patterns", num(c.patterns), "records correlated by shared root cause")}${stat("Active rules", num(c.active_rules), "human-approved versioned rules")}${stat("Awaiting human review", num(c.pending_review), `${num(c.proposals)} proposal(s) total`)}</div>
        ${tabNav()}<div id="vpiTab" class="section"></div>
        <details class="card section"><summary><b>Sources, attribution and terms</b> — configure ingestion from official public APIs only</summary>
          <p class="muted" style="font-size:12px;line-height:1.6;margin:10px 0">Use each source only under its terms. API credentials are read from environment variables and are never stored in the browser. HackerOne's connector uses only its official API and only public disclosed reports; it stays disabled until credentials are configured. Operator-configured feeds and OSV package lists are set from the CLI (<code>apex vpi configure</code>), not through this API.</p>
          ${tbl(["Source", "Kind", "Official API", "Status", "Last ingest", "Attribution", "Terms / licence"], (ov.sources || []).map(s => [
            { h: `<b>${esc(s.name || s.id)}</b><div class="muted mono">${esc(s.id)}</div>`, v: s.id },
            { h: `<span class="mono">${esc(s.kind)}</span>`, v: s.kind },
            { h: s.official_api ? `<span class="badge">official</span>` : `<span class="badge research_hypothesis">feed</span>`, v: String(s.official_api) },
            { h: s.enabled ? `<span class="status completed">enabled</span>` : `<span class="status skipped">disabled</span>`, v: s.enabled ? "enabled" : "disabled" },
            { h: esc(s.last_ingested_at ? dateTime(s.last_ingested_at) : "Never"), v: s.last_ingested_at || "" },
            { h: esc(s.attribution || "—"), v: s.attribution || "" },
            { h: `${s.terms_url ? `<a href="${escAttr(s.terms_url)}" target="_blank" rel="noopener noreferrer">Terms</a> · ` : ""}${esc(s.license || "Not recorded")}`, v: s.license || "" },
          ]), { empty: "Source catalogue is empty.", cls: "responsive vpi-table" })}
        </details>`;
      wireTabs();
      document.querySelector("#vpiIngestSample").onclick = async () => {
        try { const r = await api("/vpi/ingest", { method: "POST", body: JSON.stringify({ source_id: "sample", limit: 100 }) }); toast(`Ingested ${r.new} new record(s) from the labeled synthetic sample.`, "success"); await window.renderVpi(); } catch (e) { toast(e.message, "error"); }
      };
      document.querySelector("#vpiAnalyzeBtn").onclick = async () => {
        if (!confirm("Run gap analysis, validate embedded positive/negative fixtures and submit proposals for human review? Nothing is published automatically.")) return;
        try { const r = await api("/vpi/analyze", { method: "POST", body: JSON.stringify({ validate: true, submit: true }) }); toast(`Created ${r.proposals_created} proposal(s); ${r.submitted.length} submitted for human review.`, "success"); await window.renderVpi(); } catch (e) { toast(e.message, "error"); }
      };
      await loadTab();
    } catch (e) {
      document.querySelector("#vpiRoot").innerHTML = errorState(e.message || String(e));
    }
  };
})();
