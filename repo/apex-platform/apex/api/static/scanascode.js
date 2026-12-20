// Scan-as-code dashboard: scan builder (validate, explain, dry-run plan, save, launch),
// Module Control Centre with typed settings forms, live run controls and the reproducibility manifest.
// Every value shown comes from the backend resolver/planner; the browser never re-implements validation.
(function () {
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const tok = () => localStorage.getItem("apex_token");
  async function call(path, opts = {}) {
    const h = { "Content-Type": "application/json" };
    if (tok()) h.Authorization = "Bearer " + tok();
    const r = await fetch("/api" + path, { ...opts, headers: { ...h, ...(opts.headers || {}) } });
    const body = await r.text();
    let j = null; try { j = JSON.parse(body); } catch (_) { }
    if (!r.ok) {
      const d = j && j.detail;
      let probs;
      if (d && d.problems) probs = d.problems;
      else if (Array.isArray(d)) probs = d.map(x => (x.loc ? x.loc.join(".") + ": " : "") + (x.msg || JSON.stringify(x)));
      else probs = [typeof d === "string" ? d : (body.slice(0, 400) || `HTTP ${r.status}`)];
      const e = new Error(probs.join("; ")); e.problems = probs; e.status = r.status; throw e;
    }
    return j;
  }
  const kv = rows => `<div class="tablewrap"><table><tr><th>Setting</th><th>Effective value</th><th>Set by</th></tr>${rows.map(r => `<tr><td><code>${esc(r.path)}</code></td><td><code>${esc(typeof r.value === "string" ? r.value : JSON.stringify(r.value))}</code></td><td>${esc(r.source)}</td></tr>`).join("")}</table></div>`;
  const STATUS = {
    implemented_tested: ["Implemented and tested", "confirm"], partial: ["Partially implemented", "potential"],
    offline_artifact_reviewer: ["Offline artifact reviewer", "info"], external_integration: ["External integration", "info"],
    lab_only: ["Laboratory only", "research"], unavailable: ["Unavailable", "potential"], not_implemented: ["Not implemented", "potential"]
  };
  const sbadge = s => { const [l, c] = STATUS[s] || [s, "info"]; return `<span class="badge ${c}">${esc(l)}</span>`; };

  const DEFAULT_DOC = `apiVersion: apex.scan/v1
kind: ScanConfig
metadata:
  id: my-scan
  version: 1.0.0
  level: engagement
policy: standard
target: https://authorized.example/
authorization:
  authorized_by: ""
  reference: ""
  confirmed: false
scope:
  allow_domains: [authorized.example]
  mode: SAFE_ACTIVE
  max_rps: 5
budgets:
  max_pages: 100
target_control:
  exclude_url_patterns: ["*/logout*"]
  never_submit: ["*/checkout*"]
`;

  window.renderScanBuilder = async function (main, H) {
    const { pageHead, toast, icon } = H;
    const presets = await call("/config/presets");
    const saved = await call("/configs").catch(() => []);
    main.innerHTML = pageHead("Scan builder", "Write a versioned scan configuration (YAML or JSON), see what it resolves to, and review a dry-run plan that sends no network traffic before anything launches.", `<a class="btn secondary" href="#/scans/new">Guided wizard</a>`) +
      `<div class="grid grid-main-side"><div class="stack">
        <div class="card"><div class="chart-head"><div><h3>Configuration</h3><div class="chart-sub">apex.scan/v1. The backend validates every document; inheritance can narrow but never widen a parent.</div></div></div>
        <div class="toolbar"><label class="field" style="min-width:210px"><span>Start from policy</span><select id="sbPreset" aria-label="Policy preset">${presets.map(p => `<option value="${esc(p.id)}"${p.id === "standard" ? " selected" : ""}>${esc(p.id)} (${esc(p.required_mode)})</option>`).join("")}</select></label>
        <label class="field" style="min-width:210px"><span>Load saved configuration</span><select id="sbSaved" aria-label="Saved configuration"><option value="">Choose…</option>${saved.map(c => `<option value="${esc(c.id)}@${esc(c.version)}">${esc(c.id)} @ ${esc(c.version)}</option>`).join("")}</select></label></div>
        <label class="field"><span>Document</span><textarea id="sbDoc" class="mono" rows="22" spellcheck="false" aria-label="Scan configuration document" style="width:100%;font-size:12px">${esc(DEFAULT_DOC)}</textarea></label>
        <div class="toolbar"><button class="btn secondary" id="sbValidate">Validate</button><button class="btn secondary" id="sbExplain">Explain</button><button class="btn primary" id="sbPlan">Dry-run plan</button><span class="grow"></span><button class="btn secondary" id="sbSave">Save version</button><button class="btn danger" id="sbLaunch" disabled>${icon("play")}Launch scan</button></div>
        <div id="sbMsg" role="status" aria-live="polite"></div></div>
        <div id="sbOut"></div></div>
        <div class="stack"><div class="card"><h3>How this works</h3><p class="muted" style="font-size:12px">The dry-run plan is computed from the resolved configuration and the static rule registry only. It opens no sockets and sends no requests. Launch is enabled only after a plan for the current document succeeds. Time windows, authorization confirmation and scope are enforced again by the backend at launch.</p><p class="muted" style="font-size:12px">Server file paths (source directories, artifact mappings, file: parents) cannot be set here; use the CLI for those.</p></div>
        <div class="card"><h3>Policies</h3><div class="stack">${presets.map(p => `<div><b>${esc(p.id)}</b> <span class="faint">${esc(p.required_mode)}</span><div class="muted" style="font-size:12px">${esc(p.description)}</div></div>`).join("")}</div></div></div></div>`;
    const $ = s => main.querySelector(s);
    const msg = h => { $("#sbMsg").innerHTML = h; };
    const err = e => msg(`<div class="error-state" role="alert"><b>${e.status === 403 ? "Refused" : "Configuration invalid"}</b><ul>${(e.problems || [e.message]).map(p => `<li>${esc(p)}</li>`).join("")}</ul></div>`);
    let planned = null;
    const reset = () => { planned = null; $("#sbLaunch").disabled = true; };
    const body = () => ({ method: "POST", body: JSON.stringify({ text: $("#sbDoc").value }) });
    const act = async (path, fn) => { msg(`<span class="spinner"></span> Working…`); try { await fn(await call(path, body())); } catch (e) { reset(); err(e); } };
    $("#sbDoc").oninput = reset;
    $("#sbPreset").onchange = e => { $("#sbDoc").value = DEFAULT_DOC.replace("policy: standard", "policy: " + e.target.value); reset(); };
    $("#sbSaved").onchange = async e => { if (!e.target.value) return; try { const d = await call("/configs/" + encodeURIComponent(e.target.value)); $("#sbDoc").value = JSON.stringify(d, null, 2); reset(); msg(`<div class="callout">Loaded ${esc(e.target.value)}. Saved versions are immutable; bump metadata.version to save changes.</div>`); } catch (x) { err(x); } };
    $("#sbValidate").onclick = () => act("/config/validate", r => { msg(`<div class="callout"><b>Valid.</b> policy <code>${esc(r.policy)}</code>, config hash <code>${esc(r.config_hash.slice(0, 16))}</code>, modules ${r.modules.map(m => `<code>${esc(m)}</code>`).join(", ")}.${r.notes.map(n => `<div>${esc(n)}</div>`).join("")}${r.warnings.map(n => `<div class="faint">warning: ${esc(n)}</div>`).join("")}</div>`); });
    $("#sbExplain").onclick = () => act("/config/explain", r => { msg(""); $("#sbOut").innerHTML = `<div class="card flush"><div class="chart-head"><div><h3>Effective configuration</h3><div class="chart-sub">Layers (parent first): ${r.layers.map(l => esc(l.id)).join(" → ")}</div></div></div>${kv(r.effective)}</div>`; });
    $("#sbPlan").onclick = () => act("/config/plan", p => {
      planned = p.plan_hash; $("#sbLaunch").disabled = false;
      msg(`<div class="callout"><b>Dry-run complete.</b> Network traffic: <b>${esc(p.network_traffic)}</b>. Plan hash <code>${esc(p.plan_hash.slice(0, 16))}</code>.</div>`);
      const d = p.rule_summary.decisions;
      $("#sbOut").innerHTML = `<div class="card"><div class="chart-head"><div><h3>Execution plan</h3><div class="chart-sub">${esc(p.network_note || "")}</div></div></div>
      <div class="kpi-strip">${H.stat("Modules", String(p.modules.length), "in execution order")}${H.stat("Rules that will attempt", String(d.will_attempt || 0), `of ${p.rule_summary.total} registered`)}${H.stat("Request ceiling", String(p.expected_requests.hard_ceiling ?? "n/a"), "cap, not a prediction")}${H.stat("Rate ceiling", esc(p.scope.max_rps) + " req/s", "mode " + esc(p.scope.mode))}</div>
      <div class="tablewrap"><table><tr><th>#</th><th>Module</th><th>Status</th><th>Request cap</th><th>Candidate rules</th></tr>${p.modules.map(m => `<tr><td>${m.order}</td><td><a href="#/modules/${encodeURIComponent(m.id)}"><b>${esc(m.id)}</b></a></td><td>${sbadge(m.status)}</td><td>${esc(m.requests && m.requests.cap != null ? m.requests.cap : "n/a")}<div class="sub">${esc(m.requests ? m.requests.unit || "" : "")}</div></td><td>${esc(m.candidate_rules ?? "")}</td></tr>`).join("")}</table></div>
      <h4>Rule decisions</h4><div class="badge-row" style="justify-content:flex-start">${Object.entries(d).map(([k, v]) => `<span class="badge">${esc(k)}: ${v}</span>`).join("")}</div>
      ${(p.blocked_tests || []).length ? `<h4>Blocked by scope or mode</h4><div class="muted" style="font-size:12px">${p.blocked_tests.slice(0, 40).map(b => esc(b.id || JSON.stringify(b))).join(", ")}</div>` : ""}
      ${(p.notes || []).concat(p.warnings || []).map(n => `<div class="callout">${esc(n)}</div>`).join("")}
      <details><summary>Scope, restrictions and schedule</summary><pre class="mono" style="font-size:12px;white-space:pre-wrap">${esc(JSON.stringify({ scope: p.scope, schedule: p.schedule, resources: p.resources }, null, 2))}</pre></details></div>`;
    });
    $("#sbSave").onclick = async () => { try { const r = await call("/configs", body()); toast(`Saved ${r.id}@${r.version}`, "success"); } catch (e) { err(e); } };
    $("#sbLaunch").onclick = async () => {
      if (!planned) return;
      if (!confirm("Launch this scan? The backend re-validates scope, authorization and time windows.")) return;
      try { const r = await call("/scans/from-config", body()); if (r.plan_hash !== planned) toast("Plan hash differs from the reviewed plan.", "error"); window.location.hash = "#/scans/" + r.id + "/live"; }
      catch (e) { err(e); }
    };
  };

  window.renderModuleDetail = async function (main, H, mid) {
    const { pageHead } = H;
    const m = await call("/modules/" + encodeURIComponent(mid) + "/settings");
    const ctl = (await call("/module-control")).modules.find(x => x.id === mid) || {};
    const rt = ctl.runtime || {};
    main.innerHTML = pageHead(m.name, m.description, `<a class="btn secondary" href="#/modules">All modules</a><a class="btn primary" href="#/builder">Open scan builder</a>`, `<a href="#/modules">Module control</a><span class="sep">/</span><span class="mono">${esc(m.id)}</span>`) +
      `<div class="finding-summary">${sbadge(m.status)}<span class="badge">${esc(m.kind)}</span><span class="badge ${rt.state === "available" ? "confirm" : "potential"}">runtime: ${esc(rt.state || "unknown")}</span><span class="faint">${esc(rt.detail || "")}</span></div>
      <div class="grid grid-2 section"><div class="card"><h3>Safety</h3><ul>${(m.safety || []).map(x => `<li>${esc(x)}</li>`).join("") || "<li class='faint'>None recorded</li>"}</ul><h3>Limitations</h3><ul>${(m.limitations || []).map(x => `<li>${esc(x)}</li>`).join("") || "<li class='faint'>None recorded</li>"}</ul>
      <p class="muted" style="font-size:12px">Minimum useful scope mode: <b>${esc(m.min_mode)}</b>. Rules: ${ctl.rules_implemented ?? 0} implemented of ${ctl.rules ?? 0} mapped. Policies using it: ${(ctl.profiles || []).map(esc).join(", ") || "none"}.</p></div>
      <div class="card"><h3>Typed settings</h3><p class="muted" style="font-size:12px">Edit values, then copy the generated <code>modules.settings</code> block into the scan builder. The backend validates every value when the configuration is validated.</p><div id="mdForm" class="stack"></div><label class="field"><span>Configuration fragment</span><textarea id="mdOut" class="mono" rows="8" readonly aria-label="Generated configuration fragment" style="width:100%;font-size:12px"></textarea></label><div class="toolbar"><button class="btn secondary" id="mdCopy">Copy fragment</button></div></div></div>`;
    const form = main.querySelector("#mdForm"), out = main.querySelector("#mdOut");
    form.innerHTML = (m.settings || []).length ? (m.settings || []).map(s => {
      const id = "ms_" + s.key, rng = s.minimum != null || s.maximum != null ? ` (${s.minimum ?? "…"} to ${s.maximum ?? "…"}${s.unit ? " " + esc(s.unit) : ""})` : "";
      const dis = s.local_only ? " disabled" : "";
      const input = s.type === "boolean" ? `<input id="${id}" type="checkbox" data-key="${esc(s.key)}" data-type="boolean"${dis}>` :
        `<input id="${id}" data-key="${esc(s.key)}" data-type="${esc(s.type)}" ${s.type === "integer" || s.type === "number" ? `type="number" step="${s.type === "integer" ? 1 : "any"}"` : "type=\"text\""} placeholder="${esc(s.default ?? "policy default")}"${s.minimum != null ? ` min="${s.minimum}"` : ""}${s.maximum != null ? ` max="${s.maximum}"` : ""}${dis}>`;
      return `<label class="field"><span>${esc(s.key)}${rng}</span>${input}<small>${esc(s.description)}${s.local_only ? " Server-side paths: set through the CLI only." : ""}</small></label>`;
    }).join("") : `<p class="faint">This module has no tunable settings; its limits come from the policy and scope.</p>`;
    const render = () => {
      const o = {};
      form.querySelectorAll("[data-key]").forEach(el => {
        const t = el.dataset.type; let v = null;
        if (t === "boolean") { if (el.checked) v = true; }
        else if (el.value.trim() !== "") {
          if (t === "integer" || t === "number") v = Number(el.value);
          else if (t === "string_list") v = el.value.split(",").map(x => x.trim()).filter(Boolean);
          else if (t === "integer_list") v = el.value.split(",").map(x => Number(x.trim())).filter(x => !isNaN(x));
          else v = el.value.trim();
        }
        if (v !== null) o[el.dataset.key] = v;
      });
      out.value = Object.keys(o).length ? `modules:\n  settings:\n    ${mid}:\n` + Object.entries(o).map(([k, v]) => `      ${k}: ${JSON.stringify(v)}`).join("\n") + "\n" : "# no overrides: the policy defaults apply\n";
    };
    form.oninput = render; form.onchange = render; render();
    main.querySelector("#mdCopy").onclick = async () => { try { await navigator.clipboard.writeText(out.value); H.toast("Fragment copied.", "success"); } catch (_) { out.select(); H.toast("Select and copy the fragment manually.", "error"); } };
  };

  window.renderModuleControl = async function (host) {
    const d = await call("/module-control");
    const counts = {}; d.modules.forEach(m => { counts[m.status] = (counts[m.status] || 0) + 1; });
    host.innerHTML = `<div class="card flush"><div class="chart-head"><div><h3>Module status and settings</h3><div class="chart-sub">${Object.entries(counts).map(([k, v]) => `${v} ${esc((STATUS[k] || [k])[0].toLowerCase())}`).join(" · ")}. Runtime availability is measured when this page loads.</div></div></div>
    <div class="tablewrap"><table><tr><th>Module</th><th>Status</th><th>Runtime</th><th>Rules</th><th>Settings</th></tr>${d.modules.map(m => `<tr><td><a href="#/modules/${encodeURIComponent(m.id)}"><b class="mono">${esc(m.id)}</b></a><div class="sub">${esc(m.name)}</div></td><td>${sbadge(m.status)}</td><td><span class="badge ${m.runtime.state === "available" ? "confirm" : "potential"}">${esc(m.runtime.state)}</span></td><td>${m.rules_implemented}/${m.rules}</td><td>${(m.settings || []).length}</td></tr>`).join("")}</table></div></div>`;
  };

  window.renderRunControls = async function (host, scanId, H) {
    const base = "/scans/" + encodeURIComponent(scanId);
    host.innerHTML = `<div class="card"><div class="chart-head"><div><h3>Run control</h3><div class="chart-sub" id="rcState">Reading control state…</div></div></div>
      <div class="toolbar"><button class="btn secondary" id="rcPause">Pause</button><button class="btn secondary" id="rcResume">Resume</button><label class="field" style="flex-direction:row;align-items:center;gap:8px"><span>Throttle (req/s)</span><input id="rcRps" type="number" min="0.1" max="50" step="0.1" style="width:90px" aria-label="Requests per second"></label><button class="btn secondary" id="rcThrottle">Apply</button><span class="grow"></span></div>
      <p class="muted" style="font-size:12px">Pause holds network requests; nothing is dropped. Throttle can only lower the rate below the scope ceiling. Cancel and the emergency stop are separate controls.</p></div>`;
    const paint = c => { host.querySelector("#rcState").textContent = `State: ${c.state}${c.rps ? ` · throttled to ${c.rps} req/s` : ""}`; };
    const run = async (p, o) => { try { paint(await call(base + p, { method: "POST", ...(o || {}) })); } catch (e) { H.toast(e.message, "error"); } };
    paint(await call(base + "/control").catch(() => ({ state: "unknown" })));
    host.querySelector("#rcPause").onclick = () => run("/pause");
    host.querySelector("#rcResume").onclick = () => run("/resume");
    host.querySelector("#rcThrottle").onclick = () => { const v = Number(host.querySelector("#rcRps").value); if (!(v > 0)) return H.toast("Enter a rate above 0.", "error"); run("/throttle", { body: JSON.stringify({ rps: v }) }); };
  };

  window.renderManifest = async function (host, scanId) {
    try {
      const r = await call("/scans/" + encodeURIComponent(scanId) + "/manifest?verify=true");
      const m = r.manifest, v = r.verification || {};
      host.innerHTML = `<div class="card"><h3>Reproducibility manifest</h3><div class="kpi-strip"><div class="kpi"><div class="kpi-label">Config hash</div><div class="kpi-value mono" style="font-size:13px">${esc(m.config.hash.slice(0, 16))}</div></div><div class="kpi"><div class="kpi-label">Plan hash</div><div class="kpi-value mono" style="font-size:13px">${esc(String(m.plan_hash || "").slice(0, 16))}</div></div><div class="kpi"><div class="kpi-label">APEX</div><div class="kpi-value">${esc(m.tool.apex)}</div></div><div class="kpi"><div class="kpi-label">Rules pinned</div><div class="kpi-value">${Object.keys(m.registry.selected_rules).length}</div></div></div>
      <div class="callout">${v.reproducible_with_current_install ? "No drift: this installation has the same version and rule definitions." : "Drift detected: " + (v.drift || []).map(esc).join("; ")}</div>
      <details><summary>Full manifest</summary><pre class="mono" style="font-size:12px;white-space:pre-wrap;max-height:420px;overflow:auto">${esc(JSON.stringify(m, null, 2))}</pre></details></div>`;
    } catch (e) { host.innerHTML = `<div class="callout">${esc(e.message)}</div>`; }
  };
})();
