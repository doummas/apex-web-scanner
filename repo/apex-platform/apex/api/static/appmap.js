// Application inventory views. Every node, edge and row comes from the stored
// /application record; nothing is generated client-side beyond layout geometry.
(function () {
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const token = () => localStorage.getItem("apex_token");
  const when = v => typeof v === "number" ? new Date(v * 1000).toISOString().replace(".000Z", "Z") : (v || "Not recorded");
  const COLORS = { application: "var(--graph-application)", page: "var(--graph-page)", endpoint: "var(--graph-endpoint)", form: "var(--graph-form)", resource: "var(--graph-resource)",
    technology: "var(--graph-technology)", component: "var(--graph-component)", control: "var(--graph-control)", hypothesis: "var(--graph-hypothesis)", trust_boundary: "var(--graph-boundary)",
    entry_point: "var(--graph-entry)", third_party_resource: "var(--graph-third-party)", api_document: "var(--graph-api-document)", source_file: "var(--graph-source)", identity: "var(--graph-identity)", research_hypothesis: "var(--graph-hypothesis)" };

  function table(headers, rows, empty) {
    if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
    return `<div class="tablewrap"><table><tr>${headers.map(h => `<th>${esc(h)}</th>`).join("")}</tr>${rows.join("")}</table></div>`;
  }
  function card(label, value) { return `<div class="appcard"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`; }

  window.renderAppMap = function (app, scanId, root) {
    if (!app) {
      root.innerHTML = `<h3>Application intelligence</h3><p class="empty">Application inventory was not recorded for this scan. This is not evidence that the application has no pages or endpoints.</p>`;
      return;
    }
    const sm = app.summary || {};
    const views = ["Overview", "Sitemap", "Architecture", "Red Team", "Controls", "Hypotheses", "Authorization", "Assumptions", "Plan"];
    root.innerHTML = `<h3>Application intelligence</h3>
      <p class="muted">Built from recorded crawl, resource, endpoint, technology, control and test observations. Research hypotheses are not vulnerability findings.</p>
      <div class="appcards">${card("Pages discovered", sm.pages_discovered || 0)}${card("Observed", sm.pages_observed || 0)}${card("Not visited", sm.pages_not_visited || 0)}
      ${card("Endpoints", sm.endpoints || 0)}${card("Controls", sm.controls || 0)}${card("Hypotheses", sm.hypotheses || 0)}</div>
      <div class="apptabs">${views.map((v, i) => `<button data-av="${esc(v)}" class="${i === 0 ? "on" : ""}">${esc(v)}</button>`).join("")}
      <button id="am-json" class="secondary">Download JSON</button></div><div id="am-view"></div>`;
    const view = root.querySelector("#am-view");
    let current = "Overview";
    function paint(name) {
      current = name;
      root.querySelectorAll("[data-av]").forEach(b => b.classList.toggle("on", b.dataset.av === name));
      if (name === "Overview") view.innerHTML = overview();
      else if (name === "Sitemap") view.innerHTML = `<div id="am-tool"><label>Search pages<input id="am-q" type="text" placeholder="path or title"></label></div><div id="am-sitemap"></div>`;
      else if (name === "Architecture") graphView("architecture");
      else if (name === "Red Team") graphView("rtig");
      else if (name === "Controls") view.innerHTML = controls();
      else if (name === "Hypotheses") view.innerHTML = hypotheses();
      else if (name === "Authorization") view.innerHTML = authorization();
      else if (name === "Assumptions") view.innerHTML = assumptions();
      else view.innerHTML = plan();
      if (name === "Sitemap") sitemap();
      if (name === "Architecture" || name === "Red Team") drawGraph(name);
    }
    root.querySelectorAll("[data-av]").forEach(b => b.onclick = () => paint(b.dataset.av));
    root.querySelector("#am-json").onclick = async () => {
      try {
        const r = await fetch(`/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=json`, { headers: token() ? { Authorization: "Bearer " + token() } : {} });
        if (!r.ok) throw new Error(await r.text());
        const b = await r.blob(), u = URL.createObjectURL(b), a = document.createElement("a");
        a.href = u; a.download = `apex-${scanId}-application.json`; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(u), 30000);
      } catch (e) { alert("Export failed: " + e.message); }
    };

    function overview() {
      const p = app.plan || {};
      return `<div class="appgrid"><div><h4>Inventory</h4>${table(["Item", "Count"], [
        ["pages discovered", sm.pages_discovered], ["pages observed", sm.pages_observed], ["not visited", sm.pages_not_visited], ["blocked", sm.pages_blocked],
        ["fetch failures", sm.pages_failed], ["resources", sm.resources], ["third-party resources", sm.third_party_resources],
        ["forms", sm.forms], ["endpoints", sm.endpoints], ["observed endpoints", sm.observed_endpoints],
        ["documented endpoints", sm.documented_endpoints], ["inferred endpoints", sm.inferred_endpoints],
        ["api documents", sm.api_documents], ["technologies", sm.technologies], ["controls", sm.controls],
        ["hypotheses", sm.hypotheses], ["authorization observations", sm.authorization_observations], ["assumptions", sm.assumptions]
      ].map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v || 0)}</td></tr>`), "No inventory counts recorded.")}</div>
      <div><h4>Provenance</h4><p class="muted">Observed = directly seen in a response. Declared = asserted by the application or a document. Inferred = derived from a reference and not executed. Unknown = not established. Research hypotheses never enter confirmed-vulnerability counts.</p>
      ${p.summary ? `<p><b>Plan:</b> ${esc(p.summary.selected)} selected of ${esc(p.summary.registered)} registered; decisions: ${esc(Object.entries(p.summary.decisions || {}).map(([k, v]) => k + " " + v).join(", "))}.</p><p class="muted">${esc(p.execution_note || "")}</p>` : `<p class="empty">No plan rationale recorded for this scan.</p>`}</div></div>`;
    }

    function controls() {
      return table(["Control", "Result", "Inspected", "Tested", "Notes"], (app.controls || []).map(c =>
        `<tr><td>${esc(c.name)}</td><td>${esc(c.result)}</td><td>${c.inspected ? "yes" : "no"}</td><td>${c.tested ? "yes" : "no"}</td><td>${esc(c.notes || "-")}</td></tr>`),
        "No security-control observations recorded. This is not evidence that controls are absent or effective.");
    }
    function hypotheses() {
      if (!(app.hypotheses || []).length) return `<p class="empty">No research hypotheses were generated. This does not mean the corresponding controls are effective.</p>`;
      return (app.hypotheses || []).map(h => `<div class="card hypothesis"><span class="badge">research hypothesis · not a finding</span><span class="badge">${esc(h.status)}</span><span class="badge">${esc(h.confidence)} confidence</span>
        <h4>${esc(h.id)} — ${esc(h.title)}</h4><p><code>${esc(h.asset)}</code>${(h.cwe || []).length ? " · " + esc((h.cwe || []).join(", ")) : ""}</p>
        <dl><dt>Observed</dt><dd>${esc(h.observed)}</dd><dt>Expected control</dt><dd>${esc(h.expected_control)}</dd><dt>Unknown</dt><dd>${esc(h.unknown)}</dd><dt>Verification</dt><dd>${esc(h.verification)}</dd></dl></div>`).join("");
    }
    function authorization() {
      if (!(app.authorization_matrix || []).length) return `<p class="empty">No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.</p>`;
      return table(["Identity", "Role", "Resource", "Expected", "Status", "Allowed", "Conclusion"], (app.authorization_matrix || []).map(x =>
        `<tr><td>${esc(x.identity)}</td><td>${esc(x.role)}</td><td><code>${esc(x.resource)}</code></td><td>${esc(x.expected)}</td><td>${esc(x.observed_status)}</td><td>${esc(x.allowed)}</td><td>${esc(x.conclusion)}</td></tr>`), "");
    }
    function assumptions() {
      return table(["ID", "Assumption", "Basis", "Impact", "Status"], (app.assumption_ledger || []).map(a =>
        `<tr><td>${esc(a.id)}</td><td>${esc(a.assumption)}</td><td>${esc(a.basis)}</td><td>${esc(a.impact)}</td><td>${esc(a.status)}</td></tr>`),
        "No Security Assumption Ledger entries recorded.");
    }
    function plan() {
      const p = app.plan || {};
      if (!p.summary) return `<p class="empty">No scan-plan rationale recorded. This is not evidence that every rule was appropriate.</p>`;
      return `<div class="warn">${esc(p.execution_note || "")}</div><p>${esc(p.safety_note || "")}</p>${table(["Rule", "Decision", "Cost", "Reasons"], (p.rules || p.decisions || []).map(d =>
        `<tr><td><code>${esc(d.id || d.rule_id || d.test_id)}</code></td><td>${esc(d.decision)}</td><td>${esc(d.estimated_cost || d.cost || "-")}</td><td>${esc((d.reasons || []).join("; "))}</td></tr>`), "No rule decisions recorded.")}`;
    }

    function sitemap() {
      const box = view.querySelector("#am-sitemap");
      const pages = (app.pages || []).slice().sort((a, b) => String(a.path || "").localeCompare(String(b.path || "")));
      if (!pages.length) { box.innerHTML = `<p class="empty">No pages recorded. This is not evidence that the site has no pages.</p>`; return; }
      const byUrl = new Map(pages.map(p => [p.url, p]));
      const navEdges = pages.filter(p => p.navigation_parent && byUrl.has(p.navigation_parent)).length;
      const pathEdges = pages.filter(p => p.url_parent && byUrl.has(p.url_parent)).length;
      let mode = navEdges ? "navigation" : "path", viewMode = "tree", query = "", stateFilter = "", zoom = 1, displayed = 240;
      const collapsed = new Set();
      function treeData() {
        const children = new Map(), roots = [];
        pages.forEach(p => {
          const raw = mode === "navigation" ? (p.navigation_parent || p.url_parent) : (p.url_parent || p.navigation_parent);
          const parent = raw && raw !== p.url && byUrl.has(raw) ? raw : null;
          if (parent) { if (!children.has(parent)) children.set(parent, []); children.get(parent).push(p); }
          else roots.push(p);
        });
        children.forEach(list => list.sort((a, b) => String(a.path || "").localeCompare(String(b.path || ""))));
        return { children, roots };
      }
      function toolbar() {
        return `<div class="sitemap-toolbar"><div class="segmented" id="am-view"><button data-view="tree" class="${viewMode === "tree" ? "active" : ""}">Tree</button><button data-view="graph" class="${viewMode === "graph" ? "active" : ""}">Graph</button></div><div class="segmented" id="am-hier"><button data-mode="navigation" class="${mode === "navigation" ? "active" : ""}">Navigation links</button><button data-mode="path" class="${mode === "path" ? "active" : ""}">URL path</button></div><select id="am-state" aria-label="Filter page state"><option value="">All page states</option><option${stateFilter === "observed" ? " selected" : ""}>observed</option><option${stateFilter === "discovered" ? " selected" : ""}>discovered</option><option${stateFilter === "blocked" ? " selected" : ""}>blocked</option></select><span class="grow"></span><span class="zoombar"><button id="am-zin" aria-label="Zoom in">+</button><button id="am-zout" aria-label="Zoom out">−</button><button id="am-zreset" aria-label="Reset zoom">Reset</button></span><a class="btnlink" href="/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=mermaid&view=sitemap" target="_blank">Mermaid</a><a class="btnlink" href="/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=svg&view=sitemap" target="_blank">SVG</a><a class="btnlink" href="/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=json" target="_blank">JSON</a></div>`;
      }
      function baseState() {
        const { children, roots } = treeData();
        const matches = new Set();
        if (query || stateFilter) {
          const hit = p => (!query || (String(p.path || "") + " " + String(p.title || "") + " " + String(p.state || "") + " " + String(p.discovery_source || "")).toLowerCase().includes(query)) && (!stateFilter || p.state === stateFilter);
          const parents = new Map(); pages.forEach(p => { const raw = mode === "navigation" ? (p.navigation_parent || p.url_parent) : (p.url_parent || p.navigation_parent); if (raw) parents.set(p.url, raw); });
          pages.filter(hit).forEach(p => { matches.add(p.url); let cur = parents.get(p.url), guard = 0; while (cur && guard++ < 80) { matches.add(cur); cur = parents.get(cur); } });
        }
        return { children, roots, matches };
      }
      function paintTree() {
        const { children, roots, matches } = baseState();
        let count = 0; const lines = [];
        function walk(p, depth) {
          if (count >= displayed) return;
          if ((query || stateFilter) && !matches.has(p.url)) return;
          count++;
          const kids = children.get(p.url) || [];
          const open = query || stateFilter ? true : !collapsed.has(p.url);
          const glyph = p.state === "observed" ? "●" : p.state && String(p.state).indexOf("blocked") >= 0 ? "⊘" : "○";
          lines.push(`<li class="tree-node" data-depth="${depth}"><div class="tree-row" data-id="${esc(p.id || p.url)}"><button class="tree-toggle" data-url="${esc(p.url)}" aria-label="${open ? "Collapse" : "Expand"} ${esc(p.path || p.url)}" ${kids.length ? "" : "disabled"}>${kids.length ? (open ? "▾" : "▸") : "·"}</button><span class="tree-state state-${esc(p.state)}" title="${esc(p.state)}">${glyph}</span><span class="tree-label"><code>${esc(p.path || p.url || "/")}</code>${p.title ? `<span class="tree-title">${esc(p.title)}</span>` : ""}</span><span class="tree-badges"><span class="badge">${esc(p.state || "unknown")}</span><span class="tree-source">${esc(p.discovery_source || "unknown")}</span></span></div>`);
          if (kids.length && open) { lines.push(`<ul class="tree-children">`); kids.forEach(c => walk(c, depth + 1)); lines.push(`</ul>`); }
          lines.push(`</li>`);
        }
        roots.forEach(p => walk(p, 0));
        const left = (query || stateFilter) ? matches.size : pages.length;
        box.innerHTML = toolbar() + `<div class="sitemap-meta"><span>${esc(mode === "navigation" ? "Observed navigation parent" : "Observed URL-path parent")}</span><span>·</span><span>${navEdges} navigation edge(s), ${pathEdges} URL-path edge(s) recorded</span><span>·</span><span>${count} of ${left} row(s) rendered</span></div><div class="surface-layout"><div class="tree-viewport" id="am-treebox"><div class="tree-canvas" style="--tree-scale:${zoom}"><ul class="sitetree">${lines.join("")}</ul></div></div><aside id="am-inspect" class="inspect side-inspect" hidden></aside></div>${count < left ? `<div class="tree-more"><button class="btn sm secondary" id="am-more">Render next 240 rows</button><span class="muted">${left - count} row(s) remain. Nothing is discarded.</span></div>` : `<p class="muted tree-foot">● observed · ○ discovered but not observed · ⊘ blocked. Hierarchy comes from recorded parent fields, never URL indentation invented in the browser. ${mode === "path" ? "URL-path ancestry is shown because recorded navigation parent links are sparse." : ""}</p>`}`;
        wire();
        const vp = box.querySelector("#am-treebox"); let drag = null;
        vp.addEventListener("pointerdown", ev => { if (ev.target.closest("button,a,select")) return; drag = [ev.clientX, ev.clientY, vp.scrollLeft, vp.scrollTop]; vp.setPointerCapture(ev.pointerId); vp.classList.add("dragging"); });
        vp.addEventListener("pointermove", ev => { if (!drag) return; vp.scrollLeft = drag[2] - (ev.clientX - drag[0]); vp.scrollTop = drag[3] - (ev.clientY - drag[1]); });
        vp.addEventListener("pointerup", () => { drag = null; vp.classList.remove("dragging"); });
      }
      function paintGraph() {
        const { children, roots, matches } = baseState();
        const cap = 300, ordered = [];
        function walk(p, depth, seen) { if (ordered.length >= cap || seen.has(p.url)) return; seen.add(p.url); if ((query || stateFilter) && !matches.has(p.url)) return; ordered.push([p, depth]); (children.get(p.url) || []).forEach(c => walk(c, depth + 1, seen)); }
        roots.forEach(p => walk(p, 0, new Set()));
        if (!ordered.length) { box.innerHTML = toolbar() + `<p class="empty">No pages match this filter.</p>`; wire(); return; }
        const pos = {}, perCol = {}; ordered.forEach(([p, d]) => { const n = perCol[d] || 0; perCol[d] = n + 1; pos[p.url] = [40 + d * 210, 46 + n * 26]; });
        let maxY = 80; ordered.forEach(([p]) => { maxY = Math.max(maxY, pos[p.url][1]); });
        const W = 40 + Math.max(...ordered.map(([, d]) => d)) * 210 + 190, H = maxY + 46;
        let h = `<g id="am-sg-t">`;
        ordered.forEach(([p]) => {
          const raw = mode === "navigation" ? (p.navigation_parent || p.url_parent) : (p.url_parent || p.navigation_parent);
          if (raw && pos[raw] && raw !== p.url) h += `<line class="geline" x1="${pos[raw][0]}" y1="${pos[raw][1]}" x2="${pos[p.url][0]}" y2="${pos[p.url][1]}"></line>`;
        });
        ordered.forEach(([p]) => { const col = p.state === "observed" ? "var(--positive)" : p.state && String(p.state).indexOf("blocked") >= 0 ? "var(--negative)" : "var(--faint)"; h += `<g class="snode" data-id="${esc(p.id || p.url)}" transform="translate(${pos[p.url][0]},${pos[p.url][1]})"><circle r="4.5" fill="${col}"></circle><text x="8" y="3.5">${esc(String(p.path || p.url).slice(0, 34))}</text><title>${esc((p.path || p.url) + " · " + (p.state || "unknown") + " · " + (p.discovery_source || "source unknown"))}</title></g>`; });
        h += `</g>`;
        const left = (query || stateFilter) ? matches.size : pages.length;
        box.innerHTML = toolbar() + `<div class="sitemap-meta"><span>${esc(mode === "navigation" ? "Observed navigation parent" : "Observed URL-path parent")}</span><span>·</span><span>${ordered.length} of ${left} node(s) rendered</span>${left > cap ? `<span>· Graph limited to ${cap}; Tree view holds the complete inventory</span>` : ""}</div><div class="surface-layout"><div class="graphwrap sitemap-graph"><svg id="am-sg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMinYMin meet"><g transform="translate(0 0) scale(${zoom})">${h}</g></svg></div><aside id="am-inspect" class="inspect side-inspect" hidden></aside></div><p class="muted tree-foot">Drag the graph to pan, or use the wheel to zoom. Nodes are observed page records; lines show recorded parent relationships.</p>`;
        wire();
        const svg = box.querySelector("#am-sg"), g = svg.querySelector("#am-sg-t"); let sc = zoom, tx = 0, ty = 0, drag = null;
        const apply = () => g.setAttribute("transform", `translate(${tx} ${ty}) scale(${sc})`);
        box.querySelector("#am-zin").onclick = () => { sc = Math.min(3, sc * 1.2); apply(); };
        box.querySelector("#am-zout").onclick = () => { sc = Math.max(.3, sc / 1.2); apply(); };
        box.querySelector("#am-zreset").onclick = () => { sc = 1; tx = 0; ty = 0; apply(); };
        svg.addEventListener("wheel", ev => { ev.preventDefault(); const r = svg.getBoundingClientRect(), mx = (ev.clientX - r.left) * W / r.width, my = (ev.clientY - r.top) * H / r.height, k = ev.deltaY < 0 ? 1.12 : 1 / 1.12; tx = mx - (mx - tx) * k; ty = my - (my - ty) * k; sc = Math.max(.3, Math.min(4, sc * k)); apply(); }, { passive: false });
        svg.addEventListener("pointerdown", ev => { if (ev.target.closest(".snode")) return; drag = [ev.clientX, ev.clientY, tx, ty]; svg.setPointerCapture(ev.pointerId); svg.classList.add("dragging"); });
        svg.addEventListener("pointermove", ev => { if (!drag) return; tx = drag[2] + (ev.clientX - drag[0]) * W / svg.getBoundingClientRect().width; ty = drag[3] + (ev.clientY - drag[1]) * H / svg.getBoundingClientRect().height; apply(); });
        svg.addEventListener("pointerup", () => { drag = null; svg.classList.remove("dragging"); });
        svg.querySelectorAll(".snode").forEach(n => n.onclick = ev => { ev.stopPropagation(); const p = pages.find(x => (x.id || x.url) === n.dataset.id); if (p) inspect(p, "Page"); });
      }
      function paint() { if (viewMode === "graph") paintGraph(); else paintTree(); }
      function wire() {
        box.querySelectorAll("[data-view]").forEach(b => b.onclick = () => { viewMode = b.dataset.view; displayed = 240; paint(); });
        box.querySelectorAll("[data-mode]").forEach(b => b.onclick = () => { mode = b.dataset.mode; collapsed.clear(); displayed = 240; paint(); });
        box.querySelector("#am-state").onchange = e => { stateFilter = e.target.value; displayed = 240; paint(); };
        box.querySelectorAll(".tree-toggle").forEach(b => b.onclick = ev => { ev.stopPropagation(); if (b.disabled) return; const u = b.dataset.url; if (collapsed.has(u)) collapsed.delete(u); else collapsed.add(u); paint(); });
        box.querySelectorAll(".tree-row").forEach(row => row.onclick = () => { const p = pages.find(x => (x.id || x.url) === row.dataset.id); if (p) inspect(p, "Page"); });
        const more = box.querySelector("#am-more"); if (more) more.onclick = () => { displayed += 240; paint(); };
        if (viewMode === "tree") { const zi = box.querySelector("#am-zin"); if (zi) { zi.onclick = () => { zoom = Math.min(1.6, zoom + .1); paint(); }; box.querySelector("#am-zout").onclick = () => { zoom = Math.max(.75, zoom - .1); paint(); }; box.querySelector("#am-zreset").onclick = () => { zoom = 1; paint(); }; } }
      }
      paint();
      const q = view.querySelector("#am-q");
      q.oninput = () => { query = q.value.trim().toLowerCase(); displayed = 240; paint(); };
    }

    function inspect(obj, kind) {
      const el = view.querySelector("#am-inspect");
      if (!el) return;
      el.hidden = false;
      el.innerHTML = `<div class="inspecthead"><b>${esc(kind)}</b><button id="am-closei">Close</button></div><pre>${esc(JSON.stringify(obj, null, 2))}</pre>`;
      el.querySelector("#am-closei").onclick = () => { el.hidden = true; };
    }

    function graphView(which) {
      const g = which === "rtig" ? (app.rtig || {}) : (app.architecture || {});
      view.innerHTML = `<div id="am-tool"><label>Search nodes<input id="am-q" type="text" placeholder="label, path, type"></label>
        <span class="zoombar"><button id="am-zin">+</button><button id="am-zout">−</button><button id="am-zreset">Reset</button></span>
        <a class="btnlink" href="/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=mermaid&view=${which}" target="_blank">Mermaid</a>
        <a class="btnlink" href="/api/scans/${encodeURIComponent(scanId)}/application/export?fmt=svg&view=${which}" target="_blank">SVG</a></div>
        <div class="graphwrap"><div id="am-legend" class="legend"></div><svg id="am-g" xmlns="http://www.w3.org/2000/svg"></svg></div><div id="am-inspect" class="inspect" hidden></div>
        <p class="muted">Drag to pan, use the wheel or buttons to zoom. Dashed nodes were inferred, not executed. Click a node to inspect its recorded fields.</p>`;
      view._graph = g;
    }

    function drawGraph(which, pageNo = 1) {
      const g = view._graph || {};
      const allNodes = g.nodes || [], edges = g.edges || [], pageSize = 200;
      const totalPages = Math.max(1, Math.ceil(allNodes.length / pageSize));
      const page = Math.max(1, Math.min(pageNo, totalPages));
      const nodes = allNodes.slice((page - 1) * pageSize, page * pageSize);
      const svg = view.querySelector("#am-g"), W = 1200;
      if (!nodes.length) { svg.outerHTML = `<p class="empty">No nodes were recorded for this graph.</p>`; return; }
      const types = [...new Set(nodes.map(n => n.type || "other"))].sort((a, b) =>
        nodes.filter(n => n.type === b).length - nodes.filter(n => n.type === a).length), pos = {}, hidden = new Set();
      const cols = types.length > 6 ? 3 : types.length > 3 ? 2 : 1;
      const buckets = Array.from({ length: cols }, () => []), loads = Array(cols).fill(0);
      types.forEach(t => { let ci = 0; for (let i = 1; i < cols; i++) if (loads[i] < loads[ci]) ci = i;
        buckets[ci].push(t); loads[ci] += nodes.filter(n => n.type === t).length + 1; });
      const headers = []; let maxY = 100;
      buckets.forEach((ts, ci) => {
        const x = 36 + ci * (W - 72) / cols; let y = 72;
        ts.forEach(t => {
          headers.push([x, y, t]); y += 24;
          nodes.filter(n => (n.type || "other") === t).forEach(n => { pos[n.id] = [x + 8, y]; y += 29; });
          y += 14; maxY = Math.max(maxY, y);
        });
      });
      const H = Math.max(500, maxY + 24);
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      let h = `<g id="am-t">`;
      edges.forEach(e => { if (pos[e.source] && pos[e.target]) {
        const a = pos[e.source], b = pos[e.target];
        const inferred = String(e.provenance || "").toLowerCase() === "inferred";
        h += `<line class="geline${inferred ? " inferred" : ""}" data-a="${esc(e.source)}" data-b="${esc(e.target)}" x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" marker-end="url(#am-arrow)"><title>${esc(e.type || "")} (${esc(e.provenance || "unknown")})</title></line>`;
      }});
      headers.forEach(([x, y, t]) => {
        h += `<text class="grouphead" x="${x}" y="${y}" fill="${COLORS[t] || "var(--graph-control)"}">${esc(t)} (${nodes.filter(n => n.type === t).length})</text>`;
      });
      nodes.forEach(n => {
        const p = pos[n.id], col = COLORS[n.type] || "var(--graph-control)", prov = String(n.provenance || "unknown").toLowerCase(), inferred = prov === "inferred", verified = String(n.status || (n.attrs || {}).status || "").toLowerCase() === "verified";
        const dash = inferred ? ' stroke-dasharray="3 2"' : (prov === "declared" || prov === "documented") ? ' stroke-dasharray="1 2"' : "";
        h += `<g class="genode prov-${esc(prov)}${verified ? " verified" : ""}" data-id="${esc(n.id)}" data-type="${esc(n.type)}" data-prov="${esc(prov)}" transform="translate(${p[0]},${p[1]})"><circle r="5" fill="${col}"${dash}${verified ? ' stroke="var(--positive)" stroke-width="2"' : ""}></circle>
          <text x="9" y="4">${esc(String(n.label || n.key || "").slice(0, 46))}</text><title>${esc((n.type || "") + ": " + (n.label || n.key || "") + " (" + (n.provenance || "unknown") + ")")}</title></g>`;
      });
      h += `</g><defs><marker id="am-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="var(--graph-edge)"/></marker></defs>`;
      svg.innerHTML = `<rect width="${W}" height="${H}" fill="var(--surface)"/>` + h;
      view.querySelector("#am-legend").innerHTML = types.map(t => `<button class="typechip" data-t="${esc(t)}" style="border-color:${COLORS[t] || "var(--graph-control)"}"><i style="background:${COLORS[t] || "var(--graph-control)"}"></i>${esc(t)} (${nodes.filter(n => n.type === t).length})</button>`).join("");
      view.querySelectorAll(".typechip").forEach(b => b.onclick = () => {
        const t = b.dataset.t; if (hidden.has(t)) hidden.delete(t); else hidden.add(t); b.classList.toggle("off", hidden.has(t));
        svg.querySelectorAll(".genode").forEach(n => n.style.display = hidden.has(n.dataset.type) ? "none" : "");
        svg.querySelectorAll(".geline").forEach(l => { const a = svg.querySelector(`.genode[data-id="${CSS.escape(l.dataset.a)}"]`), c = svg.querySelector(`.genode[data-id="${CSS.escape(l.dataset.b)}"]`); l.style.display = (!a || a.style.display !== "none") && (!c || c.style.display !== "none") ? "" : "none"; });
      });
      svg.querySelectorAll(".genode").forEach(n => n.onclick = ev => { ev.stopPropagation(); inspect(nodes.find(x => x.id === n.dataset.id), "Node"); });
      const q = view.querySelector("#am-q");
      q.oninput = () => { const t = q.value.toLowerCase(); svg.querySelectorAll(".genode").forEach(n => { n.classList.toggle("dim", t && n.textContent.toLowerCase().indexOf(t) < 0); }); };
      // zoom and pan on the transform group
      const tr = view.querySelector("#am-t"); let sc = 1, tx = 0, ty = 0, drag = null;
      const apply = () => tr.setAttribute("transform", `translate(${tx} ${ty}) scale(${sc})`);
      view.querySelector("#am-zin").onclick = () => { sc = Math.min(4, sc * 1.25); apply(); };
      view.querySelector("#am-zout").onclick = () => { sc = Math.max(.3, sc / 1.25); apply(); };
      view.querySelector("#am-zreset").onclick = () => { sc = 1; tx = 0; ty = 0; apply(); };
      const pager = document.createElement("div"); pager.className = "apptabs"; pager.style.marginTop = "8px";
      pager.innerHTML = `<button id="am-gprev" ${page <= 1 ? "disabled" : ""}>Previous nodes</button><span class="muted">Nodes ${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, allNodes.length)} of ${allNodes.length}</span><button id="am-gnext" ${page >= totalPages ? "disabled" : ""}>Next nodes</button>`;
      svg.parentElement.insertAdjacentElement("afterend", pager);
      pager.querySelector("#am-gprev").onclick = () => { if (page > 1) drawGraph(which, page - 1); };
      pager.querySelector("#am-gnext").onclick = () => { if (page < totalPages) drawGraph(which, page + 1); };
      svg.addEventListener("wheel", ev => { ev.preventDefault(); const r = svg.getBoundingClientRect(), mx = (ev.clientX - r.left) * W / r.width, my = (ev.clientY - r.top) * H / r.height;
        const k = ev.deltaY < 0 ? 1.12 : 1 / 1.12; tx = mx - (mx - tx) * k; ty = my - (my - ty) * k; sc = Math.max(.3, Math.min(4, sc * k)); apply(); }, { passive: false });
      svg.addEventListener("pointerdown", ev => { if (ev.target.closest(".genode")) return; drag = [ev.clientX, ev.clientY, tx, ty]; svg.setPointerCapture(ev.pointerId); svg.classList.add("dragging"); });
      svg.addEventListener("pointermove", ev => { if (!drag) return; tx = drag[2] + (ev.clientX - drag[0]) * W / svg.getBoundingClientRect().width; ty = drag[3] + (ev.clientY - drag[1]) * H / svg.getBoundingClientRect().height; apply(); });
      svg.addEventListener("pointerup", () => { drag = null; svg.classList.remove("dragging"); });
    }

    paint("Overview");
  };
})();
