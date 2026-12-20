// Source Code Intelligence dashboard section. Every table, node and edge is
// rendered from the stored source-intelligence snapshot; nothing is inferred
// client-side beyond layout geometry.
(function () {
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const tok = () => localStorage.getItem("apex_token");
  const table = (headers, rows, empty) => rows.length
    ? `<div class="tablewrap"><table><tr>${headers.map(h => `<th>${esc(h)}</th>`).join("")}</tr>${rows.join("")}</table></div>`
    : `<p class="empty">${esc(empty)}</p>`;
  const card = (label, value) => `<div class="appcard"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`;

  async function sourceFile(pid, path, line, snapshot) {
    const q = new URLSearchParams({ path });
    if (snapshot) q.set("snapshot_id", snapshot);
    const r = await fetch(`/api/source/projects/${encodeURIComponent(pid)}/file?${q}`, { headers: tok() ? { Authorization: "Bearer " + tok() } : {} });
    if (!r.ok) throw new Error(await r.text());
    return await r.text();
  }

  function viewer(pid, path, line, snapshot, box) {
    box.hidden = false;
    box.innerHTML = `<div class="inspecthead"><b>${esc(path)}:${esc(line || "")}</b><button data-close>Close</button></div><p class="muted">Content is read from the registered source root at a path recorded in the snapshot. Read-only.</p><pre class="sourceview">Loading...</pre>`;
    box.querySelector("[data-close]").onclick = () => { box.hidden = true; };
    sourceFile(pid, path, line, snapshot).then(text => {
      const lines = text.split("\n");
      box.querySelector(".sourceview").innerHTML = lines.map((t, i) => {
        const n = i + 1, hit = line && n === Number(line);
        return `<span id="src-line-${n}" class="${hit ? "srchit" : ""}"><i>${n}</i>${esc(t) || " "}</span>`;
      }).join("\n");
      const el = box.querySelector(`#src-line-${line}`);
      if (el) el.scrollIntoView({ block: "center" });
    }).catch(e => { box.querySelector(".sourceview").textContent = "Unable to read source: " + e.message; });
  }

  function callGraph(cg) {
    const nodes = (cg.nodes || []).slice(0, 120), edges = cg.edges || [], pos = {};
    if (!nodes.length) return `<p class="empty">No call-graph nodes recorded.</p>`;
    const files = [...new Set(nodes.map(n => n.file || "unknown"))], W = 1100;
    let y = 40, maxY = 80; const groups = [];
    files.forEach(file => {
      const ns = nodes.filter(n => (n.file || "unknown") === file);
      groups.push({ file, start: y });
      ns.forEach(n => { pos[n.id] = [40, y]; y += 34; });
      y += 16; maxY = y;
    });
    let h = `<rect width="${W}" height="${maxY}" fill="var(--surface)"/>`;
    edges.forEach(e => {
      if (!pos[e.source] || !pos[e.target]) return;
      const a = pos[e.source], b = pos[e.target];
      h += `<line x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" stroke="${e.resolved ? "var(--graph-edge)" : "var(--warning)"}" stroke-dasharray="${e.resolved ? "" : "4 3"}"><title>${esc(e.caller + " -> " + e.target + " (" + (e.resolved ? "resolved" : "unresolved") + ")")}</title></line>`;
    });
    groups.forEach(g => { h += `<text x="40" y="${g.start - 14}" class="grouphead">${esc(g.file)}</text>`; });
    nodes.forEach(n => {
      const p = pos[n.id];
      h += `<g transform="translate(${p[0]},${p[1]})"><circle r="5" fill="var(--graph-page)"></circle><text x="10" y="4">${esc(String(n.qualified_name || n.name || n.id).slice(0, 70))}</text><title>${esc((n.kind || "") + " " + (n.qualified_name || "") + " (" + (n.file || "") + ":" + (n.line || "") + ")")}</title></g>`;
    });
    return `<div class="scrollbox"><svg class="srcgraph" viewBox="0 0 ${W} ${maxY}" xmlns="http://www.w3.org/2000/svg">${h}</svg></div><p class="muted">Solid lines resolved to a unique local symbol. Dashed lines are external, dynamic or ambiguous and remain unresolved.</p>`;
  }

  function flowGraph(flows) {
    if (!flows.length) return `<p class="empty">No data-flow paths recorded.</p>`;
    return flows.slice(0, 30).map((f, ix) => {
      const hops = f.hops || [], W = 1100, gap = hops.length > 1 ? (W - 100) / (hops.length - 1) : 0;
      let h = `<rect width="${W}" height="170" fill="var(--surface)"/>`;
      hops.forEach((x, i) => {
        const cx = 50 + i * gap, col = x.kind === "sink" ? "var(--negative)" : x.kind === "source" ? "var(--positive)" : "var(--graph-control)";
        h += `<circle cx="${cx}" cy="60" r="7" fill="${col}"></circle><text x="${cx}" y="88" text-anchor="middle" class="flowlabel">${esc(String(x.kind || ""))}</text><text x="${cx}" y="104" text-anchor="middle" class="flowmeta">${esc(String(x.function || ""))}</text><text x="${cx}" y="120" text-anchor="middle" class="flowmeta">${esc(String(x.file || "") + ":" + String(x.line || ""))}</text>`;
        if (i) h += `<line x1="${50 + (i - 1) * gap}" y1="60" x2="${cx}" y2="60" stroke="var(--graph-edge)" marker-end="url(#srcarrow)"/>`;
      });
      h += `<text x="10" y="20" class="grouphead">Path ${ix + 1}: ${esc(f.context || "flow")} · reachable ${esc(f.reachable)} · heuristic ${esc(f.heuristic)}</text>`;
      return `<div class="scrollbox"><svg class="srcgraph" viewBox="0 0 ${W} 170" xmlns="http://www.w3.org/2000/svg"><defs><marker id="srcarrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="var(--graph-edge)"/></marker></defs>${h}</svg></div>`;
    }).join("");
  }

  window.renderSourceIntel = function (si, scanId, root) {
    root.innerHTML = `<h3>Analyzed source tree</h3>`;
    if (!si) {
      root.innerHTML += `<p class="empty">Source intelligence was not recorded for this scan. This is not evidence that the target has no source code or that its code is secure. Run the source profile through the CLI or re-analyze a registered source project.</p>`;
      return;
    }
    const sm = si.summary || {};
    root.innerHTML += `<p class="muted">Derived from stored source snapshots and the shared APEX findings database. Static observations are not confirmed vulnerabilities. ${esc(si.note || "")}</p>
      <div class="appcards">${card("Projects", sm.projects || 0)}${card("Files", sm.files || 0)}${card("Lines", sm.lines || 0)}${card("Languages", sm.languages || 0)}${card("Frameworks", sm.frameworks || 0)}${card("Dependencies", sm.dependencies || 0)}${card("Observations", sm.defects || 0)}${card("Source findings", sm.findings || 0)}</div>
      <div id="src-projects"></div><div id="src-viewer" class="inspect" hidden></div>`;
    const host = root.querySelector("#src-projects"), viewerBox = root.querySelector("#src-viewer");
    (si.projects || []).forEach((p, idx) => {
      const pid = p.project_key, snapshot = (p.snapshot || {}).id || "", ps = p.summary || {}, inc = p.incremental || {};
      const sec = document.createElement("section"); sec.className = "srcproject"; host.appendChild(sec);
      const langs = (p.languages || []).map(x => `<tr><td>${esc(x.language)}</td><td>${x.files}</td><td>${x.lines}</td><td>${x.files_parsed}</td><td>${x.files_reused}</td><td>${esc(x.deep_analysis)}</td></tr>`);
      const fws = (p.frameworks || []).map(x => `<tr><td>${esc(x.name)}</td><td>${esc((x.evidence || []).join(", ") || x.provenance || "recorded")}</td></tr>`);
      const deps = (p.dependencies || []).map(d => `<tr><td>${esc(d.ecosystem || "-")}</td><td>${esc(d.name || "-")}</td><td>${esc(d.version || "-")}</td><td>${esc(d.file || d.source || "-")}</td></tr>`);
      const files = (p.files || []).map(f => `<tr><td><code>${esc(f.path)}</code></td><td>${esc(f.language)}</td><td>${f.lines}</td><td>${esc(f.parse_status)}</td><td><code>${esc(String(f.sha256 || "").slice(0, 16))}</code></td><td><button class="srcopen" data-p="${esc(pid)}" data-f="${esc(f.path)}" data-s="${esc(snapshot)}">Open</button></td></tr>`);
      const defects = (p.defects || []).map(d => `<tr><td><code>${esc(d.rule_id)}</code></td><td>${esc(d.category)}</td><td><code>${esc(d.file)}:${esc(d.line)}</code></td><td>${esc(d.qualified_function || d.function || "-")}</td><td>${esc(d.severity)}</td><td>${esc(d.title)}</td><td><button class="srcopen" data-p="${esc(pid)}" data-f="${esc(d.file)}" data-l="${esc(d.line)}" data-s="${esc(snapshot)}">Open</button></td></tr>`);
      const findings = (p.findings || []).map(f => `<tr><td><code>${esc(f.id)}</code></td><td><span class="badge">${esc(f.state)}</span></td><td><code>${esc(f.rule_id)}</code></td><td><code>${esc(f.file)}:${esc(f.line)}</code></td><td>${esc(f.function || "-")}</td><td>${esc(f.severity)}</td><td>${esc(f.confidence)}</td><td>${esc(f.root_cause_key || "-")}</td><td><button class="srcopen" data-p="${esc(pid)}" data-f="${esc(f.file)}" data-l="${esc(f.line)}" data-s="${esc(snapshot)}">Navigate</button></td></tr>`);
      const gene = (p.genealogy || []).map(g => `<details><summary>${esc(g.root_cause_key)} — ${esc(g.summary)}</summary><p>${esc(g.caveat)}</p><ul>${(g.locations || []).map(x => `<li><code>${esc(x.file)}:${esc(x.line)}</code></li>`).join("")}</ul></details>`);
      const verify = (p.findings || []).map(f => `<tr><td>${esc(f.id)}</td><td>${esc(f.rule_id)}</td><td>${esc(f.file)}:${esc(f.line)}</td><td>${esc(f.state)}</td><td>${esc(f.confidence)}</td><td>Not independently recorded</td></tr>`);
      sec.innerHTML = `<h3>Project: ${esc(p.root_label || pid)}</h3>
        <p>${esc(ps.files || 0)} files · ${esc(ps.lines || 0)} lines · ${esc(ps.defects || 0)} observations · ${esc(ps.findings || 0)} source findings · snapshot analysis ${esc(inc.mode || "not recorded")}.</p>
        <p class="muted">${esc(inc.note || "No incremental note recorded.")}</p>
        <details open><summary><b>Project, language and framework inventory</b></summary>
          ${table(["Language", "Files", "Lines", "Parsed", "Reused", "Deep analysis"], langs, "No language inventory recorded.")}
          ${table(["Framework", "Evidence"], fws, "No framework evidence recorded.")}
          ${table(["Ecosystem", "Dependency", "Version", "Source"], deps, "No dependencies recorded.")}
          <p class="muted">Dependency entries are inventory only. No vulnerability is asserted unless the existing SCA/OSV path recorded an advisory match.</p>
        </details>
        <details><summary><b>File analysis</b> (${files.length})</summary>${table(["File", "Language", "Lines", "Parse status", "SHA-256", ""], files, "No files recorded.")}</details>
        <details open><summary><b>Live diagnostics and programming bugs</b> (${defects.length})</summary>${table(["Rule", "Category", "Location", "Function", "Severity", "Title", ""], defects, "No defects recorded by the analysis.")}</details>
        <details open><summary><b>Security findings and programming observations</b> (${findings.length})</summary>${table(["Finding", "State", "Rule", "Location", "Function", "Severity", "Confidence", "Root cause", ""], findings, "No source findings recorded. This does not mean the code is secure.")}</details>
        <details><summary><b>Root-cause analysis and bug genealogy</b></summary>${gene.join("") || `<p class="empty">No multi-location root-cause groups recorded. Findings remain independent.</p>`}</details>
        <details open><summary><b>Call graph</b></summary>${callGraph(p.call_graph || {})}</details>
        <details open><summary><b>Data-flow graph</b></summary>${flowGraph((p.data_flow || {}).flows || [])}</details>
        <details><summary><b>Fix verification</b></summary><p class="muted">Static analysis never establishes that a fix is present or effective. A finding absent from a later snapshot is not automatically resolved.</p>${table(["Finding", "Rule", "Location", "State", "Confidence", "Fix verification"], verify, "No source findings recorded.")}</details>
        <details><summary><b>Scan history</b></summary><div class="srchistory" data-p="${esc(pid)}">Loading snapshot history...</div></details>
        <details><summary><b>Source-analysis limitations</b></summary><ul>${(p.limitations || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul></details>`;
      sec.querySelectorAll(".srcopen").forEach(b => b.onclick = () => viewer(b.dataset.p, b.dataset.f, b.dataset.l, b.dataset.s, viewerBox));
      const hist = sec.querySelector(".srchistory");
      hist.closest("details").addEventListener("toggle", async function () {
        if (!this.open || hist.dataset.loaded) return;
        hist.dataset.loaded = "1";
        try {
          const rows = await (await fetch(`/api/source/projects/${encodeURIComponent(pid)}/snapshots`, { headers: tok() ? { Authorization: "Bearer " + tok() } : {} })).json();
          if (!Array.isArray(rows)) throw new Error(rows.detail || "history unavailable");
          hist.innerHTML = table(["Snapshot", "Scan", "Trigger", "Status", "Created", "Files", "Findings"], rows.map(s => {
            const m = s.summary || {};
            return `<tr><td><code>${esc(s.id)}</code></td><td>${esc(s.scan_id || "-")}</td><td>${esc(s.trigger || "-")}</td><td>${esc(s.status)}</td><td>${esc(new Date((s.created_at || 0) * 1000).toISOString())}</td><td>${esc(m.files || 0)}</td><td>${esc(m.findings || 0)}</td></tr>`;
          }), "No snapshot history recorded.");
        } catch (e) { hist.textContent = "Unable to load history: " + e.message; }
      });
    });
  };
})();
