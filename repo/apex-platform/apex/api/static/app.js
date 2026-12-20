/* APEX dashboard — vanilla ES2020, no build step. All values come from the APEX API. */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const tok = () => localStorage.getItem("apex_token") || "";
const main = $("#main");

const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="4" rx="1"/><rect x="14" y="11" width="7" height="10" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>',
  scan: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5M8 11h6M11 8v6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  radar: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18 6M12 3.5V2M3.5 12H2M12 22v-1.5"/>',
  findings: '<path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9v5M12 17.2v.1"/>',
  coverage: '<path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/>',
  wordpress: '<circle cx="12" cy="12" r="9"/><path d="m5.2 9.2 3.4 9.4 2.5-6.7M10.4 9.2h3.4M16.2 9.2l-2.1 6.2M18.8 9.2 16 17.1"/>',
  source: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
  research: '<path d="M9 3h6M10 3v6.2L4.8 18a2 2 0 0 0 1.7 3h11a2 2 0 0 0 1.7-3L14 9.2V3"/><path d="M7.4 15h9.2"/>',
  reports: '<path d="M6 2.8h8l4 4V21H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
  registry: '<path d="M4 6.5C4 4.6 7.6 3 12 3s8 1.6 8 3.5S16.4 10 12 10 4 8.4 4 6.5Z"/><path d="M4 6.5v5c0 1.9 3.6 3.5 8 3.5s8-1.6 8-3.5v-5M4 11.5v5c0 1.9 3.6 3.5 8 3.5s8-1.6 8-3.5v-5"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.6v-.2h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 7h18s-3 0-3-7M10 20h4"/>',
  moon: '<path d="M20.5 15.4A8.6 8.6 0 0 1 8.6 3.5 8.6 8.6 0 1 0 20.5 15.4Z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9 6.4 6.4M17.6 17.6l1.4 1.5M2 12h2M20 12h2M4.9 19.1l1.4-1.5M17.6 6.4 19 4.9"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m8.5 12 2.3 2.3 4.7-5"/>',
  chevronLeft: '<path d="m14.5 5-7 7 7 7"/>',
  chevronRight: '<path d="m9.5 5 7 7-7 7"/>',
  chevronDown: '<path d="m5 9.5 7 7 7-7"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v6H4V6h6"/>',
  download: '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  check: '<path d="m5 12 4.5 4.5L19 7"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6.1 9A7 7 0 0 1 18.5 7.5L20 12M4 12l1.5 4.5A7 7 0 0 0 17.9 15"/>',
  play: '<path d="m8 5 11 7-11 7V5Z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="1"/>',
  arrowRight: '<path d="M4 12h16M14 6l6 6-6 6"/>',
  activity: '<path d="M3 12h4l2.5-6 4 12 2.5-6h5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18 15 15 0 0 1 0-18Z"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5M3 16l9 5 9-5"/>',
  code: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
  file: '<path d="M6 2.8h8l4 4V21H6z"/><path d="M14 3v4h4"/>',
  target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  book: '<path d="M4 4h6a3 3 0 0 1 3 3v13a3 3 0 0 0-3-3H4z"/><path d="M20 4h-4a3 3 0 0 0-3 3v13a3 3 0 0 1 3-3h4z"/>',
  alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5M12 16.5v.1"/>',
  filter: '<path d="M3 5h18M6.5 12h11M10 19h4"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.1"/>',
  grid: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
  list: '<path d="M9 6h12M9 12h12M9 18h12M4 6h.1M4 12h.1M4 18h.1"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  user: '<circle cx="12" cy="8" r="3.5"/><path d="M5 21a7 7 0 0 1 14 0"/>',
  server: '<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.1M7 17.5h.1"/>',
  dot: '<circle cx="12" cy="12" r="3"/>'
};
function icon(name) { return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.dot}</svg>`; }
function hydrateIcons(root = document) { $$("[data-icon]", root).forEach(el => { el.innerHTML = icon(el.dataset.icon); }); }

async function api(path, opts = {}) {
  const h = { "Content-Type": "application/json" };
  if (tok()) h.Authorization = "Bearer " + tok();
  const r = await fetch("/api" + path, { ...opts, headers: { ...h, ...(opts.headers || {}) } });
  if (!r.ok) throw new Error((await r.text()).trim() || `HTTP ${r.status}`);
  if (r.status === 204) return null;
  return r.json();
}
function reportUrl(scanId, fmt, params) { const q = params ? "?" + new URLSearchParams(params) : ""; return `/api/scans/${encodeURIComponent(scanId)}/report/${encodeURIComponent(fmt)}${q}`; }
async function downloadUrl(url, filename) {
  const r = await fetch(url, { headers: tok() ? { Authorization: "Bearer " + tok() } : {} });
  if (!r.ok) throw new Error((await r.text()).trim() || `HTTP ${r.status}`);
  const b = await r.blob(), u = URL.createObjectURL(b), a = document.createElement("a");
  a.href = u; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(u), 30000);
}

/* ---------- formatting ---------- */
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVS = ["critical", "high", "medium", "low", "info"];
const STATES = ["CONFIRMED", "POTENTIAL", "RESEARCH_VALIDATED", "RESEARCH_CANDIDATE", "INFORMATIONAL"];
function sev(v) { const s = String(v || "info").toLowerCase(); return `<span class="sev ${esc(s)}">${esc(s)}</span>`; }
function status(v) { const s = String(v || "unknown"); return `<span class="status ${esc(s)}">${esc(s.replace(/_/g, " "))}</span>`; }
function stateBadge(v) { const s = String(v || "unknown"); return `<span class="badge ${esc(s)}">${esc(s.replace(/_/g, " "))}</span>`; }
function confidence(v) { return `<span class="confidence ${esc(String(v || "unknown").toLowerCase())}">${esc(v || "unknown")}</span>`; }
function dateTime(v) {
  if (v === null || v === undefined || v === "") return "Not recorded";
  const d = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toISOString().replace("T", " ").replace(/:\d\d\.\d\d\dZ$/, " UTC").replace(/Z$/, " UTC");
}
function dateOnly(v) {
  if (!v) return "Not recorded";
  const d = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  return Number.isNaN(d.getTime()) ? "Not recorded" : d.toISOString().slice(0, 10);
}
function timeOnly(v) { if (!v) return "—"; const d = new Date(v); return Number.isNaN(d.getTime()) ? "—" : d.toISOString().slice(11, 19); }
function duration(a, b) {
  if (!a || !b) return "Not recorded";
  const s = Math.max(0, b - a);
  if (s < 1) return `${(s * 1000).toFixed(0)} ms`;
  if (s < 60) return `${s.toFixed(2)} s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}
function num(v) { return Number(v || 0).toLocaleString("en-US"); }
function one(v) { return v === null || v === undefined || v === "" ? "Not recorded" : String(v); }
function exact(v) { return v === null || v === undefined || v === "" ? "Not recorded" : String(v); }
function titleCase(s) { return String(s || "").replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase()); }
function trunc(s, n) { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; }

/* ---------- cache ---------- */
const CACHE = { scans: null, findings: new Map(), applications: new Map(), sources: new Map(), wordpress: new Map(), graphs: new Map(), timelines: new Map(), coverage: new Map(), templates: null, registry: null };
async function loadScans(force = false) { if (!CACHE.scans || force) CACHE.scans = await api("/scans"); return CACHE.scans; }
async function loadFindings(id) { if (!CACHE.findings.has(id)) CACHE.findings.set(id, await api(`/scans/${encodeURIComponent(id)}/findings`)); return CACHE.findings.get(id); }
async function loadApplication(id) { if (!CACHE.applications.has(id)) { try { CACHE.applications.set(id, await api(`/scans/${encodeURIComponent(id)}/application`)); } catch (_) { CACHE.applications.set(id, null); } } return CACHE.applications.get(id); }
async function loadSource(id) { if (!CACHE.sources.has(id)) { try { CACHE.sources.set(id, await api(`/scans/${encodeURIComponent(id)}/source`)); } catch (_) { CACHE.sources.set(id, null); } } return CACHE.sources.get(id); }
async function loadWordPress(id) { if (!CACHE.wordpress.has(id)) { try { CACHE.wordpress.set(id, await api(`/scans/${encodeURIComponent(id)}/wordpress`)); } catch (_) { CACHE.wordpress.set(id, null); } } return CACHE.wordpress.get(id); }
async function loadGraph(id) { if (!CACHE.graphs.has(id)) { try { CACHE.graphs.set(id, await api(`/scans/${encodeURIComponent(id)}/graph`)); } catch (_) { CACHE.graphs.set(id, null); } } return CACHE.graphs.get(id); }
async function loadTimeline(id, q = "") { const key = id + "|" + q; if (!CACHE.timelines.has(key)) CACHE.timelines.set(key, await api(`/scans/${encodeURIComponent(id)}/timeline${q ? "?q=" + encodeURIComponent(q) : ""}`)); return CACHE.timelines.get(key); }
async function loadCoverage(id) { if (!CACHE.coverage.has(id)) CACHE.coverage.set(id, await api(`/scans/${encodeURIComponent(id)}/coverage`)); return CACHE.coverage.get(id); }
async function loadTemplates() { if (!CACHE.templates) CACHE.templates = await api("/reports/templates"); return CACHE.templates; }
async function loadAllFindings(scans = null) {
  scans = scans || await loadScans();
  const lists = await Promise.all(scans.map(async s => { try { const f = await loadFindings(s.id); return f.map(x => ({ ...x, _scan: s })); } catch (_) { return []; } }));
  return lists.flat();
}

/* ---------- UI atoms ---------- */
function toast(message, kind = "", ms = 4200) {
  const el = document.createElement("div"); el.className = "toast " + kind; el.textContent = message;
  $("#toasts").appendChild(el); setTimeout(() => el.remove(), ms);
}
function emptyState(title, text, actions = "", iconName = "info") {
  return `<div class="empty-state"><div class="empty-icon">${icon(iconName)}</div><h2>${esc(title)}</h2><p>${esc(text)}</p>${actions ? `<div class="empty-actions">${actions}</div>` : ""}</div>`;
}
function errorState(message) { return `<div class="error-state"><b>The APEX API could not complete this request</b><p>${esc(message)}</p></div>`; }
function pageHead(title, description, actions = "", breadcrumb = "") {
  return `<div class="page-head"><div class="page-head-main">${breadcrumb ? `<div class="breadcrumb">${breadcrumb}</div>` : ""}<h1>${esc(title)}</h1>${description ? `<p>${esc(description)}</p>` : ""}</div>${actions ? `<div class="page-head-actions">${actions}</div>` : ""}</div>`;
}
function sectionHead(title, meta = "", level = 2) { const h = level === 3 ? "h3" : "h2"; return `<div class="section-head"><${h}>${esc(title)}</${h}>${meta ? `<div class="section-meta">${meta}</div>` : ""}</div>`; }
function tbl(headers, rows, opts = {}) {
  if (!rows.length) return `<div class="table-empty">${esc(opts.empty || "No records.")}</div>`;
  const th = headers.map(h => { const o = typeof h === "string" ? { label: h } : h; return `<th class="${esc(o.cls || "")}">${esc(o.label)}</th>`; }).join("");
  const body = rows.map(row => `<tr${opts.rowAttrs ? " " + opts.rowAttrs(row) : ""}>${row.map((cell, i) => {
    if (cell && typeof cell === "object" && cell.h !== undefined) return `<td class="${esc(cell.cls || "")}${i === 0 ? " primary" : ""}" data-label="${esc(cell.label !== undefined ? cell.label : (typeof headers[i] === "string" ? headers[i] : headers[i].label))}">${cell.h}</td>`;
    const label = cell && typeof cell === "object" && cell.label !== undefined ? cell.label : (typeof headers[i] === "string" ? headers[i] : headers[i].label);
    const cls = cell && typeof cell === "object" ? cell.cls || "" : "";
    const val = cell && typeof cell === "object" && cell.v !== undefined ? cell.v : cell;
    return `<td class="${esc(cls)}${i === 0 ? " primary" : ""}" data-label="${esc(label)}">${esc(val === null || val === undefined || val === "" ? "—" : val)}</td>`;
  }).join("")}</tr>`).join("");
  return `<div class="table-wrap"><table class="${opts.cls || ""}"><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table></div>`;
}
function segmented(name, options, current) { return `<div class="segmented" data-seg="${esc(name)}">${options.map(o => `<button type="button" data-value="${esc(o.value)}" class="${o.value === current ? "active" : ""}">${esc(o.label)}</button>`).join("")}</div>`; }
function stackBar(items, total) {
  total = total || items.reduce((a, b) => a + b.value, 0);
  if (!total) return `<div class="stacked" aria-hidden="true"></div>`;
  return `<div class="stacked" role="img" aria-label="${esc(items.map(i => i.label + ": " + i.value).join(", "))}">${items.filter(i => i.value > 0).map(i => `<span style="width:${(i.value / total * 100).toFixed(2)}%;background:${i.color}" title="${esc(i.label)}: ${i.value}"></span>`).join("")}</div>`;
}
function barList(items, colorClass = "") {
  if (!items.length) return `<p class="empty">No recorded data for this chart.</p>`;
  const max = Math.max(...items.map(i => i.value), 1);
  return `<div class="bar-list">${items.map(i => `<div class="bar-row"><span class="label" title="${esc(i.label)}">${esc(i.label)}</span><span class="bar-track"><span class="bar-fill ${esc(i.cls || colorClass)}" style="width:${(i.value / max * 100).toFixed(1)}%"></span></span><span class="value">${num(i.value)}</span></div>`).join("")}</div>`;
}
function niceMax(v) { if (v <= 4) return 4; const p = Math.pow(10, Math.floor(Math.log10(v))); const n = v / p; return (n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; }
function columnChart(labels, values, opts = {}) {
  const W = 720, H = opts.height || 210, ml = 38, mr = 14, mt = 16, mb = 28, pw = W - ml - mr, ph = H - mt - mb;
  const max = niceMax(Math.max(...values, 0)), n = Math.max(values.length, 1), bw = Math.min(30, pw / n * .58);
  let grid = "";
  for (let i = 0; i <= 4; i++) { const y = mt + ph - i / 4 * ph; grid += `<line x1="${ml}" y1="${y}" x2="${W - mr}" y2="${y}" stroke="var(--chart-grid)"/><text x="${ml - 7}" y="${y + 3}" text-anchor="end" font-size="11" fill="var(--chart-axis)">${Math.round(max * i / 4)}</text>`; }
  const bars = values.map((v, i) => { const x = ml + (i + .5) * pw / n - bw / 2, h = max ? v / max * ph : 0, y = mt + ph - h; return `<g><rect x="${x}" y="${y}" width="${bw}" height="${Math.max(h, v ? 1 : 0)}" rx="1" fill="var(--accent)"><title>${esc(labels[i])}: ${v}</title></rect>${i % (opts.labelEvery || 1) === 0 ? `<text x="${x + bw / 2}" y="${H - 8}" text-anchor="middle" font-size="11" fill="var(--chart-axis)">${esc(labels[i])}</text>` : ""}</g>`; }).join("");
  return `<div class="chart-wrap" role="img" aria-label="${esc(opts.label || "Column chart")}: ${esc(labels.map((l, i) => l + " " + values[i]).join(", "))}"><svg viewBox="0 0 ${W} ${H}" width="100%" preserveAspectRatio="xMidYMid meet">${grid}${bars}</svg></div>`;
}
function stat(label, value, foot = "", accent = false) { return `<div class="kpi${accent ? " has-accent" : ""}"><span class="kpi-accent"></span><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${value}</div>${foot ? `<div class="kpi-foot">${foot}</div>` : ""}</div>`; }

/* ---------- shell ---------- */
const NAV = [
  { label: "Overview", items: [{ id: "dashboard", label: "Dashboard", icon: "dashboard", href: "#/dashboard" }, { id: "scans", label: "Scans", icon: "scan", href: "#/scans" }] },
  { label: "Reconnaissance", items: [{ id: "new", label: "New scan", icon: "plus", href: "#/scans/new" }, { id: "builder", label: "Scan builder", icon: "code", href: "#/builder" }, { id: "surface", label: "Attack surface", icon: "radar", href: "#/surface" }] },
  { label: "Assessment", items: [{ id: "findings", label: "Findings", icon: "findings", href: "#/findings" }, { id: "coverage", label: "Coverage", icon: "coverage", href: "#/coverage" }, { id: "wordpress", label: "WordPress", icon: "wordpress", href: "#/wordpress" }] },
  { label: "Intelligence", items: [{ id: "vpi", label: "Vulnerability intelligence", icon: "radar", href: "#/vpi" }, { id: "source", label: "Source intelligence", icon: "source", href: "#/source" }, { id: "research", label: "Research", icon: "research", href: "#/research" }] },
  { label: "Reporting", items: [{ id: "reports", label: "Reports", icon: "reports", href: "#/reports" }] },
  { label: "System", items: [{ id: "modules", label: "Module control", icon: "layers", href: "#/modules" }, { id: "registry", label: "Test registry", icon: "registry", href: "#/registry" }, { id: "settings", label: "Settings", icon: "settings", href: "#/settings" }] }
];
function navMatches(item, path) {
  if (item.id === "dashboard") return path === "/dashboard" || path === "/";
  if (item.id === "scans") return path === "/scans" || (path.startsWith("/scans/") && path !== "/scans/new");
  return path.startsWith("/" + item.id);
}
function renderNav(path) {
  $("#sideNav").innerHTML = NAV.map(g => `<div class="nav-group"><div class="nav-group-label">${esc(g.label)}</div>${g.items.map(i => `<a class="nav-item${navMatches(i, path) ? " active" : ""}" href="${i.href}" title="${esc(i.label)}"${navMatches(i, path) ? ' aria-current="page"' : ""}>${icon(i.icon)}<span class="nav-label">${esc(i.label)}</span></a>`).join("")}</div>`).join("");
}
function parsePath() { const raw = location.hash.replace(/^#/, "") || "/dashboard"; return raw.startsWith("/") ? raw : "/" + raw; }
function navigate(to) { if (location.hash === to) renderRoute(); else location.hash = to; }
function setTheme(t) {
  document.documentElement.dataset.theme = t; localStorage.setItem("apex_theme", t);
  const btn = $("#themeBtn"); if (btn) { btn.innerHTML = icon(t === "dark" ? "moon" : "sun"); btn.setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme"); }
}
function initShell() {
  setTheme(localStorage.getItem("apex_theme") || "dark");
  if (localStorage.getItem("apex_sidebar") === "collapsed") document.body.classList.add("sidebar-collapsed");
  hydrateIcons();
  $("#themeBtn").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  $("#collapseBtn").onclick = () => { document.body.classList.toggle("sidebar-collapsed"); localStorage.setItem("apex_sidebar", document.body.classList.contains("sidebar-collapsed") ? "collapsed" : "expanded"); $("#collapseBtn").innerHTML = icon(document.body.classList.contains("sidebar-collapsed") ? "chevronRight" : "chevronLeft"); };
  $("#collapseBtn").innerHTML = icon(document.body.classList.contains("sidebar-collapsed") ? "chevronRight" : "chevronLeft");
  $("#mobileMenu").onclick = () => { document.body.classList.add("mobile-nav-open"); $("#mobileScrim").hidden = false; };
  $("#mobileScrim").onclick = closeMobileNav;
  $("#scopeStrip").title = "APEX refuses targets outside the authorized scope declared when a scan is created.";
  $("#profileBtn").onclick = () => navigate("#/settings");
  $("#contextProject").onclick = () => navigate("#/settings");
  $("#emergencyBtn").onclick = async () => {
    if (!confirm("Engage the emergency stop? All scoped requests are refused until it is reset in Settings.")) return;
    try { await api("/emergency-stop", { method: "POST" }); toast("Emergency stop engaged. Scoped requests are refused until reset.", "error"); } catch (e) { toast(e.message, "error"); }
  };
  $("#themeBtn").addEventListener("click", () => {});
  $("#searchTrigger").onclick = openPalette;
  $("#notifyBtn").onclick = toggleNotifications;
  document.addEventListener("click", ev => { const p = $("#notifyPanel"), b = $("#notifyBtn"); if (!p.hidden && !p.contains(ev.target) && !b.contains(ev.target)) { p.hidden = true; b.setAttribute("aria-expanded", "false"); } });
  document.addEventListener("keydown", ev => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); openPalette(); }
    else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "b") { ev.preventDefault(); $("#collapseBtn").click(); }
    else if (ev.key === "Escape") { closeMobileNav(); if ($("#cmdk").open) $("#cmdk").close(); }
  });
  $("#mobileMenu").innerHTML = icon("menu");
  $("#notifyBtn").innerHTML = icon("bell");
  $("#collapseBtn").innerHTML = icon(document.body.classList.contains("sidebar-collapsed") ? "chevronRight" : "chevronLeft");
  api("/health").then(h => { $("#ver").textContent = "v" + h.version; $("#systemLed").className = "status-led ok"; $("#systemState").textContent = "API connected"; CACHE.health = h; }).catch(e => { $("#systemLed").className = "status-led bad"; $("#systemState").textContent = "API unavailable"; });
  loadScans().then(rows => { $("#scopeLabel").textContent = rows.length ? `${rows.length} stored assessment${rows.length === 1 ? "" : "s"}` : "Local workspace"; }).catch(() => {});
}
function closeMobileNav() { document.body.classList.remove("mobile-nav-open"); $("#mobileScrim").hidden = true; }

/* ---------- command palette ---------- */
let paletteItems = [], paletteIndex = 0;
function paletteSource() {
  const items = NAV.flatMap(g => g.items.map(i => ({ label: i.label, group: "Navigate", hint: i.href.replace("#", ""), icon: i.icon, run: () => navigate(i.href) })));
  items.push({ label: "Toggle light / dark theme", group: "Actions", hint: "Theme", icon: "sun", run: () => $("#themeBtn").click() });
  items.push({ label: "Collapse or expand sidebar", group: "Actions", hint: "Ctrl B", icon: "layers", run: () => $("#collapseBtn").click() });
  items.push({ label: "Start a new scan", group: "Actions", hint: "New", icon: "plus", run: () => navigate("#/scans/new") });
  (CACHE.scans || []).forEach(s => items.push({ label: s.target, group: "Scans", hint: s.id, icon: "scan", run: () => navigate("#/scans/" + s.id) }));
  for (const [scanId, list] of CACHE.findings) {
    const scan = (CACHE.scans || []).find(s => s.id === scanId);
    list.slice(0, 25).forEach(f => items.push({ label: f.title, group: "Findings", hint: `APX · ${scan ? scan.target : scanId}`, icon: "findings", run: () => navigate(`#/findings/${scanId}/${f.id}`) }));
  }
  return items;
}
function renderPalette(query = "") {
  const q = query.trim().toLowerCase();
  paletteItems = paletteSource().filter(i => !q || i.label.toLowerCase().includes(q) || (i.hint || "").toLowerCase().includes(q) || i.group.toLowerCase().includes(q)).slice(0, 40);
  paletteIndex = Math.min(paletteIndex, Math.max(0, paletteItems.length - 1));
  let last = "";
  $("#cmdkResults").innerHTML = paletteItems.length ? paletteItems.map((i, ix) => {
    const head = i.group !== last ? `<div class="cmdk-group">${esc(i.group)}</div>` : ""; last = i.group;
    return head + `<a href="#" class="cmdk-item${ix === paletteIndex ? " selected" : ""}" data-ix="${ix}" role="option" aria-selected="${ix === paletteIndex}">${icon(i.icon)}<span class="cmdk-label">${esc(i.label)}</span><span class="cmdk-hint">${esc(trunc(i.hint || "", 34))}</span></a>`;
  }).join("") : `<div class="cmdk-empty">No matching pages, scans, findings or actions.</div>`;
  $$(".cmdk-item").forEach(a => a.onclick = ev => { ev.preventDefault(); runPalette(+a.dataset.ix); });
}
function openPalette() { const d = $("#cmdk"); if (!d.open) d.showModal(); $("#cmdkInput").value = ""; paletteIndex = 0; renderPalette(""); setTimeout(() => $("#cmdkInput").focus(), 0); }
function runPalette(ix) { const item = paletteItems[ix]; if (!item) return; $("#cmdk").close(); item.run(); }
$("#cmdkInput").addEventListener("input", e => { paletteIndex = 0; renderPalette(e.target.value); });
$("#cmdkInput").addEventListener("keydown", e => {
  if (e.key === "ArrowDown") { e.preventDefault(); paletteIndex = Math.min(paletteItems.length - 1, paletteIndex + 1); renderPalette(e.target.value); }
  else if (e.key === "ArrowUp") { e.preventDefault(); paletteIndex = Math.max(0, paletteIndex - 1); renderPalette(e.target.value); }
  else if (e.key === "Enter") { e.preventDefault(); runPalette(paletteIndex); }
});
$("#cmdk").addEventListener("click", e => { if (e.target === $("#cmdk")) $("#cmdk").close(); });

async function toggleNotifications() {
  const panel = $("#notifyPanel"), btn = $("#notifyBtn");
  if (!panel.hidden) { panel.hidden = true; btn.setAttribute("aria-expanded", "false"); return; }
  panel.hidden = false; btn.setAttribute("aria-expanded", "true");
  panel.innerHTML = `<div class="popover-head"><b>Recent findings</b><span class="faint">All stored scans</span></div><div class="popover-list"><div class="popover-empty">Loading recorded findings…</div></div>`;
  try {
    const all = (await loadAllFindings()).sort((a, b) => (b.first_seen || 0) - (a.first_seen || 0)).slice(0, 8);
    panel.innerHTML = `<div class="popover-head"><b>Recent findings</b><span class="faint">${all.length ? "Latest 8" : "None"}</span></div><div class="popover-list">${all.length ? all.map(f => `<a class="popover-item" href="#/findings/${encodeURIComponent(f._scan.id)}/${encodeURIComponent(f.id)}">${sev(f.severity)} <b>${esc(f.title)}</b><span>${esc(f._scan.target)} · ${esc(f.state)}</span></a>`).join("") : `<div class="popover-empty">No findings are stored yet. This is not evidence that assessed targets are secure.</div>`}</div>`;
    $$(".popover-item", panel).forEach(a => a.onclick = () => { panel.hidden = true; btn.setAttribute("aria-expanded", "false"); });
  } catch (e) { panel.innerHTML = `<div class="popover-head"><b>Recent findings</b></div><div class="popover-empty">${esc(e.message)}</div>`; }
}

/* ---------- route ---------- */
async function renderRoute() {
  const path = parsePath();
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  renderNav("/" + parts[0]);
  closeMobileNav();
  $("#notifyPanel").hidden = true;
  document.title = `${titleFor(parts)} · APEX`;
  try {
    if (!parts.length || parts[0] === "dashboard") await renderDashboard();
    else if (parts[0] === "scans" && parts[1] === "new") await renderNewScan();
    else if (parts[0] === "scans" && parts[1]) await renderScanDetail(parts[1], parts[2] || "overview");
    else if (parts[0] === "scans") await renderScans();
    else if (parts[0] === "findings" && parts[1] && parts[2]) await renderFindingDetail(parts[1], parts[2], parts[3] || "overview");
    else if (parts[0] === "findings") await renderFindings();
    else if (parts[0] === "surface") await renderSurface(parts[1]);
    else if (parts[0] === "coverage") await renderCoveragePage(parts[1]);
    else if (parts[0] === "wordpress") await renderWordPressPage(parts[1]);
    else if (parts[0] === "source") await renderSourcePage(parts[1]);
    else if (parts[0] === "vpi") { if (window.renderVpi) await window.renderVpi(); else main.innerHTML = errorState("Vulnerability intelligence module did not load."); }
    else if (parts[0] === "research") await renderResearch();
    else if (parts[0] === "reports") await renderReports(parts[1]);
    else if (parts[0] === "builder") { if (window.renderScanBuilder) await window.renderScanBuilder(main, { pageHead, toast, icon, stat }); else main.innerHTML = errorState("Scan builder module did not load."); }
    else if (parts[0] === "modules" && parts[1]) { if (window.renderModuleDetail) await window.renderModuleDetail(main, { pageHead, toast, icon, stat }, parts[1]); else main.innerHTML = errorState("Module detail did not load."); }
    else if (parts[0] === "modules") await renderModules();
    else if (parts[0] === "registry") await renderRegistry();
    else if (parts[0] === "settings") await renderSettings();
    else main.innerHTML = emptyState("Page not found", "That APEX route does not exist. Use the sidebar or the command palette to return to a real screen.", `<a class="btn primary" href="#/dashboard">Open dashboard</a>`, "alert");
    main.focus({ preventScroll: true });
  } catch (e) {
    main.innerHTML = pageHead("Request failed", "APEX did not receive a usable response from its API.") + errorState(e.message) + `<a class="btn" href="#/dashboard">Return to dashboard</a>`;
  }
}
function titleFor(parts) {
  const map = { dashboard: "Dashboard", scans: "Scans", findings: "Findings", surface: "Attack surface", coverage: "Coverage", wordpress: "WordPress", vpi: "Vulnerability intelligence", source: "Source intelligence", research: "Research", reports: "Reports", modules: "Module control", builder: "Scan builder", registry: "Test registry", settings: "Settings" };
  if (parts[0] === "scans" && parts[1] === "new") return "New scan";
  return map[parts[0]] || "APEX";
}

/* ================= DASHBOARD ================= */
async function renderDashboard() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading stored assessments…</span></div>`;
  const scans = await loadScans();
  if (!scans.length) {
    main.innerHTML = pageHead("Overview", "Authorized security assessment and vulnerability research, grounded in stored observations.", `<a class="btn primary" href="#/scans/new">${icon("plus")}New scan</a>`) +
      emptyState("No assessments yet", "APEX has no stored scan records. Start with an authorized target; every dashboard metric will then be derived from recorded observations rather than sample data.", `<a class="btn primary" href="#/scans/new">Configure a scan</a><a class="btn secondary" href="#/registry">Inspect test registry</a>`, "radar");
    return;
  }
  const all = await loadAllFindings(scans);
  const [apps, graphs] = await Promise.all([Promise.all(scans.map(s => loadApplication(s.id))), Promise.all(scans.map(s => loadGraph(s.id)))]);
  const latest = scans[0];
  const latestFindings = all.filter(f => f._scan.id === latest.id);
  let timeline = [];
  try { timeline = await loadTimeline(latest.id); } catch (_) { timeline = []; }
  const confirmed = all.filter(f => f.state === "CONFIRMED").length;
  const assets = graphs.reduce((n, g) => n + (g && g.nodes ? g.nodes.length : 0), 0);
  const sevCounts = Object.fromEntries(SEVS.map(s => [s, all.filter(f => String(f.severity).toLowerCase() === s).length]));
  const stateCounts = Object.fromEntries(STATES.map(s => [s, all.filter(f => f.state === s).length]));
  const category = countBy(all, f => f.category || "unclassified").slice(0, 7);
  const techs = countBy(apps.filter(Boolean).flatMap(a => a.technologies || []), t => t.product || t.name || "unknown").slice(0, 7);
  const assetTypes = countBy(graphs.filter(Boolean).flatMap(g => g.nodes || []), n => n.asset_type || "unknown").slice(0, 7);
  const priority = all.filter(f => f.review_disposition !== "rejected").sort((a, b) => (SEV_RANK[String(a.severity).toLowerCase()] ?? 9) - (SEV_RANK[String(b.severity).toLowerCase()] ?? 9) || (b.first_seen || 0) - (a.first_seen || 0)).slice(0, 5);
  const hist = scanHistory(scans, 14);
  const recent = timeline.slice(-7).reverse();
  main.innerHTML = pageHead("Overview", "What needs attention now, across every stored assessment. All figures are derived from recorded scan and finding data.", `<a class="btn primary" href="#/scans/new">${icon("plus")}New scan</a><a class="btn secondary" href="#/findings">View findings</a>`) +
    `<div class="kpi-strip">${stat("Stored assessments", num(scans.length), `${scans.filter(s => s.status === "running").length} running · ${scans.filter(s => s.status === "completed").length} completed`)}${stat("Recorded findings", num(all.length), `${num(all.filter(f => f.review_disposition === "open" || !f.review_disposition).length)} open analyst disposition`)}${stat("Confirmed", num(confirmed), `${num(all.length ? Math.round(confirmed / all.length * 100) : 0)}% of recorded findings`)}${stat("Observed assets", num(assets), `${num(apps.filter(Boolean).length)} scans with application inventory`)}</div>` +
    `<div class="hero-summary section">${currentScanCard(latest, latestFindings)}<div class="card chart-card"><div class="chart-head"><div><h3>Verification state</h3><div class="chart-sub">How each finding's evidence was classified</div></div><div class="chart-meta">${num(all.length)} total</div></div>${verificationChart(stateCounts, all.length)}</div></div>` +
    `<div class="grid grid-2 section">${chartCard("Findings by severity", "Recorded severity, not an aggregate risk score", barList(SEVS.map(s => ({ label: s, value: sevCounts[s], cls: s }))))}${chartCard("Findings by category", "Detector category recorded with each finding", barList(category))}</div>` +
    `<div class="grid grid-main-side section">${chartCard("Scan activity", "Assessments started in the last 14 days", columnChart(hist.labels, hist.values, { label: "Assessments started per day", labelEvery: 2, height: 250 }), `<div class="chart-legend"><span><i style="background:var(--accent)"></i>Assessments started</span></div><div class="chart-note">${num(hist.values.reduce((a, b) => a + b, 0))} assessments started in the last 14 days</div>`)}<div class="card"><div class="chart-head"><div><h3>Priority findings</h3><div class="chart-sub">Highest severity, newest first</div></div><a class="btnlink" href="#/findings">All findings</a></div>${priority.length ? priority.map(priorityRow).join("") : `<p class="empty">No findings are recorded. This is not evidence that any target is secure.</p>`}</div></div>` +
    `<div class="grid grid-2 section">${chartCard("Detected technologies", "Products fingerprinted in application inventory", barList(techs.length ? techs.map(t => ({ label: t.label, value: t.value })) : []))}${chartCard("Observed asset types", "Nodes in recorded asset graphs", barList(assetTypes.map(t => ({ label: t.label.replace(/_/g, " "), value: t.value, cls: "violet" }))))}</div>` +
    `<div class="card section"><div class="chart-head"><div><h3>Latest recorded activity</h3><div class="chart-sub">${esc(latest.target)} · newest first</div></div><a class="btnlink" href="#/scans/${encodeURIComponent(latest.id)}/timeline">Full timeline</a></div>${recent.length ? `<div class="activity-list">${recent.map(activityRow).join("")}</div>` : `<p class="empty">No timeline events were recorded for the latest assessment.</p>`}</div>`;
  $$("[data-scan-link]").forEach(el => el.onclick = () => navigate("#/scans/" + el.dataset.scanLink));
}
function countBy(list, fn) { const m = new Map(); list.forEach(x => { const k = fn(x); m.set(k, (m.get(k) || 0) + 1); }); return Array.from(m, ([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value); }
function chartCard(title, sub, content, foot = "") { return `<div class="card chart-card"><div class="chart-head"><div><h3>${esc(title)}</h3><div class="chart-sub">${esc(sub)}</div></div></div>${content}${foot || ""}</div>`; }
function currentScanCard(s, findings) {
  return `<div class="current-scan"><div class="current-top"><div class="grow"><div class="current-meta" style="margin-bottom:6px"><span>Latest assessment</span><span>·</span><span class="mono">${esc(s.id)}</span></div><div class="current-target">${esc(s.target)}</div><div class="current-meta"><span>${esc(s.profile)} profile</span><span>·</span><span>Started ${esc(dateTime(s.started_at))}</span></div></div>${status(s.status)}</div>${s.status === "running" ? `<div class="progress"><span style="width:${Math.max(0, Math.min(100, (s.progress || 0) * 100)).toFixed(1)}%"></span></div>` : ""}<div class="current-facts"><div><span>Findings</span><b>${num(findings.length)}</b></div><div><span>Progress</span><b>${Math.round((s.progress || 0) * 100)}%</b></div><div><span>Duration</span><b>${esc(duration(s.started_at, s.finished_at))}</b></div><div><span>Tool version</span><b>${esc(s.tool_version || "Not recorded")}</b></div></div><div class="flex mt16"><a class="btn sm" href="#/scans/${encodeURIComponent(s.id)}">Open assessment</a>${s.status === "running" ? `<a class="btn sm secondary" href="#/scans/${encodeURIComponent(s.id)}/live">Live monitor</a>` : findings.length ? `<a class="btn sm secondary" href="#/scans/${encodeURIComponent(s.id)}/findings">Review findings</a>` : ""}</div></div>`;
}
function verificationChart(counts, total) {
  const items = [
    { label: "Confirmed", value: counts.CONFIRMED, color: "var(--positive)" },
    { label: "Potential", value: counts.POTENTIAL, color: "var(--warning)" },
    { label: "Research validated", value: counts.RESEARCH_VALIDATED, color: "var(--violet)" },
    { label: "Research candidate", value: counts.RESEARCH_CANDIDATE, color: "var(--accent)" },
    { label: "Informational", value: counts.INFORMATIONAL, color: "var(--faint)" }
  ];
  return stackBar(items, total) + `<div class="stack-legend">${items.map(i => `<div><i style="background:${i.color}"></i>${esc(i.label)}<b>${num(i.value)}</b></div>`).join("")}</div><p class="empty" style="padding:14px 0 0">Verification is independent of severity. A research candidate is a hypothesis, never a confirmed vulnerability.</p>`;
}
function scanHistory(scans, days) {
  const end = new Date(); end.setUTCHours(0, 0, 0, 0);
  const labels = [], values = [], keys = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(end.getTime() - i * 86400000), k = d.toISOString().slice(0, 10);
    keys.push(k); labels.push(d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" }));
    values.push(scans.filter(s => dateOnly(s.started_at) === k).length);
  }
  return { labels, values, keys };
}
function priorityRow(f) {
  return `<a class="priority-row" href="#/findings/${encodeURIComponent(f._scan.id)}/${encodeURIComponent(f.id)}"><div><div class="priority-title" title="${esc(f.title)}">${esc(f.title)}</div><div class="priority-meta">${stateBadge(f.state)}<code>${esc(trunc(f.asset, 42))}</code></div></div><div class="priority-figs">${sev(f.severity)}${confidence(f.confidence)}</div></a>`;
}
function activityRow(e) {
  const kind = e.finding_id ? "finding" : e.operation && e.operation.includes("scan") ? "scan" : "";
  return `<div class="activity-item"><span class="activity-dot ${kind}"></span><div class="activity-main"><b>${esc(e.operation || "event")} · ${esc(e.module || "scan")}</b><span>${esc(e.result || "Not recorded")} · ${esc(trunc(e.asset || "", 70))}</span></div><span class="activity-time">${esc(timeOnly(e.timestamp))}</span></div>`;
}

/* ================= SCANS ================= */
let scansFilter = { q: "", status: "", profile: "" };
async function renderScans() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading assessment index…</span></div>`;
  const scans = await loadScans(true);
  main.innerHTML = pageHead("Scans", "Every stored assessment, its declared profile and the findings recorded against it.", `<a class="btn primary" href="#/scans/new">${icon("plus")}New scan</a>`) +
    `<div class="toolbar"><div class="search-field">${icon("search")}<input id="sq" type="search" placeholder="Search target or scan ID" value="${esc(scansFilter.q)}" aria-label="Search scans"></div><select id="sstatus" aria-label="Filter by status" style="width:auto;min-width:150px"><option value="">All statuses</option>${[...new Set(scans.map(s => s.status))].map(s => `<option value="${esc(s)}"${scansFilter.status === s ? " selected" : ""}>${esc(s.replace(/_/g, " "))}</option>`).join("")}</select><select id="sprofile" aria-label="Filter by profile" style="width:auto;min-width:140px"><option value="">All profiles</option>${[...new Set(scans.map(s => s.profile))].map(s => `<option value="${esc(s)}"${scansFilter.profile === s ? " selected" : ""}>${esc(s)}</option>`).join("")}</select><span class="grow"></span><span class="faint" id="scount">${scans.length} assessment${scans.length === 1 ? "" : "s"}</span></div><div class="card flush" id="stable"></div>`;
  const paint = () => {
    const q = scansFilter.q.toLowerCase();
    const rows = scans.filter(s => (!q || (s.target + " " + s.id + " " + s.profile).toLowerCase().includes(q)) && (!scansFilter.status || s.status === scansFilter.status) && (!scansFilter.profile || s.profile === scansFilter.profile));
    $("#scount").textContent = `${rows.length} of ${scans.length} assessments`;
    $("#stable").innerHTML = tbl([{ label: "Assessment" }, { label: "Profile" }, { label: "Status" }, { label: "Findings", cls: "num" }, { label: "Started" }, { label: "", cls: "actions" }], rows.map(s => [
      { h: `<a href="#/scans/${encodeURIComponent(s.id)}" class="mono" style="font-size:12.5px">${esc(s.id)}</a><span class="sub">${esc(s.target)}</span>`, label: "Assessment" },
      { h: `<span class="badge">${esc(s.profile)}</span>`, label: "Profile" },
      { h: status(s.status), label: "Status" },
      { h: `<span class="num">${num(s.findings)}</span>`, label: "Findings", cls: "num" },
      { h: `<span title="${esc(dateTime(s.started_at))}">${esc(dateTime(s.started_at))}</span>`, label: "Started" },
      { h: `<a class="btnlink" href="#/scans/${encodeURIComponent(s.id)}">Open</a>`, label: "", cls: "actions" }
    ]), { empty: "No assessments match this filter. Clear the filter to see all stored scans.", cls: "responsive" });
  };
  paint();
  $("#sq").oninput = e => { scansFilter.q = e.target.value; paint(); };
  $("#sstatus").onchange = e => { scansFilter.status = e.target.value; paint(); };
  $("#sprofile").onchange = e => { scansFilter.profile = e.target.value; paint(); };
}

/* ================= NEW SCAN ================= */
function renderNewScan() {
  const draft = { step: 1, target: "http://127.0.0.1:8080", profile: "web", domains: "", cidrs: "127.0.0.0/8", exclude: "", rps: "5", maxPages: "", maxRequests: "", authorizationBy: "", reference: "", confirmed: false };
  const steps = ["Target", "Profile", "Scope", "Limits", "Review", "Launch"];
  main.innerHTML = pageHead("New scan", "Configure an authorized assessment. Scope and attestation are mandatory and audit-logged.", `<a class="btn secondary" href="#/scans">Cancel</a>`) +
    `<div class="wizard"><div class="step-rail" id="stepRail">${steps.map((s, i) => `<button class="step" type="button" data-step="${i + 1}"><b>${i + 1}</b><span>${esc(s)}</span></button>`).join("")}</div><div id="wizardBody"></div></div>`;
  function paintRail() { $$(".step", $("#stepRail")).forEach(b => { const n = +b.dataset.step; b.classList.toggle("active", n === draft.step); b.classList.toggle("done", n < draft.step); b.disabled = n > draft.step; }); }
  function paint() {
    paintRail();
    const p = draft.profile;
    const body = $("#wizardBody");
    if (draft.step === 1) body.innerHTML = `<section class="wizard-panel"><h2>What will APEX assess?</h2><p class="panel-intro">Enter only a target inside the scope you are authorized to test. APEX checks this URL against scope before the first request.</p><div class="scope-warning">${icon("shield")}<div><b>Authorization is required.</b> Scanning systems without explicit permission may be unlawful. APEX records the attestation and refuses targets outside the declared scope.</div></div><div class="form-grid"><label class="field"><span>Target URL</span><input id="wTarget" type="url" value="${esc(draft.target)}" placeholder="https://authorized.example"><small>The exact scheme, host and path APEX will assess first.</small></label><label class="field"><span>Assessment profile</span><select id="wProfile">${["web", "wordpress", "recon", "passive", "full"].map(x => `<option${x === p ? " selected" : ""}>${x}</option>`).join("")}</select><small>Profiles control which modules execute; the test registry describes coverage.</small></label></div><div class="wizard-footer"><span class="grow"></span><button class="btn primary" id="wNext">Continue</button></div></section>`;
    else if (draft.step === 2) body.innerHTML = `<section class="wizard-panel"><h2>Choose the assessment profile</h2><p class="panel-intro">Profiles are bounded sets of modules. They do not promise complete vulnerability coverage.</p><div class="grid grid-2">${[
      ["web", "Web assessment", "Crawl, HTTP, TLS, DNS, JavaScript, API documents, application inventory and web checks."],
      ["wordpress", "WordPress assessment", "WordPress detection, core/plugin/theme inventory and non-intrusive checks."],
      ["recon", "Reconnaissance", "Discovery and inventory with reduced active test coverage."],
      ["passive", "Passive", "Evidence gathering without active exploitation or disruptive tests."],
      ["full", "Full", "The broadest registered module set. Still bounded by scope and request limits."]
    ].map(([v, n, d]) => `<button type="button" class="card" data-profile="${v}" style="text-align:left;border-color:${p === v ? "var(--accent)" : "var(--border)"};background:${p === v ? "var(--accent-soft)" : "var(--surface)"}"><h3 style="font-size:13px;margin-bottom:5px">${esc(n)}</h3><p class="muted" style="font-size:12px;margin:0">${esc(d)}</p><div class="mono faint" style="font-size:12px;margin-top:9px">profile: ${esc(v)}</div></button>`).join("")}</div><div class="wizard-footer"><button class="btn secondary" id="wBack">Back</button><span class="grow"></span><button class="btn primary" id="wNext">Continue</button></div></section>`;
    else if (draft.step === 3) body.innerHTML = `<section class="wizard-panel"><h2>Declare the authorized scope</h2><p class="panel-intro">Scope is enforced before each request, not applied as a filter after findings are produced.</p><div class="scope-warning">${icon("alert")}<div><b>Be precise.</b> Leave a field blank to declare no allowance for it. Domain and CIDR entries are exact authorization boundaries.</div></div><div class="form-grid"><label class="field"><span>Allowed domains</span><input id="wDomains" value="${esc(draft.domains)}" placeholder="authorized.example, app.authorized.example"><small>Comma separated. Required for domain targets when no CIDR covers them.</small></label><label class="field"><span>Allowed CIDRs</span><input id="wCidrs" value="${esc(draft.cidrs)}" placeholder="127.0.0.0/8"><small>Comma separated network ranges.</small></label><label class="field"><span>Excluded domains or CIDRs</span><input id="wExclude" value="${esc(draft.exclude)}" placeholder="Optional exclusions"><small>Exclusions are checked before any request.</small></label></div><div class="wizard-footer"><button class="btn secondary" id="wBack">Back</button><span class="grow"></span><button class="btn primary" id="wNext">Continue</button></div></section>`;
    else if (draft.step === 4) body.innerHTML = `<section class="wizard-panel"><h2>Bound the execution</h2><p class="panel-intro">Lower limits reduce request volume. Empty page or request limits are left to the profile defaults.</p><div class="form-grid"><label class="field"><span>Maximum requests per second</span><input id="wRps" type="number" min="1" max="100" value="${esc(draft.rps)}"><small>Applied by the shared HTTP client. The API also validates this value.</small></label><label class="field"><span>Maximum pages</span><input id="wMaxPages" type="number" min="1" value="${esc(draft.maxPages)}" placeholder="Profile default"><small>Optional crawl page ceiling.</small></label><label class="field"><span>Maximum requests</span><input id="wMaxRequests" type="number" min="1" value="${esc(draft.maxRequests)}" placeholder="Profile default"><small>Optional total request budget, where supported by the profile.</small></label></div><div class="wizard-footer"><button class="btn secondary" id="wBack">Back</button><span class="grow"></span><button class="btn primary" id="wNext">Review</button></div></section>`;
    else if (draft.step === 5) body.innerHTML = `<section class="wizard-panel"><h2>Review and attest</h2><p class="panel-intro">APEX will use these exact values. Nothing runs until the authorization attestation is confirmed.</p><div class="review-grid"><div class="review-item"><span>Target</span><b>${esc(draft.target)}</b></div><div class="review-item"><span>Profile</span><b>${esc(draft.profile)}</b></div><div class="review-item"><span>Allowed domains</span><b>${esc(draft.domains || "None declared")}</b></div><div class="review-item"><span>Allowed CIDRs</span><b>${esc(draft.cidrs || "None declared")}</b></div><div class="review-item"><span>Exclusions</span><b>${esc(draft.exclude || "None declared")}</b></div><div class="review-item"><span>Maximum RPS</span><b>${esc(draft.rps)}</b></div><div class="review-item"><span>Maximum pages</span><b>${esc(draft.maxPages || "Profile default")}</b></div><div class="review-item"><span>Maximum requests</span><b>${esc(draft.maxRequests || "Profile default")}</b></div></div><div class="form-grid mt16"><label class="field"><span>Authorized by</span><input id="wAuth" value="${esc(draft.authorizationBy)}" placeholder="Your name or approving authority"><small>Recorded in the scan audit trail.</small></label><label class="field"><span>Authorization reference</span><input id="wRef" value="${esc(draft.reference)}" placeholder="Ticket, contract or engagement ID"><small>Evidence that permission exists.</small></label></div><label class="checkline mt16"><input id="wConfirm" type="checkbox"${draft.confirmed ? " checked" : ""}><span>I attest that I am authorized to test this target within the declared scope, and that these tests may be recorded and reported.</span></label><div id="wError"></div><div class="wizard-footer"><button class="btn secondary" id="wBack">Back</button><span class="grow"></span><button class="btn primary" id="wLaunch">${icon("play")}Start assessment</button></div></section>`;
    else body.innerHTML = `<section class="wizard-panel"><h2>Assessment accepted</h2><p class="panel-intro">APEX created the scan. Its real progress will appear in the live monitor.</p><div class="live-banner"><span class="spinner"></span><div class="live-text"><b>Preparing live monitor…</b><span>Reading the stored scan record.</span></div></div><div class="wizard-footer"><a class="btn primary" id="wOpen" href="#/scans">Open assessment</a></div></section>`;
    const next = $("#wNext"); if (next) next.onclick = () => {
      if (draft.step === 1) { const v = $("#wTarget").value.trim(); if (!v) return; draft.target = v; draft.profile = $("#wProfile").value; }
      if (draft.step === 2) { /* selected by cards */ }
      if (draft.step === 3) { draft.domains = $("#wDomains").value.trim(); draft.cidrs = $("#wCidrs").value.trim(); draft.exclude = $("#wExclude").value.trim(); }
      if (draft.step === 4) { draft.rps = $("#wRps").value; draft.maxPages = $("#wMaxPages").value.trim(); draft.maxRequests = $("#wMaxRequests").value.trim(); }
      draft.step++; paint();
    };
    const back = $("#wBack"); if (back) back.onclick = () => { draft.step--; paint(); };
    $$("[data-profile]").forEach(b => b.onclick = () => { draft.profile = b.dataset.profile; paint(); });
    if ($("#wAuth")) $("#wAuth").oninput = e => { draft.authorizationBy = e.target.value; };
    if ($("#wRef")) $("#wRef").oninput = e => { draft.reference = e.target.value; };
    if ($("#wConfirm")) $("#wConfirm").onchange = e => { draft.confirmed = e.target.checked; };
    if ($("#wLaunch")) $("#wLaunch").onclick = async () => {
      const err = $("#wError"); err.innerHTML = "";
      if (!draft.confirmed) { err.innerHTML = `<div class="error-state"><b>Attestation required</b><p>Confirm that you are authorized before APEX will submit the scan.</p></div>`; return; }
      if (!draft.authorizationBy.trim() || !draft.reference.trim()) { err.innerHTML = `<div class="error-state"><b>Authorization details required</b><p>Record who authorized the assessment and the ticket, contract or engagement reference.</p></div>`; return; }
      const L = s => s.split(",").map(x => x.trim()).filter(Boolean);
      const options = {};
      if (draft.maxPages) options.max_pages = +draft.maxPages;
      if (draft.maxRequests) options.max_requests = +draft.maxRequests;
      $("#wLaunch").disabled = true; $("#wLaunch").textContent = "Starting…";
      try {
        const r = await api("/scans", { method: "POST", body: JSON.stringify({ target: draft.target, profile: draft.profile, options, scope: { allow_domains: L(draft.domains), allow_cidrs: L(draft.cidrs), exclude_domains: L(draft.exclude), max_rps: +draft.rps, mode: 3, authorization: { authorized_by: draft.authorizationBy.trim(), reference: draft.reference.trim(), confirmed: true } } }) });
        CACHE.scans = null; draft.step = 6; paint(); $("#wOpen").href = "#/scans/" + r.id + "/live"; navigate("#/scans/" + r.id + "/live");
      } catch (e) { err.innerHTML = `<div class="error-state"><b>APEX refused to start the scan</b><p>${esc(e.message)}</p></div>`; $("#wLaunch").disabled = false; $("#wLaunch").innerHTML = icon("play") + "Start assessment"; }
    };
  }
  paint();
}

/* ================= SCAN DETAIL ================= */
async function renderScanDetail(id, tab) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading assessment ${esc(id)}…</span></div>`;
  const s = await api(`/scans/${encodeURIComponent(id)}`);
  const findings = await loadFindings(id);
  const tabs = [
    ["overview", "Overview"], ["live", "Live"], ["findings", "Findings", findings.length], ["application", "Application"], ["source", "Source"], ["wordpress", "WordPress"], ["coverage", "Coverage"], ["timeline", "Timeline"], ["manifest", "Manifest"], ["reports", "Reports"]
  ].filter(t => t[0] !== "live" || s.status === "running" || tab === "live");
  if (!tabs.some(t => t[0] === tab)) tab = "overview";
  const tabHTML = `<div class="tabs" role="tablist">${tabs.map(([v, l, c]) => `<a class="tab${v === tab ? " active" : ""}" href="#/scans/${encodeURIComponent(id)}/${v}" role="tab" aria-selected="${v === tab}">${esc(l)}${c ? `<span class="tab-count">${c}</span>` : ""}</a>`).join("")}</div>`;
  main.innerHTML = pageHead(s.target, `${s.profile} profile · scan ${s.id} · started ${dateTime(s.started_at)}`, `<a class="btn secondary" href="#/scans">All scans</a><a class="btn" href="${reportUrl(id, "html", { template: "technical" })}" target="_blank" rel="noopener">Open HTML report</a>${s.status === "running" ? `<button class="btn danger" id="cancelScan">Cancel scan</button>` : ""}`, `<a href="#/scans">Scans</a><span class="sep">/</span><span class="mono">${esc(s.id)}</span>`) +
    `<div class="finding-summary">${status(s.status)}<span class="badge">${esc(s.profile)}</span><span class="faint">Progress ${Math.round((s.progress || 0) * 100)}%</span>${s.error ? `<span class="badge" style="color:var(--warning)">error recorded</span>` : ""}</div>${tabHTML}<div id="scanTab"></div>`;
  if ($("#cancelScan")) $("#cancelScan").onclick = async () => { if (!confirm("Request cancellation of this running scan?")) return; try { await api(`/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }); toast("Cancellation requested.", "success"); } catch (e) { toast(e.message, "error"); } };
  const host = $("#scanTab");
  if (tab === "overview") {
    let timeline = []; try { timeline = await loadTimeline(id); } catch (_) { }
    const cov = await loadCoverage(id).catch(() => null);
    host.innerHTML = `<div class="kpi-strip">${stat("Findings", num(findings.length), `${num(findings.filter(f => f.state === "CONFIRMED").length)} confirmed`)}${stat("Modules recorded", num((s.modules || []).length), `${num((s.modules || []).filter(m => m.status === "done").length)} done`)}${stat("Duration", esc(duration(s.started_at, s.finished_at)), esc(dateTime(s.finished_at)))}${stat("Tool version", esc(s.tool_version || "Not recorded"), "recorded with the scan")}</div><div class="grid grid-main-side section"><div class="card"><div class="chart-head"><div><h3>Module execution</h3><div class="chart-sub">Recorded module states for this scan</div></div><span class="faint">${(s.modules || []).length} modules</span></div>${(s.modules || []).length ? `<div class="module-grid">${s.modules.map(m => `<div class="module-chip ${esc(m.status)}"><i></i><span>${esc(m.module)}</span><span class="grow"></span><span class="faint">${esc(m.status)}</span></div>`).join("")}</div>` : `<p class="empty">No module records were stored for this scan.</p>`}</div><div class="card"><div class="chart-head"><div><h3>Recorded timeline</h3><div class="chart-sub">Latest events</div></div><a class="btnlink" href="#/scans/${encodeURIComponent(id)}/timeline">All events</a></div>${timeline.length ? `<div class="activity-list">${timeline.slice(-8).reverse().map(activityRow).join("")}</div>` : `<p class="empty">No timeline events recorded.</p>`}</div></div><div class="grid grid-2 section"><div class="card"><div class="chart-head"><div><h3>Coverage by domain</h3><div class="chart-sub">Executed tests against applicable tests</div></div><a class="btnlink" href="#/scans/${encodeURIComponent(id)}/coverage">Details</a></div>${cov && cov.domains ? tbl(["Domain", "Executed", "Applicable", "Coverage"], Object.entries(cov.domains).slice(0, 8).map(([d, c]) => [{ h: `<b>${esc(d)}</b>`, label: "Domain" }, { h: String(c.executed), label: "Executed", cls: "num" }, { h: String(c.implemented - c.not_applicable), label: "Applicable", cls: "num" }, { h: `${c.coverage_pct}%`, label: "Coverage", cls: "num" }]), { empty: "No coverage record." }) : `<p class="empty">Coverage was not recorded for this scan.</p>`}</div><div class="card"><div class="chart-head"><div><h3>What this scan recorded</h3><div class="chart-sub">Evidence-bearing result counts</div></div></div><div class="meta-list"><div><span>Findings</span><span>${num(findings.length)}</span></div><div><span>Confirmed</span><span>${num(findings.filter(f => f.state === "CONFIRMED").length)}</span></div><div><span>Potential</span><span>${num(findings.filter(f => f.state === "POTENTIAL").length)}</span></div><div><span>Research hypotheses</span><span>${num(findings.filter(f => String(f.state).startsWith("RESEARCH")).length)}</span></div><div><span>Started</span><span>${esc(dateTime(s.started_at))}</span></div><div><span>Finished</span><span>${esc(dateTime(s.finished_at))}</span></div><div><span>Error</span><span>${esc(s.error || "None recorded")}</span></div></div></div></div>`;
  } else if (tab === "live") {
    host.innerHTML = `<div id="runctl" class="section"></div><div id="liveRoot"><div class="page-loading"><span class="spinner"></span><span>Reading live scan state…</span></div></div>`;
    if (window.renderRunControls) window.renderRunControls($("#runctl"), id, { toast });
    await paintLive(id);
  } else if (tab === "manifest") {
    host.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading the stored manifest…</span></div>`;
    if (window.renderManifest) await window.renderManifest(host, id); else host.innerHTML = errorState("Manifest module did not load.");
  } else if (tab === "findings") {
    host.innerHTML = `<div class="toolbar"><div class="search-field">${icon("search")}<input id="fq" type="search" placeholder="Search finding, rule or asset" aria-label="Search findings"></div><select id="fstate" style="width:auto"><option value="">All states</option>${STATES.map(x => `<option>${esc(x)}</option>`).join("")}</select><select id="fsev" style="width:auto"><option value="">All severities</option>${SEVS.map(x => `<option>${esc(x)}</option>`).join("")}</select><span class="grow"></span><span class="faint" id="fcount">${findings.length} recorded</span></div><div class="card flush" id="findingTable"></div>`;
    const paint = () => {
      const q = $("#fq").value.toLowerCase(), st = $("#fstate").value, sv = $("#fsev").value;
      const rows = findings.filter(f => (!q || (f.title + " " + f.rule_id + " " + f.asset).toLowerCase().includes(q)) && (!st || f.state === st) && (!sv || String(f.severity).toLowerCase() === sv)).sort((a, b) => (SEV_RANK[String(a.severity).toLowerCase()] ?? 9) - (SEV_RANK[String(b.severity).toLowerCase()] ?? 9));
      $("#fcount").textContent = `${rows.length} of ${findings.length} findings`;
      $("#findingTable").innerHTML = tbl([{ label: "Severity" }, { label: "Finding" }, { label: "State" }, { label: "Confidence" }, { label: "Asset" }, { label: "Rule" }], rows.map(f => [
        { h: sev(f.severity), label: "Severity" },
        { h: `<a href="#/findings/${encodeURIComponent(id)}/${encodeURIComponent(f.id)}">${esc(f.title)}</a><span class="sub">${esc(trunc(f.observation || "No observation recorded", 120))}</span>`, label: "Finding" },
        { h: stateBadge(f.state), label: "State" },
        { h: confidence(f.confidence), label: "Confidence" },
        { h: `<code>${esc(trunc(f.asset, 52))}</code>`, label: "Asset" },
        { h: `<code>${esc(f.rule_id)}</code>`, label: "Rule" }
      ]), { empty: "No findings match this filter. No finding is not proof that the tested surface is secure.", cls: "responsive" });
    };
    paint(); $("#fq").oninput = paint; $("#fstate").onchange = paint; $("#fsev").onchange = paint;
  } else if (tab === "application") {
    const app = await loadApplication(id);
    host.innerHTML = `<div id="appmap" class="appmap-root"></div>`;
    if (window.renderAppMap) window.renderAppMap(app, id, $("#appmap")); else host.innerHTML = errorState("Application intelligence module did not load.");
  } else if (tab === "source") {
    const src = await loadSource(id);
    host.innerHTML = `<div id="sourceintel" class="appmap-root"></div>`;
    if (window.renderSourceIntel) window.renderSourceIntel(src, id, $("#sourceintel")); else host.innerHTML = errorState("Source intelligence module did not load.");
  } else if (tab === "wordpress") {
    const wp = await loadWordPress(id);
    host.innerHTML = renderWordPress(wp, id);
  } else if (tab === "coverage") {
    const cov = await loadCoverage(id);
    host.innerHTML = renderCoverage(cov, id);
  } else if (tab === "timeline") {
    host.innerHTML = `<div class="toolbar"><div class="search-field">${icon("search")}<input id="tq" type="search" placeholder="Filter module, operation, asset or finding" aria-label="Filter timeline"></div><button class="btn sm" id="tgo">Apply filter</button><span class="grow"></span><a class="btn sm secondary" href="${reportUrl(id, "json", { template: "coverage" })}" target="_blank" rel="noopener">Coverage JSON</a></div><div class="card flush" id="timelineBox"><div class="page-loading"><span class="spinner"></span><span>Reading events…</span></div></div>`;
    const load = async q => {
      const box = $("#timelineBox"); box.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading events…</span></div>`;
      try {
        const ev = await api(`/scans/${encodeURIComponent(id)}/timeline${q ? "?q=" + encodeURIComponent(q) : ""}`);
        box.innerHTML = ev.length ? tbl(["UTC", "Module", "Operation", "Asset", "Result", "Finding"], ev.slice().reverse().map(e => [
          { h: `<span class="mono" style="font-size:12px">${esc(e.timestamp)}</span>`, label: "UTC" }, { h: esc(e.module), label: "Module" }, { h: esc(e.operation), label: "Operation" }, { h: `<code>${esc(trunc(e.asset, 64))}</code>`, label: "Asset" }, { h: esc(e.result), label: "Result" }, { h: e.finding_id ? `<a class="mono" href="#/findings/${encodeURIComponent(id)}/${encodeURIComponent(e.finding_id)}">${esc(e.finding_id)}</a>` : "—", label: "Finding" }
        ]), { empty: "No timeline events match the filter.", cls: "responsive" }) : `<div class="table-empty">No timeline events match this filter.</div>`;
      } catch (e) { box.innerHTML = errorState(e.message); }
    };
    await load(""); $("#tgo").onclick = () => load($("#tq").value.trim());
  } else if (tab === "reports") {
    const tpls = await loadTemplates();
    host.innerHTML = reportBuilder(s, findings, tpls);
    wireReportBuilder(s.id);
  }
}

/* ================= LIVE ================= */
let liveTimer = null;
async function paintLive(id) {
  clearTimeout(liveTimer);
  const root = $("#liveRoot"); if (!root) return;
  try {
    const s = await api(`/scans/${encodeURIComponent(id)}`);
    let events = []; try { events = await api(`/scans/${encodeURIComponent(id)}/timeline`); } catch (_) { }
    let findings = []; try { findings = await loadFindings(id); } catch (_) { }
    const app = await loadApplication(id);
    const sm = app && app.summary ? app.summary : {};
    const running = s.status === "running" || s.status === "queued";
    const pct = Math.max(0, Math.min(100, (s.progress || 0) * 100));
    root.innerHTML = `<div class="live-banner">${running ? `<span class="spinner"></span>` : `<span style="color:var(--positive);display:grid;place-items:center">${icon("check")}</span>`}<div class="live-text"><b>${running ? "Assessment in progress" : "Assessment " + esc(s.status.replace(/_/g, " "))}</b><span>${esc(s.target)} · ${esc(s.profile)} profile · started ${esc(dateTime(s.started_at))}</span><div class="progress"><span style="width:${pct.toFixed(1)}%"></span></div></div><div class="live-actions">${running ? `<button class="btn danger sm" id="liveCancel">Cancel</button>` : `<a class="btn primary sm" href="#/scans/${encodeURIComponent(id)}">Open summary</a>`}</div></div>
      <div class="live-grid">${[
        ["Progress", Math.round(pct) + "%"], ["Findings", num(findings.length)], ["Verified", num(findings.filter(f => f.state === "CONFIRMED").length)], ["Pages", sm.pages_discovered ?? "—"], ["Endpoints", sm.endpoints ?? "—"]
      ].map(([l, v]) => `<div class="live-stat"><span>${esc(l)}</span><b>${esc(v)}</b></div>`).join("")}</div>
      <div class="grid grid-main-side section"><div class="stack"><div class="card"><div class="chart-head"><div><h3>Execution events</h3><div class="chart-sub">${events.length} real events recorded, newest first</div></div><span class="status ${running ? "running" : s.status}">${esc(s.status.replace(/_/g, " "))}</span></div><div class="event-stream">${events.length ? events.slice().reverse().slice(0, 120).map(e => `<div class="event-row"><span class="t">${esc(timeOnly(e.timestamp))}</span><span class="m">${esc(e.module)}</span><span class="a">${esc(e.operation)}</span><span class="r">${esc(trunc(e.result || "", 100))}</span></div>`).join("") : `<p class="empty">No execution events have been recorded yet.</p>`}</div></div><div class="card"><div class="chart-head"><div><h3>Module state</h3><div class="chart-sub">Only modules recorded by the orchestrator are shown</div></div></div>${(s.modules || []).length ? `<div class="module-grid">${s.modules.map(m => `<div class="module-chip ${esc(m.status)}"><i></i>${esc(m.module)}<span class="grow"></span><span class="faint">${esc(m.status)}</span></div>`).join("")}</div>` : `<p class="empty">No module state has been recorded yet.</p>`}</div></div>
      <div class="stack"><div class="card"><div class="chart-head"><div><h3>Budget</h3><div class="chart-sub">Limits are enforced by the scanner</div></div></div><div class="meta-list"><div><span>Remaining budget</span><span>Not reported by the current API</span></div><div><span>Maximum RPS</span><span>Declared at scan creation</span></div><div><span>Requests</span><span>Not reported by the current API</span></div><div><span>Elapsed</span><span>${esc(duration(s.started_at, s.finished_at || Date.now() / 1000))}</span></div></div><p class="empty" style="font-size:12px">APEX does not fabricate a remaining budget. The live API exposes progress, module state findings and events; request-budget counters are not yet exposed.</p></div><div class="card"><div class="chart-head"><div><h3>Errors and notes</h3></div></div>${s.error ? `<div class="error-state"><b>Scan error</b><p>${esc(s.error)}</p></div>` : `<p class="empty">No scan-level error is recorded.</p>`}<div class="warn" style="margin-bottom:0">A completed scan is not proof of security. Coverage and limitations describe what actually ran.</div></div></div></div>`;
    if ($("#liveCancel")) $("#liveCancel").onclick = async () => { if (!confirm("Request cancellation of this assessment?")) return; try { await api(`/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }); toast("Cancellation requested.", "success"); } catch (e) { toast(e.message, "error"); } };
    if (running) liveTimer = setTimeout(() => paintLive(id), 2000);
    if (!running) { CACHE.findings.delete(id); CACHE.applications.delete(id); }
  } catch (e) { root.innerHTML = errorState(e.message); }
}

/* ================= FINDINGS ================= */
let findingsFilter = { q: "", severity: "", state: "", group: "none", page: 1 };
async function renderFindings() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading findings across stored scans…</span></div>`;
  const scans = await loadScans();
  const all = (await loadAllFindings(scans)).sort((a, b) => (SEV_RANK[String(a.severity).toLowerCase()] ?? 9) - (SEV_RANK[String(b.severity).toLowerCase()] ?? 9) || (b.first_seen || 0) - (a.first_seen || 0));
  main.innerHTML = pageHead("Findings", "Evidence-backed observations across every stored assessment. Severity and verification state remain separate.", `<a class="btn secondary" href="#/reports">Build report</a>`) +
    `<div class="toolbar"><div class="search-field">${icon("search")}<input id="gq" type="search" placeholder="Search title, rule, asset or CWE" value="${esc(findingsFilter.q)}" aria-label="Search findings"></div><select id="gsev" aria-label="Filter severity" style="width:auto"><option value="">All severities</option>${SEVS.map(s => `<option value="${s}"${findingsFilter.severity === s ? " selected" : ""}>${titleCase(s)}</option>`).join("")}</select><select id="gstate" aria-label="Filter state" style="width:auto"><option value="">All states</option>${STATES.map(s => `<option value="${s}"${findingsFilter.state === s ? " selected" : ""}>${titleCase(s)}</option>`).join("")}</select><select id="ggroup" aria-label="Group findings" style="width:auto"><option value="none"${findingsFilter.group === "none" ? " selected" : ""}>No grouping</option><option value="severity"${findingsFilter.group === "severity" ? " selected" : ""}>Group by severity</option><option value="scan"${findingsFilter.group === "scan" ? " selected" : ""}>Group by scan</option></select><span class="grow"></span><button class="btn sm secondary" id="saveFilter">Save filter</button><select id="loadFilter" aria-label="Load saved filter" style="width:auto"><option value="">Saved filters</option></select></div><div id="gResults"></div>`;
  const saved = savedFilters(); $("#loadFilter").innerHTML += Object.keys(saved).map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join("");
  const paint = () => {
    const q = findingsFilter.q.toLowerCase();
    const rows = all.filter(f => (!q || [f.title, f.rule_id, f.asset, f.observation, (f.cwe || []).join(" ")].join(" ").toLowerCase().includes(q)) && (!findingsFilter.severity || String(f.severity).toLowerCase() === findingsFilter.severity) && (!findingsFilter.state || f.state === findingsFilter.state));
    const per = 50, pages = Math.max(1, Math.ceil(rows.length / per)); findingsFilter.page = Math.min(findingsFilter.page, pages);
    const pageRows = rows.slice((findingsFilter.page - 1) * per, findingsFilter.page * per);
    const renderTable = list => tbl([{ label: "Severity" }, { label: "Finding" }, { label: "State" }, { label: "Confidence" }, { label: "Asset" }, { label: "Scan" }, { label: "First seen" }], list.map(f => [
      { h: sev(f.severity), label: "Severity" },
      { h: `<a href="#/findings/${encodeURIComponent(f._scan.id)}/${encodeURIComponent(f.id)}">${esc(f.title)}</a><span class="sub"><code>${esc(f.rule_id)}</code>${f.cwe && f.cwe.length ? " · " + esc(f.cwe.join(", ")) : ""}</span>`, label: "Finding" },
      { h: stateBadge(f.state), label: "State" },
      { h: confidence(f.confidence), label: "Confidence" },
      { h: `<code>${esc(trunc(f.asset, 46))}</code>`, label: "Asset" },
      { h: `<a href="#/scans/${encodeURIComponent(f._scan.id)}">${esc(trunc(f._scan.target, 40))}</a><span class="sub mono">${esc(f._scan.id)}</span>`, label: "Scan" },
      { h: esc(dateOnly(f.first_seen)), label: "First seen" }
    ]), { empty: "No findings match these filters. No finding is not proof that the assessed surface is secure.", cls: "responsive" });
    let out = "";
    if (findingsFilter.group === "none") out = renderTable(pageRows);
    else {
      const keyFn = findingsFilter.group === "severity" ? f => String(f.severity).toLowerCase() : f => f._scan.id;
      const groups = new Map(); pageRows.forEach(f => { const k = keyFn(f); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(f); });
      out = Array.from(groups, ([k, list]) => `<div class="section"><div class="section-head"><h3>${findingsFilter.group === "severity" ? sev(k) : esc((list[0]._scan || {}).target || k)}</h3><div class="section-meta">${list.length} record${list.length === 1 ? "" : "s"}</div></div>${renderTable(list)}</div>`).join("");
    }
    $("#gResults").innerHTML = `${out}<div class="table-note"><span>${rows.length} finding${rows.length === 1 ? "" : "s"} match · severity and state are recorded values</span>${pages > 1 ? `<div class="pager">${Array.from({ length: Math.min(pages, 12) }, (_, i) => `<button class="${findingsFilter.page === i + 1 ? "active" : ""}" data-p="${i + 1}">${i + 1}</button>`).join("")}</div>` : ""}</div>`;
    $$("[data-p]").forEach(b => b.onclick = () => { findingsFilter.page = +b.dataset.p; paint(); window.scrollTo({ top: 0, behavior: "smooth" }); });
  };
  paint();
  $("#gq").oninput = e => { findingsFilter.q = e.target.value; findingsFilter.page = 1; paint(); };
  $("#gsev").onchange = e => { findingsFilter.severity = e.target.value; findingsFilter.page = 1; paint(); };
  $("#gstate").onchange = e => { findingsFilter.state = e.target.value; findingsFilter.page = 1; paint(); };
  $("#ggroup").onchange = e => { findingsFilter.group = e.target.value; paint(); };
  $("#saveFilter").onclick = () => { const name = prompt("Name this saved filter:"); if (!name) return; const s = savedFilters(); s[name.trim()] = { q: findingsFilter.q, severity: findingsFilter.severity, state: findingsFilter.state, group: findingsFilter.group }; localStorage.setItem("apex_saved_filters", JSON.stringify(s)); $("#loadFilter").innerHTML = `<option value="">Saved filters</option>` + Object.keys(s).map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join(""); toast("Filter saved locally.", "success"); };
  $("#loadFilter").onchange = e => { const s = savedFilters()[e.target.value]; if (!s) return; Object.assign(findingsFilter, s, { page: 1 }); $("#gq").value = s.q; $("#gsev").value = s.severity; $("#gstate").value = s.state; $("#ggroup").value = s.group; paint(); };
}
function savedFilters() { try { return JSON.parse(localStorage.getItem("apex_saved_filters") || "{}"); } catch (_) { return {}; } }

async function renderFindingDetail(sid, fid, tab) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading finding ${esc(fid)}…</span></div>`;
  const [scan, all] = await Promise.all([api(`/scans/${encodeURIComponent(sid)}`), loadFindings(sid)]);
  const f = all.find(x => x.id === fid);
  if (!f) { main.innerHTML = emptyState("Finding not found", "This finding ID is not stored in the selected scan. It may belong to a different assessment.", `<a class="btn" href="#/findings">All findings</a>`, "alert"); return; }
  let reviews = []; try { reviews = await api(`/scans/${encodeURIComponent(sid)}/findings/${encodeURIComponent(fid)}/reviews`); } catch (_) { }
  const tabs = ["overview", "discovery", "evidence", "verification", "root-cause", "remediation", "references"];
  if (!tabs.includes(tab)) tab = "overview";
  const tabHTML = `<div class="tabs" role="tablist">${tabs.map(t => `<a class="tab${t === tab ? " active" : ""}" href="#/findings/${encodeURIComponent(sid)}/${encodeURIComponent(fid)}/${t}" role="tab" aria-selected="${t === tab}">${esc(titleCase(t))}</a>`).join("")}</div>`;
  main.innerHTML = `<div class="breadcrumb"><a href="#/findings">Findings</a><span class="sep">/</span><a href="#/scans/${encodeURIComponent(sid)}">${esc(trunc(scan.target, 40))}</a><span class="sep">/</span><span class="mono">${esc(f.id)}</span></div><div class="page-head"><div class="page-head-main"><h1>${esc(f.title)}</h1><p>${esc(f.rule_id)} · ${esc(f.asset)}</p></div><div class="page-head-actions"><a class="btn secondary" href="#/scans/${encodeURIComponent(sid)}/findings">Back to scan</a><button class="btn" id="downloadFinding">Download report</button></div></div><div class="finding-summary">${sev(f.severity)}${stateBadge(f.state)}${confidence(f.confidence)}<span class="badge">${esc(f.category || "uncategorized")}</span><span class="badge">${esc(f.domain || "domain not recorded")}</span></div>${tabHTML}<div id="findingTab"></div>`;
  $("#downloadFinding").onclick = () => downloadUrl(reportUrl(sid, "html", { template: "finding", finding_id: f.id }), `apex-${sid}-${f.id}.html`).catch(e => toast(e.message, "error"));
  const host = $("#findingTab");
  const evidence = f.evidence || [];
  if (tab === "overview") {
    host.innerHTML = `<div class="detail-hero"><div class="card"><div class="chart-head"><div><h3>Observation</h3><div class="chart-sub">What APEX recorded, without upgrading the claim</div></div></div><div class="prose"><p>${esc(f.observation || "No observation text was recorded.")}</p>${f.explanation ? `<div class="callout">${esc(f.explanation)}</div>` : ""}${f.limitations ? `<div class="callout warning"><b>Limitations recorded:</b> ${esc(f.limitations)}</div>` : ""}</div></div><div class="card"><div class="chart-head"><div><h3>Recorded facts</h3></div></div><div class="meta-list"><div><span>Finding ID</span><span class="mono">${esc(f.id)}</span></div><div><span>Rule</span><span class="mono">${esc(f.rule_id)}</span></div><div><span>Asset</span><span>${esc(f.asset)}</span></div><div><span>Component</span><span>${esc(f.component || "Not recorded")}</span></div><div><span>Review</span><span>${esc(titleCase(f.review_disposition || "not recorded"))}</span></div><div><span>First seen</span><span>${esc(dateTime(f.first_seen))}</span></div><div><span>Last observed</span><span>${esc(f.last_observed ? dateTime(f.last_observed) : "Not recorded")}</span></div><div><span>Evidence items</span><span>${num(evidence.length)}</span></div></div></div></div><div class="grid grid-2"><div class="card"><div class="chart-head"><div><h3>Evidence summary</h3></div><a class="btnlink" href="#/findings/${encodeURIComponent(sid)}/${encodeURIComponent(fid)}/evidence">Open evidence</a></div>${evidence.length ? evidence.slice(0, 3).map(e => `<div class="evidence-item"><div class="ev-head"><b>${esc(e.kind)}</b><span class="badge">${esc(e.summary)}</span></div><p>${esc(e.detail || "No further detail recorded.")}</p><div class="ev-meta"><span>${esc(e.source || "source not recorded")}</span>${e.sha256 ? `<span class="mono">sha256 ${esc(String(e.sha256).slice(0, 16))}…</span>` : ""}</div></div>`).join("") : `<p class="empty">No evidence items recorded. This finding should not be treated as independently verified.</p>`}</div><div class="card"><div class="chart-head"><div><h3>Analyst disposition</h3><div class="chart-sub">Append-only; does not rewrite detector state</div></div></div><p class="muted" style="font-size:12px">Current: <b style="color:var(--text)">${esc(titleCase(f.review_disposition || "not recorded"))}</b></p><div id="reviewArea">${renderReviews(reviews)}</div>${reviewForm(f)}</div></div>`;
    wireReview(sid, fid);
  } else if (tab === "discovery") {
    host.innerHTML = `<div class="grid grid-2"><div class="card"><div class="chart-head"><div><h3>Discovery context</h3><div class="chart-sub">Fields recorded with this finding</div></div></div><div class="meta-list"><div><span>Asset</span><span>${esc(f.asset)}</span></div><div><span>Component</span><span>${esc(f.component || "Not recorded")}</span></div><div><span>Category</span><span>${esc(f.category || "Not recorded")}</span></div><div><span>Domain</span><span>${esc(f.domain || "Not recorded")}</span></div><div><span>CWE</span><span>${esc((f.cwe || []).join(", ") || "Not recorded")}</span></div><div><span>CVE</span><span>${esc((f.cve || []).join(", ") || "Not recorded")}</span></div><div><span>Tags</span><span>${esc((f.tags || []).join(", ") || "None recorded")}</span></div></div></div><div class="card"><div class="chart-head"><div><h3>Test conditions</h3></div></div><p class="prose">${esc(f.test_conditions || "No test conditions were recorded for this finding.")}</p><div class="callout">Discovery context describes how the observation arose. It is not a separate vulnerability claim.</div></div></div>`;
  } else if (tab === "evidence") {
    host.innerHTML = `<div class="card"><div class="chart-head"><div><h3>Evidence register</h3><div class="chart-sub">${evidence.length} sealed or redacted item${evidence.length === 1 ? "" : "s"}; originals are not modified</div></div></div>${evidence.length ? evidence.map(e => `<div class="evidence-item"><div class="ev-head"><b>${esc(e.kind)}</b><span class="badge">${esc(e.summary)}</span>${e.redaction_applied ? `<span class="badge">redacted</span>` : ""}</div><p>${esc(e.detail || "No further detail recorded.")}</p><div class="ev-meta"><span>${esc(e.source || "source not recorded")}</span><span>Collected ${esc(e.collected_at ? dateTime(e.collected_at) : "Not recorded")}</span>${e.sha256 ? `<span class="mono">sha256 ${esc(e.sha256)}</span>` : ""}</div></div>`).join("") : emptyState("No evidence recorded", "This finding has no evidence register entry. Do not present it as independently verified.", "", "alert")}</div>`;
  } else if (tab === "verification") {
    const dq = f.detection_quality || {};
    host.innerHTML = `<div class="grid grid-main-side"><div class="card"><div class="chart-head"><div><h3>Verification checks</h3><div class="chart-sub">Separate from severity and from the analyst disposition</div></div><span class="badge">${esc(dq.status || "not recorded")}</span></div><div class="meta-list"><div><span>Finding state</span><span>${esc(f.state)}</span></div><div><span>Method</span><span>${esc(f.verification_method || "Not recorded")}</span></div><div><span>Independent evidence</span><span>${esc(dq.independent_evidence ?? "Not recorded")}</span></div><div><span>Evidence kinds</span><span>${esc((dq.evidence_kinds || []).join(", ") || "Not recorded")}</span></div></div><div class="section">${(dq.checks || []).length ? dq.checks.map(c => `<div class="check-row"><span class="check-mark ${esc(c.status)}">${c.status === "pass" ? "✓" : c.status === "fail" ? "×" : "·"}</span><span>${esc(c.id)}<span class="check-detail">${esc(c.detail)}</span></span><span class="check-status">${esc(c.status)}</span></div>`).join("") : `<p class="empty">No quality-check results were recorded for this finding.</p>`}</div></div><div class="stack"><div class="card"><div class="chart-head"><div><h3>Analyst reviews</h3></div></div>${renderReviews(reviews)}${reviewForm(f)}</div><div class="card"><div class="chart-head"><div><h3>State meaning</h3></div></div><div class="prose" style="font-size:12px"><p><b>Confirmed</b> means the recorded verification criteria were met. <b>Potential</b> means the observation needs stronger evidence. <b>Research</b> states are hypotheses and are never counted as confirmed vulnerabilities.</p></div></div></div></div>`;
    wireReview(sid, fid);
  } else if (tab === "root-cause") {
    const risk = f.risk || {};
    host.innerHTML = `<div class="grid grid-2"><div class="card"><div class="chart-head"><div><h3>Root cause</h3><div class="chart-sub">Only recorded analysis is shown</div></div></div>${Object.keys(risk).length ? `<div class="prose">${Object.entries(risk).map(([k, v]) => `<p><b>${esc(titleCase(k))}:</b> ${esc(typeof v === "string" ? v : JSON.stringify(v))}</p>`).join("")}</div>` : `<p class="empty">No explicit root-cause analysis was recorded for this finding. The observation is a symptom-level record, not a proven underlying cause.</p>`}<div class="callout warning">Do not infer a root cause from the finding title alone. Where root-cause evidence is absent, this page says so.</div></div><div class="card"><div class="chart-head"><div><h3>Quality context</h3></div></div>${Object.keys(f.quality_context || {}).length ? `<div class="meta-list">${Object.entries(f.quality_context).map(([k, v]) => `<div><span>${esc(k)}</span><span>${esc(typeof v === "string" ? v : JSON.stringify(v))}</span></div>`).join("")}</div>` : `<p class="empty">No quality context was recorded.</p>`}</div></div>`;
  } else if (tab === "remediation") {
    const rd = f.remediation_detail || {};
    host.innerHTML = `<div class="card"><div class="chart-head"><div><h3>Remediation</h3><div class="chart-sub">Guidance recorded with the finding</div></div></div><div class="prose"><p>${esc(f.remediation || "No remediation guidance was recorded for this finding.")}</p>${Object.keys(rd).length ? Object.entries(rd).map(([k, v]) => `<p><b>${esc(titleCase(k))}:</b> ${esc(typeof v === "string" ? v : JSON.stringify(v))}</p>`).join("") : ""}</div><div class="callout">A recommendation is not evidence that a fix was applied. Fix verification requires a new observation; absence from a later scan does not automatically resolve a finding.</div></div>`;
  } else {
    host.innerHTML = `<div class="grid grid-2"><div class="card"><div class="chart-head"><div><h3>References</h3></div></div>${(f.references || []).length ? `<div class="prose"><ul>${f.references.map(r => { const u = typeof r === "string" ? r : r.url; const label = typeof r === "string" ? r : r.title || r.url; return `<li>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>` : esc(label)}</li>`; }).join("")}</ul></div>` : `<p class="empty">No external references were recorded. APEX does not invent CVE, CWE or advisory associations.</p>`}</div><div class="card"><div class="chart-head"><div><h3>Identifiers and limitations</h3></div></div><div class="meta-list"><div><span>CWE</span><span>${esc((f.cwe || []).join(", ") || "Not recorded")}</span></div><div><span>CVE</span><span>${esc((f.cve || []).join(", ") || "Not recorded")}</span></div><div><span>Limitations</span><span>${esc(f.limitations || "None recorded")}</span></div></div></div></div>`;
  }
  const idx = all.findIndex(x => x.id === fid);
  host.insertAdjacentHTML("beforeend", `<div class="finding-nav">${idx > 0 ? `<a class="btn secondary sm" href="#/findings/${encodeURIComponent(sid)}/${encodeURIComponent(all[idx - 1].id)}">← Previous finding</a>` : "<span></span>"}${idx < all.length - 1 ? `<a class="btn secondary sm" href="#/findings/${encodeURIComponent(sid)}/${encodeURIComponent(all[idx + 1].id)}">Next finding →</a>` : "<span></span>"}</div>`);
}
function renderReviews(reviews) {
  if (!reviews.length) return `<p class="empty">No analyst reviews recorded. Detector state is unchanged by review.</p>`;
  return `<div class="review-history">${reviews.map(r => `<div class="evidence-item"><div class="ev-head"><b>${esc(titleCase(r.disposition))}</b><span class="badge">${esc(r.reviewer)}</span></div><p>${esc(r.reason)}</p><div class="ev-meta"><span>${esc(dateTime(r.created_at))}</span><span>${esc(r.scope)} scope</span></div></div>`).join("")}</div>`;
}
function reviewForm(f) {
  return `<form class="review-form" id="reviewForm"><label class="field"><span>Reviewer</span><input name="reviewer" required minlength="2" maxlength="120" autocomplete="name" placeholder="Analyst name"></label><label class="field"><span>Disposition</span><select name="disposition"><option value="accepted">Accepted</option><option value="needs_more_evidence">Needs more evidence</option><option value="rejected">Rejected</option><option value="duplicate">Duplicate</option><option value="risk_accepted">Risk accepted</option></select></label><label class="field wide"><span>Reason</span><textarea name="reason" required minlength="3" maxlength="2000" placeholder="Cite the recorded evidence or explain the decision."></textarea></label><div class="wide flex"><button class="btn sm primary" type="submit">Record review</button><span class="faint" style="font-size:12px">Append-only. Detector state is not changed.</span></div><input type="hidden" name="scope" value="instance"><div class="wide" id="reviewError"></div></form>`;
}
function wireReview(sid, fid) {
  const form = $("#reviewForm"); if (!form) return;
  form.onsubmit = async e => {
    e.preventDefault(); const fd = new FormData(form), err = $("#reviewError"); err.innerHTML = "";
    try {
      await api(`/scans/${encodeURIComponent(sid)}/findings/${encodeURIComponent(fid)}/review`, { method: "POST", body: JSON.stringify(Object.fromEntries(fd.entries())) });
      toast("Analyst review recorded.", "success"); CACHE.findings.delete(sid); renderRoute();
    } catch (ex) { err.innerHTML = `<div class="error-state"><b>Review not recorded</b><p>${esc(ex.message)}</p></div>`; }
  };
}

/* ================= APPLICATION / SURFACE ================= */
async function renderSurface(selected) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading application inventories…</span></div>`;
  const scans = await loadScans();
  const apps = await Promise.all(scans.map(async s => ({ s, app: await loadApplication(s.id) })));
  const available = apps.filter(x => x.app);
  if (!available.length) { main.innerHTML = pageHead("Attack surface", "Sitemap, architecture and red-team intelligence built from recorded crawl observations.") + emptyState("No application inventory recorded", "No stored scan contains the application map required for sitemap, architecture or RTIG views. Run a web assessment that records application intelligence.", `<a class="btn primary" href="#/scans/new">Configure a scan</a>`, "radar"); return; }
  const current = available.find(x => x.s.id === selected) || available[0];
  main.innerHTML = pageHead("Attack surface", "Observed pages, endpoints, technologies and trust relationships from application inventory. Inferred relationships are marked, never presented as observed.", `<select id="surfaceScan" aria-label="Choose assessment" style="width:auto;min-width:240px">${available.map(x => `<option value="${esc(x.s.id)}"${x.s.id === current.s.id ? " selected" : ""}>${esc(trunc(x.s.target, 42))} · ${esc(x.s.id)}</option>`).join("")}</select>`) +
    `<div class="card" style="margin-bottom:16px"><div class="flex flex-wrap"><span class="badge">${esc(current.s.profile)}</span>${status(current.s.status)}<span class="faint">${esc(dateTime(current.s.started_at))}</span><span class="grow"></span><a class="btnlink" href="#/scans/${encodeURIComponent(current.s.id)}/application">Open in scan</a><a class="btnlink" href="#/scans/${encodeURIComponent(current.s.id)}/source">Source intelligence</a></div></div><div id="appmap" class="appmap-root"></div>`;
  $("#surfaceScan").onchange = e => navigate("#/surface/" + e.target.value);
  if (window.renderAppMap) window.renderAppMap(current.app, current.s.id, $("#appmap")); else $("#appmap").innerHTML = errorState("Application intelligence module did not load.");
}

/* ================= COVERAGE ================= */
async function renderCoveragePage(selected) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading coverage records…</span></div>`;
  const scans = await loadScans();
  const covs = await Promise.all(scans.map(async s => ({ s, cov: await loadCoverage(s.id).catch(() => null) })));
  const available = covs.filter(x => x.cov);
  if (!available.length) { main.innerHTML = pageHead("Coverage", "What ran, what did not run and where coverage is incomplete.") + emptyState("No coverage recorded", "No stored scan contains a coverage record. Coverage gaps are not evidence of security.", `<a class="btn primary" href="#/scans">Open scans</a>`, "coverage"); return; }
  const current = available.find(x => x.s.id === selected) || available[0];
  main.innerHTML = pageHead("Coverage", "Executed tests against applicable tests. A gap is reported as a gap, not as a negative result.", `<select id="covScan" aria-label="Choose assessment" style="width:auto;min-width:240px">${available.map(x => `<option value="${esc(x.s.id)}"${x.s.id === current.s.id ? " selected" : ""}>${esc(trunc(x.s.target, 42))} · ${esc(x.s.id)}</option>`).join("")}</select>`) +
    `<div class="grid grid-4">${stat("Domains recorded", num(Object.keys(current.cov.domains || {}).length), "coverage domains")}${stat("Executed", num(Object.values(current.cov.domains || {}).reduce((n, d) => n + d.executed, 0)), "tests")}${stat("Not run", num(Object.values(current.cov.domains || {}).reduce((n, d) => n + d.not_run, 0)), "applicable gaps")}${stat("Not applicable", num(Object.values(current.cov.domains || {}).reduce((n, d) => n + d.not_applicable, 0)), "recorded exclusions")}</div><div id="coverageBody" class="section"></div>`;
  $("#covScan").onchange = e => navigate("#/coverage/" + e.target.value);
  $("#coverageBody").innerHTML = renderCoverage(current.cov, current.s.id);
}
function renderCoverage(cov, id) {
  if (!cov) return emptyState("Coverage not recorded", "This scan has no coverage record. APEX cannot claim that untested domains are secure.", "", "coverage");
  const domains = Object.entries(cov.domains || {});
  return `<div class="card flush">${tbl(["Domain", "Implemented", "Executed", "Not applicable", "Not run", "Coverage"], domains.map(([k, d]) => [
    { h: `<b>${esc(k)}</b>`, label: "Domain" },
    { h: String(d.implemented), label: "Implemented", cls: "num" },
    { h: String(d.executed), label: "Executed", cls: "num" },
    { h: String(d.not_applicable), label: "Not applicable", cls: "num" },
    { h: String(d.not_run), label: "Not run", cls: "num" },
    { h: `<span style="color:${d.coverage_pct === 100 ? "var(--positive)" : "var(--text)"}">${d.coverage_pct}%</span>`, label: "Coverage", cls: "num" }
  ]), { empty: "No coverage domains recorded.", cls: "responsive" })}</div><p class="muted" style="font-size:12px;margin-top:12px">Coverage is a count of test execution, not a probability of security. A domain at 100% can still contain unknown or unregistered weakness classes.</p>${cov.notes ? `<div class="callout">${esc(cov.notes)}</div>` : ""}`;
}

/* ================= WORDPRESS ================= */
async function renderWordPressPage(selected) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading WordPress observations…</span></div>`;
  const scans = await loadScans();
  const wps = await Promise.all(scans.map(async s => ({ s, wp: await loadWordPress(s.id) })));
  const available = wps.filter(x => x.wp && Array.isArray(x.wp) && x.wp.length);
  if (!available.length) { main.innerHTML = pageHead("WordPress", "Core, plugin and theme inventory with version intelligence from recorded WordPress assessments.") + emptyState("No WordPress inventory recorded", "No stored scan recorded a WordPress site. Run a WordPress-profile assessment against an authorized site.", `<a class="btn primary" href="#/scans/new">Configure a scan</a>`, "wordpress"); return; }
  const current = available.find(x => x.s.id === selected) || available[0];
  const wp = current.wp[0] || null;
  main.innerHTML = pageHead("WordPress", "Recorded WordPress detection, component inventory, REST surface and advisory matches. Absence of an advisory match is not proof of safety.", `<select id="wpScan" aria-label="Choose assessment" style="width:auto;min-width:240px">${available.map(x => `<option value="${esc(x.s.id)}"${x.s.id === current.s.id ? " selected" : ""}>${esc(trunc(x.s.target, 42))} · ${esc(x.s.id)}</option>`).join("")}</select>`) + renderWordPress(wp, current.s.id);
  $("#wpScan").onchange = e => navigate("#/wordpress/" + e.target.value);
}
function renderWordPress(wp, id) {
  if (!wp) return emptyState("WordPress inventory not recorded", "This scan did not record a WordPress inventory. Absence is not evidence that the target is not WordPress.", "", "wordpress");
  const site = Array.isArray(wp) ? wp[0] : wp;
  if (!site) return emptyState("WordPress inventory empty", "The scan returned no WordPress site records.", "", "wordpress");
  const det = site.detection || {}, core = site.core || {}, rest = site.rest || {};
  const advisoryCount = [core, ...(site.plugins || []), ...(site.themes || [])].reduce((n, c) => n + ((c.advisories || []).length), 0);
  const rows = c => (c.advisories || []).map(a => [{ h: `<b>${esc(a.title)}</b><span class="sub">${esc(a.id)} · ${esc(a.source)}</span>`, label: "Advisory" }, { h: sev(a.severity), label: "Severity" }, { h: esc(a.verdict || "Not recorded"), label: "Verdict" }, { h: esc(a.reason || "Not recorded"), label: "Reason" }, { h: (a.cves || []).length ? esc(a.cves.join(", ")) : `<span class="faint">No CVE recorded</span>`, label: "CVE" }]);
  const allAdvisories = [core, ...(site.plugins || []), ...(site.themes || [])].flatMap(rows);
  return `<div class="kpi-strip">${stat("WordPress detected", det.detected ? "Yes" : "No", `${esc(det.confidence || "unknown")} confidence`)}${stat("Core version", esc(core.version || "Not recorded"), esc(core.status || "version status not recorded"))}${stat("Plugins", num((site.plugins || []).length), `${num((site.plugins || []).filter(p => p.installed === "present").length)} present`)}${stat("Advisory matches", num(advisoryCount), "version-based matches, not exploits")}</div>
    <div class="grid grid-main-side section"><div class="card"><div class="chart-head"><div><h3>Site and detection</h3></div><span class="badge">${esc(site.site)}</span></div><div class="meta-list"><div><span>Detected</span><span>${det.detected ? "Yes" : "No"}</span></div><div><span>Confidence</span><span>${esc(det.confidence || "Not recorded")}</span></div><div><span>Multisite indicators</span><span>${site.multisite_indicators ? "Observed" : "None recorded"}</span></div><div><span>REST routes</span><span>${num(rest.route_count || 0)}</span></div><div><span>WooCommerce</span><span>No WooCommerce-specific observation recorded</span></div></div><div class="section"><h4 style="margin-bottom:8px">Detection signals</h4>${(det.signals || []).length ? (det.signals || []).map(s => `<div class="check-row"><span class="check-mark pass">·</span><span>${esc(s.kind)}<span class="check-detail">${esc(s.detail || "No detail recorded")}</span></span><span class="check-status">${esc(s.strength || "")}</span></div>`).join("") : `<p class="empty">No detection signals recorded.</p>`}</div><div class="callout">No WooCommerce analysis is shown because no WooCommerce-specific observation was recorded. That absence is not evidence that WooCommerce is unused.</div></div><div class="card"><div class="chart-head"><div><h3>Core and intelligence</h3></div></div><div class="meta-list"><div><span>Core version</span><span>${esc(core.version || "Not recorded")}</span></div><div><span>Version status</span><span>${esc(core.status || "Not recorded")}</span></div><div><span>REST namespaces</span><span>${esc((rest.namespaces || []).join(", ") || "Not recorded")}</span></div><div><span>Custom routes</span><span>${num((rest.custom_routes || []).length)}</span></div></div>${(core.evidence || []).length ? `<div class="section"><h4 style="margin-bottom:8px">Core version evidence</h4>${core.evidence.map(e => `<div class="evidence-item"><b>${esc(e.kind)}</b><p>${esc(e.version || "version not recorded")} · ${esc(e.source || "source not recorded")}</p></div>`).join("")}</div>` : ""}</div></div>
    <div class="section"><div class="section-head"><h2>Components</h2><div class="section-meta">${(site.plugins || []).length} plugins · ${(site.themes || []).length} themes</div></div><div class="card flush">${tbl(["Component", "Type", "Version", "Version status", "Installed", "Confidence", "Advisories"], [...(site.plugins || []).map(p => [p, "Plugin"]), ...(site.themes || []).map(t => [t, "Theme"])].map(([c, type]) => [
      { h: `<b>${esc(c.name || c.slug)}</b><span class="sub">${esc(c.slug)}</span>`, label: "Component" },
      { h: esc(type), label: "Type" },
      { h: `<span class="mono">${esc(c.version || "Not recorded")}</span>`, label: "Version" },
      { h: esc(c.version_status || "unknown"), label: "Version status" },
      { h: esc(c.installed || "Not recorded"), label: "Installed" },
      { h: confidence(c.confidence), label: "Confidence" },
      { h: (c.advisories || []).length ? `<span class="badge potential">${c.advisories.length} match${c.advisories.length === 1 ? "" : "es"}</span>` : `<span class="faint">None recorded</span>`, label: "Advisories" }
    ]), { empty: "No plugins or themes recorded.", cls: "responsive" })}</div></div>
    <div class="section"><div class="section-head"><h2>Advisory matches</h2><div class="section-meta">Version correlation only; not exploitation evidence</div></div><div class="card flush">${tbl(["Advisory", "Severity", "Verdict", "Reason", "CVE"], allAdvisories, { empty: "No advisory matches were recorded. This does not establish that the components are free of vulnerabilities.", cls: "responsive" })}</div></div>
    ${(site.notes || []).length ? `<div class="section"><div class="section-head"><h2>Recorded notes</h2></div><div class="card"><ul class="prose">${site.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul></div></div>` : ""}
    <div class="callout mt24">WordPress findings are version- and observation-based. An advisory match is not proof of exploitability. APEX does not publish or disclose results automatically.</div>`;
}

/* ================= SOURCE ================= */
async function renderSourcePage(selected) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading source-intelligence snapshots…</span></div>`;
  const scans = await loadScans();
  const srcs = await Promise.all(scans.map(async s => ({ s, src: await loadSource(s.id) })));
  const available = srcs.filter(x => x.src);
  if (!available.length) { main.innerHTML = pageHead("Source intelligence", "Native APEX source analysis using stored snapshots, shared findings and evidence.") + emptyState("No source intelligence recorded", "No stored scan contains a source-intelligence snapshot. Source profiles are CLI-only because the API never reads arbitrary server paths.", `<a class="btn secondary" href="#/registry">Inspect test registry</a>`, "source"); return; }
  const current = available.find(x => x.s.id === selected) || available[0];
  main.innerHTML = pageHead("Source intelligence", "Stored source snapshots analyzed through the same APEX findings, evidence and reporting pipeline. Static observations are not confirmed vulnerabilities.", `<select id="srcScan" aria-label="Choose assessment" style="width:auto;min-width:240px">${available.map(x => `<option value="${esc(x.s.id)}"${x.s.id === current.s.id ? " selected" : ""}>${esc(trunc(x.s.target, 42))} · ${esc(x.s.id)}</option>`).join("")}</select>`) + `<div id="sourceintel" class="appmap-root"></div>`;
  $("#srcScan").onchange = e => navigate("#/source/" + e.target.value);
  if (window.renderSourceIntel) window.renderSourceIntel(current.src, current.s.id, $("#sourceintel")); else $("#sourceintel").innerHTML = errorState("Source intelligence module did not load.");
}

/* ================= RESEARCH ================= */
async function renderResearch() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading research records…</span></div>`;
  const [m, candidates, fuzz, disclosures, cves, adapters] = await Promise.all([api("/research/metrics"), api("/research/candidates?limit=200"), api("/research/fuzz-runs"), api("/research/disclosures"), api("/research/cve-records"), api("/research/adapters")]);
  const outcomes = Object.entries(m.candidates_by_outcome || {});
  main.innerHTML = pageHead("Research", "Hypotheses, reproduced evidence and disclosure records. A crash is not automatically a vulnerability; no CVE identifier is generated by APEX.", `<a class="btn secondary" href="#/source">Source intelligence</a>`) +
    `<div class="kpi-strip">${stat("Candidates", num(m.candidates_total), "research hypotheses")}${stat("Fuzz runs", num(m.fuzz_runs), `${num(m.fuzz_crashes)} deduped crash artifacts`)}${stat("CVE IDs assigned", num(m.cve_ids_assigned), "assigned through the CVE Program only")}${stat("Disclosures", num(disclosures.length), "nothing published automatically")}</div>
    <div class="callout research section">Research candidates are hypotheses with static or reproduced evidence. They never enter confirmed-vulnerability counts. A crash alone is not a vulnerability.</div>
    <div class="grid grid-main-side section"><div class="card flush"><div class="card-head" style="padding:15px 15px 0"><h3>Candidates</h3><span class="grow"></span><span class="faint">${candidates.length} recorded</span></div>${tbl(["Candidate", "CWE", "Outcome", "State", "Reachable", "Report"], candidates.map(x => { const h = x.hypothesis || {}; return [
      { h: `<b>${esc(h.title || x.id)}</b><span class="sub mono">${esc(h.file || "file not recorded")}:${esc(h.line || "—")}</span>`, label: "Candidate" },
      { h: `<span class="mono">${esc((h.cwe || []).join(", ") || "—")}</span>`, label: "CWE" },
      { h: esc(x.outcome_label || "Not recorded"), label: "Outcome" },
      { h: `<span class="badge research">${esc(x.status || "unknown")}</span>`, label: "State" },
      { h: h.reachable ? "Yes" : "No", label: "Reachable" },
      { h: `${Math.round((x.report_completeness || 0) * 100)}%`, label: "Report", cls: "num" }
    ]; }), { empty: "No research candidates stored. Run a source scan with research enabled or use the CLI against authorized local source.", cls: "responsive" })}</div><div class="card"><div class="chart-head"><div><h3>Candidate outcomes</h3></div></div>${barList(outcomes.map(([k, v]) => ({ label: titleCase(k), value: v, cls: "violet" })))}</div></div>
    <div class="grid grid-2 section"><div class="card"><div class="chart-head"><div><h3>Fuzz runs</h3><div class="chart-sub">Execution is CLI-only against authorized local targets</div></div></div>${tbl(["Run", "Target", "Adapter", "Available", "Crashes", "When"], fuzz.map(x => [
      { h: `<span class="mono">${esc(x.id)}</span>`, label: "Run" }, { h: `<code>${esc(trunc(x.target, 42))}</code>`, label: "Target" }, { h: esc(x.adapter), label: "Adapter" }, { h: x.available ? "Yes" : "No", label: "Available" }, { h: String(x.crashes_deduped), label: "Crashes", cls: "num" }, { h: esc(dateTime(x.created_at)), label: "When" }
    ]), { empty: "No fuzz runs recorded.", cls: "responsive" })}</div><div class="card"><div class="chart-head"><div><h3>Fuzzer adapters</h3></div></div>${tbl(["Adapter", "Language", "Installed"], adapters.map(x => [{ h: `<b>${esc(x.name)}</b>`, label: "Adapter" }, { h: esc(x.language), label: "Language" }, { h: x.available ? `<span class="pill-ok">Installed</span>` : `<span class="faint">Not installed</span>`, label: "Installed" }]), { empty: "No adapters registered.", cls: "responsive" })}</div></div>
    <div class="grid grid-2 section"><div class="card flush"><div class="card-head" style="padding:15px 15px 0"><h3>Disclosure records</h3></div>${tbl(["Record", "Candidate", "State", "Vendor", "Updated"], disclosures.map(x => [{ h: `<span class="mono">${esc(x.id)}</span>`, label: "Record" }, { h: `<span class="mono">${esc(x.candidate_id)}</span>`, label: "Candidate" }, { h: esc(x.state), label: "State" }, { h: esc(x.vendor || "Not recorded"), label: "Vendor" }, { h: esc(dateTime(x.updated_at)), label: "Updated" }]), { empty: "No disclosure records. Nothing is sent or published automatically.", cls: "responsive" })}</div><div class="card flush"><div class="card-head" style="padding:15px 15px 0"><h3>CVE records</h3></div>${tbl(["Record", "State", "Identifier", "CNA"], cves.map(x => [{ h: `<span class="mono">${esc(x.id)}</span>`, label: "Record" }, { h: esc(x.state), label: "State" }, { h: x.cve_id ? `<span class="mono">${esc(x.cve_id)}</span>` : `<span class="faint">Not assigned</span>`, label: "Identifier" }, { h: esc(x.cna || "Not recorded"), label: "CNA" }]), { empty: "No CVE records. APEX never generates identifiers.", cls: "responsive" })}</div></div>`;
}

/* ================= REPORTS ================= */
async function renderReports(selected) {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading report templates and scans…</span></div>`;
  const [scans, tpls] = await Promise.all([loadScans(), loadTemplates()]);
  if (!scans.length) { main.innerHTML = pageHead("Reports", "Generate reports from stored scan records without inventing missing fields.") + emptyState("No scan records to report", "APEX reports are generated from stored scans. Run an assessment before building a report.", `<a class="btn primary" href="#/scans/new">Configure a scan</a>`, "reports"); return; }
  const s = scans.find(x => x.id === selected) || scans[0];
  const findings = await loadFindings(s.id).catch(() => []);
  main.innerHTML = pageHead("Reports", "Report centre backed by stored scan, finding and evidence records. The report engine refuses to invent missing fields.", `<a class="btn secondary" href="#/scans/${encodeURIComponent(s.id)}">Open assessment</a>`) +
    `<div class="grid grid-side-main"><div class="stack"><div class="card"><div class="chart-head"><div><h3>Selected assessment</h3></div></div><select id="repScan" aria-label="Choose assessment">${scans.map(x => `<option value="${esc(x.id)}"${x.id === s.id ? " selected" : ""}>${esc(trunc(x.target, 50))} · ${esc(x.id)}</option>`).join("")}</select><div class="meta-list mt12"><div><span>Profile</span><span>${esc(s.profile)}</span></div><div><span>Status</span><span>${status(s.status)}</span></div><div><span>Findings</span><span>${num(findings.length)}</span></div><div><span>Started</span><span>${esc(dateTime(s.started_at))}</span></div></div></div><div class="card"><div class="chart-head"><div><h3>Output formats</h3><div class="chart-sub">Every format is generated by the existing APEX report engine</div></div></div><div class="grid grid-2" style="gap:7px">${["html", "pdf", "md", "json", "sarif", "csv", "docx"].map(f => `<a class="btn secondary sm" href="${reportUrl(s.id, f, { template: "technical" })}" target="_blank" rel="noopener">${f.toUpperCase()}</a>`).join("")}</div><p class="empty" style="padding:14px 0 0">HTML and PDF share the reporting engine; PDF is not a screenshot of this dashboard.</p></div></div><div class="card"><div class="chart-head"><div><h3>Build a report</h3><div class="chart-sub">Parameters are passed to the stored report engine</div></div></div><div id="reportFormHost">${reportBuilder(s, findings, tpls)}</div></div></div>`;
  $("#repScan").onchange = e => navigate("#/reports/" + e.target.value);
  wireReportBuilder(s.id);
}
function reportBuilder(s, findings, tpls) {
  const states = STATES, sevs = SEVS;
  const sections = tpls.sections || [];
  const technical = (tpls.templates || []).find(x => x.id === "technical") || { default_sections: sections.map(x => x.id) };
  const checked = new Set(technical.default_sections || []);
  return `<div class="report-builder"><label>Template<select id="rt">${(tpls.templates || []).map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("")}</select></label><label>Format<select id="rf">${(tpls.formats || []).map(x => `<option>${esc(x)}</option>`).join("")}</select></label><label>Finding ID<input id="rfi" placeholder="APX-…"></label><label>Compare to scan<input id="rc" placeholder="baseline scan id"></label><label>Asset filter<input id="ra" placeholder="host, URL or path"></label><label>State<select id="rst"><option value="">All states</option>${states.map(x => `<option>${esc(x)}</option>`).join("")}</select></label><label>Severity<select id="rsv"><option value="">All severities</option>${sevs.map(x => `<option>${esc(x)}</option>`).join("")}</select></label><label>From date<input id="rfrom" type="date"></label><label>To date<input id="rto" type="date"></label><label class="inline" style="height:35px"><input id="rev" type="checkbox" checked> Include sealed, redacted evidence</label>
  <fieldset class="report-sections"><legend>Report sections</legend><div class="flex flex-wrap" style="gap:7px;margin-bottom:8px"><button class="btn secondary sm" type="button" id="rsecAll">All</button><button class="btn secondary sm" type="button" id="rsecNone">None</button></div><div class="grid grid-2" id="rsecs">${sections.map(x => `<label class="inline" style="height:auto"><input type="checkbox" value="${esc(x.id)}"${checked.has(x.id) ? " checked" : ""}> ${esc(x.name)}</label>`).join("")}</div><small>Section selection changes presentation only. It never edits or deletes stored findings.</small></fieldset>
  <fieldset class="report-sections"><legend>Branding</legend><div class="grid grid-2"><label>Organization<input id="rbo" placeholder="Your organization"></label><label>Project<input id="rbp" placeholder="Project or client"></label><label>Classification<input id="rbc" placeholder="Confidential"></label><label>Footer<input id="rbf" placeholder="Prepared by…"></label></div></fieldset>
  <div class="report-generate"><button class="btn primary" id="rg">${icon("download")}Generate report</button><span>Sections, filters and branding are applied without changing stored findings.</span></div><fieldset class="report-sections"><legend>Saved report profiles</legend><div class="grid grid-2"><label>Profile name<input id="rp" placeholder="client-technical"></label><label>Load profile<select id="rl" aria-label="Load report profile"><option value="">Load profile</option></select></label></div><div class="flex" style="margin-top:10px"><button class="btn secondary sm" id="rs" type="button">Save profile</button><button class="btn danger sm" id="rd" type="button">Delete loaded profile</button></div><small>Profiles persist in the APEX database. Sensitive evidence: exports include sealed, redacted evidence only. Raw sensitive evidence is never exposed through the report API. Findings: ${findings.length} recorded.</small></fieldset><pre id="rout">No report generated in this session.</pre></div>`;
}
async function wireReportBuilder(scanId) {
  const tpls = await loadTemplates();
  let profiles = [], currentProfileId = "";
  const sectionBoxes = () => $$("#rsecs input[type=checkbox]");
  const selectedSections = () => sectionBoxes().filter(x => x.checked).map(x => x.value);
  const applyTemplateDefaults = () => {
    const t = (tpls.templates || []).find(x => x.id === $("#rt").value);
    const defaults = new Set((t && t.default_sections) || []);
    sectionBoxes().forEach(x => { x.checked = defaults.has(x.value); });
  };
  const branding = () => {
    const b = { organization: $("#rbo").value.trim(), project: $("#rbp").value.trim(), classification: $("#rbc").value.trim(), footer: $("#rbf").value.trim() };
    Object.keys(b).forEach(k => { if (!b[k]) delete b[k]; });
    return b;
  };
  const filters = () => {
    const f = { asset: $("#ra").value.trim(), state: $("#rst").value, severity: $("#rsv").value, since: $("#rfrom").value, until: $("#rto").value };
    Object.keys(f).forEach(k => { if (!f[k]) delete f[k]; });
    return f;
  };
  const refresh = async () => {
    profiles = await api("/report-profiles").catch(() => []);
    $("#rl").innerHTML = `<option value="">Load profile</option>` + profiles.map(p => `<option value="${esc(p.id)}">${esc(p.name)} · ${esc(p.template)}</option>`).join("");
  };
  await refresh();
  $("#rt").onchange = applyTemplateDefaults;
  $("#rsecAll").onclick = () => sectionBoxes().forEach(x => { x.checked = true; });
  $("#rsecNone").onclick = () => sectionBoxes().forEach(x => { x.checked = false; });
  $("#rs").onclick = async () => {
    const name = $("#rp").value.trim();
    if (!name) { $("#rout").textContent = "Enter a profile name."; return; }
    const payload = { name, template: $("#rt").value, format: $("#rf").value,
      sections: selectedSections(), filters: filters(), branding: branding(), include_evidence: $("#rev").checked };
    try {
      const saved = currentProfileId ? await api(`/report-profiles/${encodeURIComponent(currentProfileId)}`, { method: "PUT", body: JSON.stringify(payload) }) : await api("/report-profiles", { method: "POST", body: JSON.stringify(payload) });
      currentProfileId = saved.id; $("#rout").textContent = "Report profile saved to APEX."; await refresh(); toast("Report profile saved.", "success");
    } catch (e) { $("#rout").textContent = e.message; }
  };
  $("#rl").onchange = () => {
    const p = profiles.find(x => x.id === $("#rl").value);
    if (!p) { currentProfileId = ""; return; }
    currentProfileId = p.id; $("#rp").value = p.name; $("#rt").value = p.template; $("#rf").value = p.format;
    $("#ra").value = p.filters.asset || ""; $("#rst").value = p.filters.state || ""; $("#rsv").value = p.filters.severity || "";
    $("#rfrom").value = p.filters.since || ""; $("#rto").value = p.filters.until || "";
    $("#rev").checked = p.include_evidence !== false;
    const chosen = new Set(p.sections || []);
    if (!p.sections || !p.sections.length) applyTemplateDefaults(); else sectionBoxes().forEach(x => { x.checked = chosen.has(x.value); });
    const b = p.branding || {}; $("#rbo").value = b.organization || ""; $("#rbp").value = b.project || ""; $("#rbc").value = b.classification || ""; $("#rbf").value = b.footer || "";
  };
  $("#rd").onclick = async () => {
    if (!currentProfileId) { $("#rout").textContent = "Load a saved profile before deleting it."; return; }
    try { await api(`/report-profiles/${encodeURIComponent(currentProfileId)}`, { method: "DELETE" }); currentProfileId = ""; $("#rp").value = ""; $("#rout").textContent = "Report profile deleted."; await refresh(); toast("Report profile deleted.", "success"); }
    catch (e) { $("#rout").textContent = e.message; }
  };
  $("#rg").onclick = async () => {
    const fmt = $("#rf").value, params = { template: $("#rt").value };
    if ($("#rfi").value.trim()) params.finding_id = $("#rfi").value.trim();
    if ($("#rc").value.trim()) params.compare_to = $("#rc").value.trim();
    Object.assign(params, filters());
    if (!$("#rev").checked) params.include_evidence = "false";
    const secs = selectedSections(); if (secs.length) params.sections = secs.join(",");
    const brand = branding(); if (Object.keys(brand).length) params.branding = JSON.stringify(brand);
    $("#rout").textContent = "Generating report from stored records…";
    try { await downloadUrl(reportUrl(scanId, fmt, params), `apex-${scanId}-${$("#rt").value}.${fmt}`); $("#rout").textContent = "Report generated. Download started."; toast("Report generated from stored records.", "success"); }
    catch (e) { $("#rout").textContent = e.message; }
  };
}

/* ================= MODULE CONTROL ================= */
async function renderModules() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading the module execution catalogue…</span></div>`;
  const data = await api("/modules");
  const mods = data.modules || [], profiles = data.profiles || [];
  const kinds = [...new Set(mods.map(m => m.kind))].sort();
  const live = mods.filter(m => String(m.kind).startsWith("live")).length;
  const optional = mods.filter(m => String(m.kind).includes("optional") || String(m.kind).includes("lab-only")).length;
  const offline = mods.filter(m => String(m.kind).startsWith("offline") || String(m.kind).includes("local")).length;
  main.innerHTML = pageHead("Module control centre", "What each APEX module actually executes, which profiles include it, and the limits recorded by the backend. Open a module for its typed settings, or use the scan builder to configure and plan a scan.", `<a class="btn secondary" href="#/registry">Inspect test registry</a>`) +
    `<div class="kpi-strip">${stat("Modules", num(mods.length), "registered execution modules")}${stat("Live capability", num(live), "live web, network and reconnaissance")}${stat("Optional or lab-only", num(optional), "reports unavailable when a dependency is absent")}${stat("Profiles", num(profiles.length), "distinct module execution sets")}</div>` +
    `<div class="callout section"><b>Execution transparency.</b> ${esc(data.note || "Module availability is reported by the backend.")} Offline configuration review is not a live network scanner, and optional dependencies report unavailable rather than success.</div>` +
    `<div class="toolbar section"><div class="search-field">${icon("search")}<input id="mq" type="search" placeholder="Filter module, capability or dependency" aria-label="Filter modules"></div><select id="mk" style="width:auto"><option value="">All execution kinds</option>${kinds.map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join("")}</select><span class="grow"></span><span class="faint" id="mcount">${mods.length} modules</span></div>` +
    `<div class="card flush" id="mtable"></div>` +
    `<div class="grid grid-2 section"><div class="card"><div class="chart-head"><div><h3>Module dependencies</h3><div class="chart-sub">Declared by the backend registry</div></div></div>${tbl(["Module", "Depends on", "Optional dependencies"], mods.filter(m => (m.depends_on || []).length || (m.optional_deps || []).length).map(m => [{ h: `<span class="mono">${esc(m.id)}</span>`, label: "Module" }, { h: esc((m.depends_on || []).join(", ") || "None recorded"), label: "Depends on" }, { h: esc((m.optional_deps || []).join(", ") || "None recorded"), label: "Optional dependencies" }]), { empty: "No module dependencies are recorded.", cls: "responsive" })}</div><div class="card"><div class="chart-head"><div><h3>Registry tests by domain</h3><div class="chart-sub">Catalogue entries, not proof of execution</div></div></div>${barList(Object.entries(data.registry_tests_by_domain || {}).map(([k, v]) => ({ label: k, value: v, cls: "violet" })))}</div></div>`;
  const paint = () => {
    const q = $("#mq").value.toLowerCase(), k = $("#mk").value;
    const rows = mods.filter(m => (!k || m.kind === k) && (!q || [m.id, m.kind, m.capability, ...(m.limitations || []), ...(m.depends_on || []), ...(m.optional_deps || []), ...(m.profiles || [])].join(" ").toLowerCase().includes(q)));
    $("#mcount").textContent = `${rows.length} modules`;
    $("#mtable").innerHTML = tbl(["Module", "Execution kind", "Capability", "Limitations", "Profiles"], rows.map(m => [
      { h: `<b class="mono">${esc(m.id)}</b>`, label: "Module" },
      { h: `<span class="badge">${esc(m.kind)}</span>`, label: "Execution kind" },
      { h: esc(m.capability || "Not recorded"), label: "Capability" },
      { h: (m.limitations || []).length ? (m.limitations || []).map(x => `<div class="sub">${esc(x)}</div>`).join("") : `<span class="faint">None recorded</span>`, label: "Limitations" },
      { h: (m.profiles || []).length ? `<div class="badge-row">${(m.profiles || []).map(x => `<span class="badge">${esc(x)}</span>`).join("")}</div>` : `<span class="faint">Not in a profile</span>`, label: "Profiles" }
    ]), { empty: "No modules match this filter.", cls: "responsive" });
  };
  paint();
  $("#mq").oninput = paint; $("#mk").onchange = paint;
  if (window.renderModuleControl) { const h = document.createElement("div"); h.className = "section"; main.appendChild(h); window.renderModuleControl(h).catch(e => { h.innerHTML = errorState(e.message); }); }
}

/* ================= REGISTRY ================= */
async function renderRegistry() {
  main.innerHTML = `<div class="page-loading"><span class="spinner"></span><span>Reading the versioned test registry…</span></div>`;
  const r = CACHE.registry || await api("/registry"); CACHE.registry = r;
  const impl = r.tests.filter(t => t.implemented), testPairs = r.tests.filter(t => t.has_positive_negative_tests);
  main.innerHTML = pageHead("Test registry", `Version ${r.version}. Implemented tests run; catalogue-only entries are gaps and never execute.`, `<a class="btn secondary" href="#/coverage">View coverage</a>`) +
    `<div class="kpi-strip">${stat("Registered tests", num(r.tests.length), "catalogue entries")}${stat("Implemented", num(impl.length), `${Math.round(impl.length / Math.max(1, r.tests.length) * 100)}% of registry`)}${stat("Positive / negative tests", num(testPairs.length), "fixtures recorded")}${stat("Registry version", esc(r.version), "shared with reports")}</div><div class="toolbar section"><div class="search-field">${icon("search")}<input id="rq" type="search" placeholder="Search test ID, name or domain" aria-label="Search registry"></div><select id="rfilter" style="width:auto"><option value="">All tests</option><option value="yes">Implemented only</option><option value="no">Catalogue gaps</option></select><span class="grow"></span><span class="faint" id="rcount">${r.tests.length} tests</span></div><div class="card flush" id="rtable"></div>`;
  const paint = () => { const q = $("#rq").value.toLowerCase(), f = $("#rfilter").value; const rows = r.tests.filter(t => (!q || (t.id + " " + t.name + " " + t.domain).toLowerCase().includes(q)) && (!f || String(t.implemented) === f)); $("#rcount").textContent = `${rows.length} tests`; $("#rtable").innerHTML = tbl(["Test", "Domain", "Implemented", "Positive / negative"], rows.map(t => [{ h: `<b>${esc(t.name)}</b><span class="sub mono">${esc(t.id)}</span>`, label: "Test" }, { h: `<span class="badge">${esc(t.domain)}</span>`, label: "Domain" }, { h: t.implemented ? `<span class="pill-ok">Implemented</span>` : `<span class="faint">Catalogue only</span>`, label: "Implemented" }, { h: t.has_positive_negative_tests ? "Yes" : "No", label: "Positive / negative" }]), { empty: "No registry entries match this filter.", cls: "responsive" }); }; paint(); $("#rq").oninput = paint; $("#rfilter").onchange = paint;
}

/* ================= SETTINGS ================= */
async function renderSettings() {
  const health = CACHE.health || await api("/health").catch(() => null);
  const theme = document.documentElement.dataset.theme;
  main.innerHTML = pageHead("Settings", "Local interface preferences and operator controls. APEX stores no credentials in this dashboard beyond an optional bearer token in this browser.") +
    `<div class="grid grid-side-main"><div class="stack"><div class="card"><div class="chart-head"><div><h3>Appearance</h3><div class="chart-sub">Dark is the default; both themes are complete</div></div></div><div class="segmented" id="themeChoice"><button data-theme-choice="dark" class="${theme === "dark" ? "active" : ""}">Dark</button><button data-theme-choice="light" class="${theme === "light" ? "active" : ""}">Light</button></div><div class="meta-list mt16"><div><span>Reduced motion</span><span>Respects the operating-system preference</span></div><div><span>Sidebar</span><span>${document.body.classList.contains("sidebar-collapsed") ? "Collapsed" : "Expanded"} · Ctrl+B toggles</span></div></div></div><div class="card"><div class="chart-head"><div><h3>API authentication</h3><div class="chart-sub">Optional bearer token for a protected local API</div></div></div><form id="tokenForm" class="form-grid"><label class="field"><span>New bearer token</span><input name="token" type="password" autocomplete="off" placeholder="Leave blank to keep the current token"><small>Stored only in this browser's localStorage. The existing token is never displayed.</small></label><div class="flex" style="align-items:flex-end"><button class="btn primary sm">Save token</button><button class="btn secondary sm" type="button" id="clearToken">Clear token</button></div></form><div id="tokenMsg" class="mt12"></div></div><div class="card"><div class="chart-head"><div><h3>Saved interface data</h3><div class="chart-sub">Filters stay in this browser; report profiles are persisted by APEX</div></div></div><div class="flex flex-wrap"><button class="btn secondary sm" id="clearFilters">Clear saved filters</button></div><p class="muted" style="font-size:12px">Reusable report profiles are managed in Reports and stored in the APEX database, not in this browser.</p></div></div><div class="stack"><div class="card"><div class="chart-head"><div><h3>Instance</h3></div></div><div class="meta-list"><div><span>Status</span><span>${health ? `<span class="pill-ok">API connected</span>` : `<span class="pill-warn">Unavailable</span>`}</span></div><div><span>Version</span><span class="mono">${esc(health ? health.version : "Not recorded")}</span></div><div><span>Registry</span><span class="mono">${esc(health ? health.registry_version : "Not recorded")}</span></div><div><span>Auth required</span><span>${health ? (health.auth_required ? "Yes" : "No") : "Not recorded"}</span></div></div></div><div class="card"><div class="chart-head"><div><h3>Emergency controls</h3></div></div><p class="muted" style="font-size:12px;line-height:1.6">Emergency stop refuses all scoped requests until explicitly reset. Use it when authorization is withdrawn or a scan behaves unexpectedly.</p><div class="flex flex-wrap"><button class="btn danger sm" id="estopSettings">Engage emergency stop</button><button class="btn secondary sm" id="resetStop">Reset emergency stop</button></div></div><div class="card"><div class="chart-head"><div><h3>Keyboard</h3></div></div><div class="meta-list"><div><span>Command palette</span><span><kbd>Ctrl</kbd> <kbd>K</kbd></span></div><div><span>Sidebar</span><span><kbd>Ctrl</kbd> <kbd>B</kbd></span></div><div><span>Close palette</span><span><kbd>Esc</kbd></span></div></div></div></div></div>`;
  $$("[data-theme-choice]").forEach(b => b.onclick = () => { setTheme(b.dataset.themeChoice); renderSettings(); });
  $("#tokenForm").onsubmit = e => { e.preventDefault(); const v = new FormData(e.target).get("token").trim(); if (!v) { $("#tokenMsg").innerHTML = `<div class="callout warning">Enter a token or use Clear token.</div>`; return; } localStorage.setItem("apex_token", v); e.target.reset(); $("#tokenMsg").innerHTML = `<div class="callout">Token saved locally. Existing API requests will use it.</div>`; };
  $("#clearToken").onclick = () => { localStorage.removeItem("apex_token"); $("#tokenMsg").innerHTML = `<div class="callout">Local bearer token cleared.</div>`; };
  $("#clearFilters").onclick = () => { localStorage.removeItem("apex_saved_filters"); toast("Saved filters cleared.", "success"); };
  $("#estopSettings").onclick = async () => { if (!confirm("Engage the emergency stop? All scoped requests will be refused until reset.")) return; try { await api("/emergency-stop", { method: "POST" }); toast("Emergency stop engaged.", "error"); } catch (e) { toast(e.message, "error"); } };
  $("#resetStop").onclick = async () => { try { await api("/emergency-stop/reset", { method: "POST" }); toast("Emergency stop reset.", "success"); } catch (e) { toast(e.message, "error"); } };
}

/* ---------- boot ---------- */
initShell();
window.addEventListener("hashchange", renderRoute);
renderRoute();
