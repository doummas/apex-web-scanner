# APEX frontend redesign

## Scope

This redesign upgrades the interface that ships inside the existing APEX application. It does not add a second frontend, backend, database, or API layer. The browser client remains the original no-build static application served by FastAPI:

- `apex/api/static/index.html` — application shell
- `apex/api/static/app.css` — design tokens, layout, components and responsive rules
- `apex/api/static/app.js` — routing, real API calls and screen behaviour
- `apex/api/static/appmap.js` — sitemap tree, graph and application views
- `apex/api/static/sourceintel.js` — source intelligence visualisations
- `apex/api/static/fonts/` — self-hosted IBM Plex Sans and JetBrains Mono

All screens continue to call the existing APEX APIs. No mock findings, invented progress, synthetic relationships or decorative data were added.

## Design system

### Typography

- Interface: IBM Plex Sans
- Technical identifiers and evidence: JetBrains Mono
- Type scale: 12px secondary labels, 13px body/data, 14–16px emphasised values, 26–28px page titles
- No user-facing text below 11px; secondary labels and chart axes are 12px

### Colour

Dark theme is the default. A complete light theme is provided through the same tokens.

| Token | Purpose |
| --- | --- |
| `--bg` | deep navy application background |
| `--surface`, `--surface-2`, `--surface-3` | layered panels and controls |
| `--text`, `--muted`, `--faint` | primary, secondary and tertiary text |
| `--accent` | electric blue for selection and links |
| `--primary` | accessible blue for primary buttons (white text contrast ≥ 4.5:1) |
| `--positive`, `--warning`, `--negative` | recorded status colours |
| `--violet` | research and inference, never confirmation |
| `--chart-grid`, `--chart-axis` | chart chrome |
| `--graph-*` | theme-aware graph surfaces, edges and labels |

Severity, verification state, confidence and provenance retain separate visual treatments. The interface never turns a hypothesis into a confirmed finding through colour.

### Layout and components

- Labelled, collapsible grouped sidebar; state persists in local storage
- Sticky top bar with workspace scope, search, notifications, theme and profile
- Ctrl+K command palette with keyboard selection and Escape to close
- KPI strips, chart cards, priority rows, data tables, metadata lists, tabs, inline empty/error states
- Responsive breakpoints at 1000px, 700px and 620px; no horizontal document overflow at 390px
- Reduced-motion support and visible keyboard focus

## Key screens

- Dashboard: stored assessment, finding, confirmation and asset counts; verification split; severity/category bars; 14-day scan activity; priority findings; latest recorded events
- Scan workspace: six-step authorized scan flow, live event stream, progress from backend state, cancellation, honest final summary and recorded errors
- Attack surface: application overview, hierarchy-preserving sitemap tree, graph mode, architecture graph, red-team paths and provenance
- Sitemap: genuine nested tree from recorded navigation or URL-path parents; search, state filter, zoom/pan, node inspector, progressive 240-row rendering and Mermaid/SVG/JSON export
- Findings: filtering, sorting, grouping, pagination, saved filters and tabs for discovery, evidence, verification, root cause, remediation and references
- Source intelligence and WordPress: stored analysis only, with explicit “Not recorded” states
- Reports: existing report engine and formats, including HTML and a real PDF export rather than a dashboard screenshot

## Data honesty

- Dashboard values are aggregated from stored scan records and their findings.
- Progress is shown only where the API reports progress.
- Research hypotheses remain labelled as hypotheses and are excluded from confirmed counts.
- Missing data is displayed as “Not recorded” or “Not verified”.
- Empty states explain what is absent without implying that a target is secure.
- Sitemap hierarchy uses recorded `navigation_parent` or `url_parent` fields; the browser does not invent hierarchy from indentation.
- Graph edges use recorded relationships only.

## Accessibility

- Semantic landmarks, headings, labels and table headers
- Keyboard-operable navigation, tabs, palette and collapsible sidebar
- Visible focus treatment
- `prefers-reduced-motion` support
- WCAG AA contrast for primary button text
- Responsive layouts for desktop, tablet and mobile

## Validation

Run the Python suite:

```bash
python -m pytest -q
```

Result on this build: 360 passed, 7 skipped, 12 warnings.

Run the frontend suite with APEX serving on port 8000:

```bash
cd tests/frontend
npm install
APEX_BASE_URL=http://127.0.0.1:8000 npm test
```

The Playwright suite checks real dashboard metrics, the command palette, theme and sidebar controls, findings filtering, sitemap tree/graph rendering against stored inventory, and horizontal overflow at 390px. It is read-only.

Reference screenshots are stored alongside the delivered screenshot archive at 1440, 768 and 390 pixels, including light theme and the sitemap tree/graph views.
