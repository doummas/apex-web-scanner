# APEX frontend tests

These tests drive a running APEX instance with Playwright. They are read-only: they navigate real routes, exercise the command palette, theme and sidebar controls, filter the findings table, and verify the sitemap tree/graph switch against stored application inventory.

```bash
# Start APEX first, for example:
python -m apex.cli serve --host 127.0.0.1 --port 8000

cd tests/frontend
npm install
APEX_BASE_URL=http://127.0.0.1:8000 npm test
```

If Playwright's browser download is unavailable, point the tests at an installed Chromium:

```bash
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/path/to/chrome npm test
```

`PLAYWRIGHT_MODULE` can point at a Playwright module that is not resolvable from this directory. Tests skip the sitemap interaction when the running database has no application inventory, and skip table filtering assertions only when there are no stored findings.
