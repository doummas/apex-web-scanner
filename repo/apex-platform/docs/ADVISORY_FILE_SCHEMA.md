# Local advisory file

JSON document used by `LocalAdvisoryProvider` (`--advisory-file`, `APEX_LOCAL_ADVISORY_FILE`):

```json
{"advisories": [{
  "id": "VENDOR-1", "source": "my-feed", "component_type": "plugin",
  "component": "plugin-slug", "title": "Short title",
  "ranges": [{"introduced": "0", "fixed": "1.4.0"}],
  "fixed_in": "1.4.0", "cves": [], "cwe": ["CWE-79"], "cvss": 6.1,
  "severity": "medium", "published": "2026-01-01", "verified": true,
  "references": ["https://example.org/advisory"]
}]}
```

`component_type` is `core`, `plugin`, `theme` or `package`. A range needs `fixed` (exclusive) or `last_affected` (inclusive); a range with neither is open-ended and can only produce a potential verdict. The bundled file `apex/lab/fixtures/advisories.json` is synthetic and describes fictional software.
