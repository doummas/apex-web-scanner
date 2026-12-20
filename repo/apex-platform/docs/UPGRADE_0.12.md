# Upgrading from 0.11.0 to 0.12.0

1. Back up the database. 0.12.0 adds migration `0008_scan_as_code.sql` (new tables `saved_configs`, `scan_manifests`, `scan_control`). It only creates tables; no existing row is modified or removed. `test_migration_0008_preserves_history` builds a 0.11-era database, adds a scan, runs the migration and verifies the data is intact. Migrations run automatically at start-up.
2. Existing commands, API calls and dashboard flows keep working: `apex scan <target> ...` (target is now optional only when `--config` is given), `POST /api/scans`, the wizard at `#/scans/new`, reports, review dispositions and report profiles.
3. Scope gained optional fields (`include_url_patterns`, `exclude_url_patterns`, `path_prefixes`, `allow_methods`, `never_submit`). Stored scopes without them behave as before.
4. Scans created before 0.12.0 have no manifest. The Manifest tab says so instead of inventing one.
5. Recovery: restore the backup. The migration is additive, so downgrading the code leaves the new tables unused.
