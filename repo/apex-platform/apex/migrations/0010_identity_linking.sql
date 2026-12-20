-- Link the scan/report data model to tenants so the authenticated API can enforce
-- object-level authorization and tenant isolation. Additive only; legacy rows keep
-- tenant_id NULL and are visible only to platform administrators until assigned.
ALTER TABLE scans ADD COLUMN tenant_id TEXT REFERENCES tenants(id);
CREATE INDEX IF NOT EXISTS ix_scans_tenant ON scans(tenant_id);
ALTER TABLE report_profiles ADD COLUMN tenant_id TEXT REFERENCES tenants(id);
CREATE INDEX IF NOT EXISTS ix_report_profiles_tenant ON report_profiles(tenant_id);
