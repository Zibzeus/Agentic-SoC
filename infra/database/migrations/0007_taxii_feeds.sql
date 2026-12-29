-- Agentic-Soc Migration 0007: TAXII 2.1 threat intel feeds with forced PostgreSQL RLS

CREATE TABLE IF NOT EXISTS taxii_feeds (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    discovery_url TEXT NOT NULL,
    api_root TEXT NOT NULL DEFAULT '',
    collection_id TEXT NOT NULL DEFAULT '',
    auth_type TEXT NOT NULL DEFAULT 'none',
    api_key_enc TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_sync_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_ingested_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_taxii_feeds_tenant ON taxii_feeds (tenant_id, enabled);

ALTER TABLE taxii_feeds ENABLE ROW LEVEL SECURITY;
ALTER TABLE taxii_feeds FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON taxii_feeds;
CREATE POLICY tenant_isolation ON taxii_feeds
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentic_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON taxii_feeds TO agentic_app;
    END IF;
END $$;
