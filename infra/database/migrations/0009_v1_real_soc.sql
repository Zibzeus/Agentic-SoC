-- v1.0.0 (Sprint 12): IOC enrichment cache with FORCE PostgreSQL Row-Level Security.

CREATE TABLE IF NOT EXISTS ioc_enrichment_cache (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT 'unknown',
    score INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    raw_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    enriched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, ioc_type, ioc_value, provider)
);

CREATE INDEX IF NOT EXISTS idx_ioc_enrich_tenant_val
    ON ioc_enrichment_cache (tenant_id, ioc_value);

ALTER TABLE ioc_enrichment_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE ioc_enrichment_cache FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON ioc_enrichment_cache;
CREATE POLICY tenant_isolation ON ioc_enrichment_cache
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
