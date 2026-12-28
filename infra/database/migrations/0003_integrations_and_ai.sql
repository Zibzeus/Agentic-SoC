-- Agentic-Soc Migration 0003: Vigil-style Integrations Hub & AI Provider Configs (RLS-protected)

CREATE TABLE IF NOT EXISTS integrations (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    base_id TEXT,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Custom',
    transport TEXT NOT NULL DEFAULT 'vendor_slice',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    secrets_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    health_state TEXT NOT NULL DEFAULT 'no_attempt_yet',
    last_test_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_integrations_tenant_cat ON integrations (tenant_id, category);

CREATE TABLE IF NOT EXISTS ai_provider_configs (
    tenant_id TEXT PRIMARY KEY,
    default_model TEXT NOT NULL DEFAULT 'ollama/qwen2.5:7b',
    tier_models_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    providers_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
    ALTER TABLE integrations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE integrations FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON integrations;
    CREATE POLICY tenant_isolation ON integrations
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

    ALTER TABLE ai_provider_configs ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ai_provider_configs FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON ai_provider_configs;
    CREATE POLICY tenant_isolation ON ai_provider_configs
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentic_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON integrations, ai_provider_configs TO agentic_app;
    END IF;
END $$;
