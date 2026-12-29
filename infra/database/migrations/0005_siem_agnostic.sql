-- Agentic-Soc Migration 0005: 100% SIEM-Agnostic Refactor + FinOps Tenant Budget Policy

ALTER TABLE approvals ALTER COLUMN target_connector SET DEFAULT 'generic_siem';
UPDATE approvals SET target_connector = 'generic_siem' WHERE target_connector = 'rastrosoc';
UPDATE sources SET kind = 'generic_siem' WHERE kind = 'rastrosoc';

ALTER TABLE deep_hunts ADD COLUMN IF NOT EXISTS routing_note TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS finops_policies (
    tenant_id TEXT PRIMARY KEY,
    daily_budget_usd DOUBLE PRECISION NOT NULL DEFAULT 5.0,
    monthly_budget_usd DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    daily_token_limit INTEGER NOT NULL DEFAULT 200000,
    warn_pct INTEGER NOT NULL DEFAULT 70,
    critical_pct INTEGER NOT NULL DEFAULT 90,
    ollama_fallback_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ollama_fallback_model TEXT NOT NULL DEFAULT 'ollama/llama3.1:8b',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE finops_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE finops_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON finops_policies;
CREATE POLICY tenant_isolation ON finops_policies
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
