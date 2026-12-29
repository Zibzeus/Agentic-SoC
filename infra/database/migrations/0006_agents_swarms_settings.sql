-- Agentic-Soc Migration 0006: Custom Agents, Skills Library, Agent Swarms & Live Platform Settings

CREATE TABLE IF NOT EXISTS agent_skills (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    description TEXT NOT NULL DEFAULT '',
    instructions TEXT NOT NULL DEFAULT '',
    required_tools_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_skills_tenant ON agent_skills (tenant_id, name);

CREATE TABLE IF NOT EXISTS custom_agents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'L2',
    description TEXT NOT NULL DEFAULT '',
    system_prompt TEXT NOT NULL DEFAULT '',
    autonomy_cap TEXT NOT NULL DEFAULT 'enrich_triage',
    max_steps INTEGER NOT NULL DEFAULT 6,
    model_override TEXT NOT NULL DEFAULT '',
    tools_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    skill_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_custom_agents_tenant ON custom_agents (tenant_id, name);

CREATE TABLE IF NOT EXISTS agent_swarms (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    coordinator_agent_id TEXT NOT NULL,
    member_agent_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_rounds INTEGER NOT NULL DEFAULT 2,
    budget_usd DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_swarms_tenant ON agent_swarms (tenant_id, name);

CREATE TABLE IF NOT EXISTS swarm_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    swarm_id TEXT NOT NULL,
    swarm_name TEXT NOT NULL DEFAULT '',
    target_type TEXT NOT NULL DEFAULT 'case',
    target_id TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed',
    rounds_completed INTEGER NOT NULL DEFAULT 1,
    spent_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    member_outputs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    synthesis TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'analyst',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_swarm_runs_tenant ON swarm_runs (tenant_id, started_at DESC);

CREATE TABLE IF NOT EXISTS platform_settings (
    tenant_id TEXT PRIMARY KEY,
    settings_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'agent_skills',
        'custom_agents',
        'agent_swarms',
        'swarm_runs',
        'platform_settings'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I '
            'USING (tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))',
            tbl
        );
    END LOOP;
END $$;
