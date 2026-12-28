-- Agentic-Soc Migration 0002: Phase 2 Sprint 1 Tables + PostgreSQL Row-Level Security (RLS)

CREATE TABLE IF NOT EXISTS deep_hunts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    case_id TEXT REFERENCES cases(id) ON DELETE SET NULL,
    hypothesis TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    stop_reason TEXT NOT NULL DEFAULT 'max_rounds_reached',
    rounds_completed INTEGER NOT NULL DEFAULT 0,
    max_rounds INTEGER NOT NULL DEFAULT 3,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    max_tokens INTEGER NOT NULL DEFAULT 4000,
    spent_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    budget_usd DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    what_this_checks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    what_it_cannot_see_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    rounds_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_deep_hunts_tenant ON deep_hunts (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS llm_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    hunt_id TEXT,
    model TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'bifrost',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    estimated_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_tenant ON llm_usage_ledger (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS eval_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    scenario_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    passed BOOLEAN NOT NULL DEFAULT FALSE,
    model TEXT NOT NULL DEFAULT 'ollama/qwen2.5:7b',
    assertions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_eval_runs_tenant ON eval_runs (tenant_id, created_at DESC);

-- Enable & FORCE Row-Level Security on every tenant-scoped table.
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'sources',
        'cases',
        'findings',
        'device_triage_states',
        'workflow_runs',
        'approvals',
        'decision_ledger',
        'verdict_memory',
        'iocs',
        'ti_resweep_matches',
        'deep_hunts',
        'llm_usage_ledger',
        'eval_runs'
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

    -- users allows narrow pre-auth lookup when app.auth_lookup = 'on' (bootstrap/login only).
    ALTER TABLE users ENABLE ROW LEVEL SECURITY;
    ALTER TABLE users FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation_users ON users;
    CREATE POLICY tenant_isolation_users ON users
        USING (
            current_setting('app.auth_lookup', true) = 'on'
            OR tenant_id = current_setting('app.tenant_id', true)
        )
        WITH CHECK (
            current_setting('app.auth_lookup', true) = 'on'
            OR tenant_id = current_setting('app.tenant_id', true)
        );
END $$;
