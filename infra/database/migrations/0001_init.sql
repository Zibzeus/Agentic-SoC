-- Agentic-Soc Phase 1 Schema (PostgreSQL 16 + pgvector)
-- Multi-tenant ready: every operational table carries tenant_id (default 'default-soc').

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'tier1_analyst',
    totp_secret TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users (tenant_id);

CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    autonomy_tier TEXT NOT NULL DEFAULT 'enrich_triage',
    health_state TEXT NOT NULL DEFAULT 'no_attempt_yet',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    dropped_total INTEGER NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ,
    last_data_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sources_tenant ON sources (tenant_id);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    severity TEXT NOT NULL DEFAULT 'medium',
    verdict TEXT NOT NULL DEFAULT 'inconclusive',
    confidence_pct INTEGER,
    epistemic_brief_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    assigned_to TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant_status ON cases (tenant_id, status);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    external_id TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    entity_host TEXT NOT NULL DEFAULT '',
    entity_ip TEXT NOT NULL DEFAULT '',
    entity_user TEXT NOT NULL DEFAULT '',
    kill_chain_stage TEXT NOT NULL DEFAULT 'execution',
    mitre_techniques_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    iocs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_score INTEGER NOT NULL DEFAULT 0,
    triage_bucket TEXT NOT NULL DEFAULT 'needs_look',
    case_id TEXT REFERENCES cases(id) ON DELETE SET NULL,
    raw_payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_entity ON findings (tenant_id, entity_host, entity_ip);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_created ON findings (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS device_triage_states (
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    entity_key TEXT NOT NULL,
    bucket TEXT NOT NULL DEFAULT 'needs_look',
    snooze_until TIMESTAMPTZ,
    note TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, entity_key)
);

CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    workflow_name TEXT NOT NULL,
    run_kind TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'finding',
    target_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    autonomy_tier TEXT NOT NULL DEFAULT 'enrich_triage',
    demoted_reason TEXT,
    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_runs_tenant ON workflow_runs (tenant_id, started_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    case_id TEXT REFERENCES cases(id) ON DELETE SET NULL,
    run_id TEXT REFERENCES workflow_runs(id) ON DELETE SET NULL,
    action_type TEXT NOT NULL,
    target_connector TEXT NOT NULL DEFAULT 'generic_siem',
    parameters_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    destructive BOOLEAN NOT NULL DEFAULT FALSE,
    required_approvals INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL,
    approvers_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    rejected_by TEXT,
    reason TEXT NOT NULL DEFAULT '',
    executed_at TIMESTAMPTZ,
    execution_result_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals (tenant_id, status);

CREATE TABLE IF NOT EXISTS decision_ledger (
    seq BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    run_id TEXT,
    case_id TEXT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ledger_tenant_seq ON decision_ledger (tenant_id, seq);

CREATE TABLE IF NOT EXISTS verdict_memory (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    case_id TEXT,
    entity_key TEXT NOT NULL,
    mitre_techniques_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    verdict TEXT NOT NULL,
    confidence_pct INTEGER,
    summary TEXT NOT NULL,
    embedding vector(64),
    embedding_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_verdict_memory_tenant ON verdict_memory (tenant_id, entity_key);

CREATE TABLE IF NOT EXISTS iocs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    severity TEXT NOT NULL DEFAULT 'high',
    cve_id TEXT,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_iocs_tenant_value ON iocs (tenant_id, value);

CREATE TABLE IF NOT EXISTS ti_resweep_matches (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    ioc_id TEXT NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    case_id TEXT,
    matched_field TEXT NOT NULL,
    matched_value TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, ioc_id, finding_id, matched_field)
);
CREATE INDEX IF NOT EXISTS idx_resweep_tenant ON ti_resweep_matches (tenant_id, created_at DESC);
