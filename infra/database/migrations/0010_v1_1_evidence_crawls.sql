-- v1.1.0 (Sprint 13): Passive Detection Trigger -> Active 3-Stage Evidence Crawl audit trail.

CREATE TABLE IF NOT EXISTS evidence_crawls (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    finding_id TEXT,
    case_id TEXT,
    trigger_mode TEXT NOT NULL DEFAULT 'manual',
    status TEXT NOT NULL DEFAULT 'completed',
    evidence_count INTEGER NOT NULL DEFAULT 0,
    mcp_calls INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    stages_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    blind_spots_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ai_summary TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_crawls_tenant_finding
    ON evidence_crawls (tenant_id, finding_id);

CREATE INDEX IF NOT EXISTS idx_evidence_crawls_tenant_case
    ON evidence_crawls (tenant_id, case_id);

ALTER TABLE evidence_crawls ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence_crawls FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON evidence_crawls;
CREATE POLICY tenant_isolation ON evidence_crawls
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
