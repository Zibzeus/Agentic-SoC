-- Agentic-Soc Migration 0008: Alerting Channels, Scheduler Jobs, Detection Rules & Case SLA

CREATE TABLE IF NOT EXISTS notification_channels (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    target_url_enc TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',
    chat_id TEXT NOT NULL DEFAULT '',
    events_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_sent_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'never',
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_notification_channels_tenant ON notification_channels (tenant_id, enabled);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    channel_id TEXT NOT NULL,
    channel_name TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_tenant ON notification_deliveries (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    job_kind TEXT NOT NULL,
    name TEXT NOT NULL,
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_summary TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_tenant ON scheduled_jobs (tenant_id, enabled);

CREATE TABLE IF NOT EXISTS detection_rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    name TEXT NOT NULL,
    rule_type TEXT NOT NULL DEFAULT 'sigma',
    severity TEXT NOT NULL DEFAULT 'high',
    description TEXT NOT NULL DEFAULT '',
    rule_content TEXT NOT NULL,
    mitre_techniques_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    match_count INTEGER NOT NULL DEFAULT 0,
    last_matched_at TIMESTAMPTZ,
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_detection_rules_tenant ON detection_rules (tenant_id, rule_type);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS sla_ack_at TIMESTAMPTZ;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS sla_resolved_at TIMESTAMPTZ;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS sla_breached BOOLEAN NOT NULL DEFAULT FALSE;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'notification_channels',
        'notification_deliveries',
        'scheduled_jobs',
        'detection_rules'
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
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentic_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO agentic_app', tbl);
        END IF;
    END LOOP;
END $$;
