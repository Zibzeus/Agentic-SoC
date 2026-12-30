-- v1.2.0 (Sprint 14): Webhook Delivery Inspector & Outbound Real-Time Event Stream Checkpoints.

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    source_id TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'none',
    http_status INTEGER NOT NULL DEFAULT 200,
    outcome TEXT NOT NULL DEFAULT 'ingested',
    detected_format TEXT NOT NULL DEFAULT 'generic',
    remote_ip TEXT NOT NULL DEFAULT '',
    finding_id TEXT,
    error_detail TEXT NOT NULL DEFAULT '',
    payload_preview_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant_created
    ON webhook_deliveries (tenant_id, created_at DESC);

ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON webhook_deliveries;
CREATE POLICY tenant_isolation ON webhook_deliveries
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE TABLE IF NOT EXISTS event_stream_states (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default-soc',
    integration_id TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'stopped',
    last_offset BIGINT NOT NULL DEFAULT 0,
    events_received INTEGER NOT NULL DEFAULT 0,
    detections_ingested INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_event_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, integration_id)
);

CREATE INDEX IF NOT EXISTS idx_event_stream_states_tenant
    ON event_stream_states (tenant_id);

ALTER TABLE event_stream_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_stream_states FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON event_stream_states;
CREATE POLICY tenant_isolation ON event_stream_states
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
