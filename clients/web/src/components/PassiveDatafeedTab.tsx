import { useCallback, useEffect, useState } from 'react'
import {
  apiFetch,
  DatafeedStatus,
  EventStreamStatusItem,
  formatError,
  IngestTokenResult,
  WebhookDeliveryItem
} from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from './UiStates'

export default function PassiveDatafeedTab({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [status, setStatus] = useState<DatafeedStatus | null>(null)
  const [deliveries, setDeliveries] = useState<WebhookDeliveryItem[]>([])
  const [streams, setStreams] = useState<EventStreamStatusItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copiedId, setCopiedId] = useState('')
  const [sourceId, setSourceId] = useState('src-extrahop-webhook')
  const [generating, setGenerating] = useState(false)
  const [hookResult, setHookResult] = useState<IngestTokenResult | null>(null)
  const [togglingStream, setTogglingStream] = useState('')

  const refreshAll = useCallback(async () => {
    try {
      const [st, dlv, stm] = await Promise.all([
        apiFetch<DatafeedStatus>('/api/v1/datafeed/status'),
        apiFetch<WebhookDeliveryItem[]>('/api/v1/webhooks/deliveries?limit=30').catch(() => []),
        apiFetch<EventStreamStatusItem[]>('/api/v1/streams/status').catch(() => [])
      ])
      setStatus(st)
      setDeliveries(dlv)
      setStreams(stm)
      setError('')
    } catch (err) {
      setError(formatError(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refreshAll()
  }, [refreshAll])

  const host = typeof window !== 'undefined' ? window.location.hostname : '10.100.31.12'
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://10.100.31.12:7100'
  const syslogPort = status?.syslog_port ?? 5514
  const tlsPort = 7443

  const copySnippet = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(id)
      onNotify?.('Copied to clipboard.')
      setTimeout(() => setCopiedId((prev) => (prev === id ? '' : prev)), 1800)
    } catch {
      onNotify?.('Clipboard permission denied; copy manually from the field.')
    }
  }

  const generateWebhook = async () => {
    const cleanId = sourceId.trim() || 'src-extrahop-webhook'
    setGenerating(true)
    try {
      const res = await apiFetch<IngestTokenResult>(`/api/v1/sources/${encodeURIComponent(cleanId)}/ingest-token`, {
        method: 'POST'
      })
      setHookResult(res)
      onNotify?.(`HTTPS webhook token generated for ${res.source_id}.`)
      refreshAll()
    } catch (err) {
      onNotify?.(`Failed to generate token: ${formatError(err)}`)
    } finally {
      setGenerating(false)
    }
  }

  const toggleStream = async (integrationId: string, enable: boolean) => {
    setTogglingStream(integrationId)
    try {
      await apiFetch(`/api/v1/streams/${encodeURIComponent(integrationId)}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ enabled: enable })
      })
      onNotify?.(`Event stream ${enable ? 'started' : 'stopped'} for ${integrationId}.`)
      refreshAll()
    } catch (err) {
      onNotify?.(`Stream toggle failed: ${formatError(err)}`)
    } finally {
      setTogglingStream('')
    }
  }

  const outcomeTone = (outcome: string, httpStatus: number) => {
    if (outcome === 'ingested' && httpStatus < 300) return 'good'
    if (outcome === 'suppressed') return 'fair'
    return 'poor'
  }

  const streamTone = (st: string) => {
    if (st === 'connected') return 'good'
    if (st === 'starting') return 'fair'
    if (st === 'error') return 'poor'
    return ''
  }

  const recipes = [
    {
      id: 'extrahop-https',
      title: 'ExtraHop Reveal(x) Custom Webhook (HTTPS :7443 — Zero Custom Headers)',
      desc: 'Use the secret URI path generated above. Upload the downloadable LAN TLS certificate if ExtraHop verifies TLS.',
      code: `Host: ${host}\nPort: ${tlsPort}\nURI Path: ${hookResult?.hook_path ?? `/api/v1/ingest/hook/${sourceId}/<click-generate-token>`}\nMethod: POST · Content-Type: application/json`
    },
    {
      id: 'extrahop-cef',
      title: 'ExtraHop / Generic Syslog · CEF · LEEF (Port :5514 — Zero Polling)',
      desc: `Send detection-only events via UDP or TCP to ${host}:${syslogPort}. Smart Gate drops noise below '${status?.passive_min_ingest_severity ?? 'low'}' and deduplicates within ${status?.passive_dedup_window_minutes ?? 15}m.`,
      code: `logger -n ${host} -P ${syslogPort} -d "CEF:0|Vendor|EDR|1.0|1001|Suspicious PowerShell|8|dhost=WS-01 src=10.10.1.25 duser=alice msg=T1059.001 encoded"`
    },
    {
      id: 'multi-auth-webhook',
      title: 'Multi-Mode HTTPS Webhook (X-API-Key, Bearer, Basic, or HMAC-SHA256)',
      desc: 'Alternative header-based auth on /api/v1/ingest/webhook/<source_id> for SIEMs, firewalls, SOAR, or custom scripts.',
      code: `POST https://${host}:${tlsPort}/api/v1/ingest/webhook/${sourceId}\n# Pick ANY one auth mode:\n  X-API-Key: ${hookResult?.ingest_token ?? '<ingest_token>'}\n  Authorization: Bearer ${hookResult?.ingest_token ?? '<ingest_token>'}\n  Authorization: Basic base64(webhook:<ingest_token>)\n  X-Webhook-Signature: sha256=<hmac_hex> (+ X-Webhook-Timestamp)`
    },
    {
      id: 'wazuh',
      title: 'Wazuh Manager (Active Alert Forwarding)',
      desc: 'Forward high-severity Wazuh alerts (level ≥ 8) via syslog instead of polling the indexer.',
      code: `<syslog_output>\n  <server>${host}</server>\n  <port>${syslogPort}</port>\n  <level>8</level>\n  <format>json</format>\n</syslog_output>`
    }
  ]

  if (loading && !status) return <LoadingSkeleton label="Loading passive datafeed posture…" cards={2} rows={3} />
  if (error) return <StatusBanner tone="error" message={error} />

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      {/* Posture Header */}
      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <h2 className="vg-section-title">Passive Detection Trigger → Active 3-Stage Evidence Crawl</h2>
            <p style={{ margin: '4px 0 0', fontSize: '0.8125rem', color: 'var(--tx2)' }}>
              Accept detections over HTTPS (:7443), Syslog (:5514), or outbound CrowdStrike Event Streams — zero periodic polling.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            <span className="vg-pill good">● HTTPS :{tlsPort}</span>
            <span className={`vg-pill ${status?.syslog_enabled ? 'good' : 'fair'}`}>
              {status?.syslog_enabled ? `● Syslog :${syslogPort}` : '▲ Syslog OFF'}
            </span>
          </div>
        </div>

        {status && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px' }}>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Min Ingest Severity</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>{status.passive_min_ingest_severity}</div>
            </div>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Dedup Window</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>{status.passive_dedup_window_minutes}m</div>
            </div>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Auto-Crawl Gate</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: 'var(--ac)' }}>{status.active_crawl_auto_severities.join(', ')}</div>
            </div>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Max Read-Only MCP</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>{status.active_crawl_max_mcp_calls} call(s)</div>
            </div>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Periodic Poll</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: status.siem_poll_enabled ? 'var(--fair)' : 'var(--good)' }}>
                {status.siem_poll_enabled ? 'ON (Scheduled)' : 'OFF (Minimal)'}
              </div>
            </div>
            <div className="vg-panel" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Crawl Runs / Findings</div>
              <div style={{ fontWeight: 700, marginTop: '2px', fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>{status.total_crawls} / {status.total_findings}</div>
            </div>
          </div>
        )}
      </section>

      {/* 1-Click HTTPS Webhook Setup Card */}
      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px', flexWrap: 'wrap' }}>
          <div>
            <h3 className="vg-section-title" style={{ fontSize: '0.9375rem' }}>1-Click HTTPS Webhook Setup (ExtraHop &amp; On-Prem Vendors)</h3>
            <p style={{ margin: '3px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>
              Matches ExtraHop Custom Webhook fields directly. Token is encrypted at rest (`enc:v2-pq`) and never shown again after leaving this page.
            </p>
          </div>
          <a
            href={`${origin}/tls-cert.crt`}
            download="agentic-soc-lan.crt"
            className="vg-btn"
            style={{ textDecoration: 'none', minHeight: '30px', fontSize: '0.75rem' }}
          >
            Download TLS Cert (.crt)
          </a>
        </div>

        <div style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', minWidth: '220px', flex: '1 1 220px' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--tx2)', fontWeight: 600 }}>Source ID</span>
            <input
              type="text"
              className="vg-input"
              value={sourceId}
              onChange={(e) => setSourceId(e.target.value)}
              placeholder="src-extrahop-webhook"
              style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8125rem' }}
            />
          </label>
          <button
            type="button"
            className="vg-btn vg-btn-primary"
            disabled={generating}
            onClick={generateWebhook}
            style={{ minHeight: '34px' }}
          >
            {generating ? 'Generating…' : hookResult ? 'Rotate HTTPS Webhook Token' : 'Generate HTTPS Webhook URL'}
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
          <div className="vg-panel" style={{ padding: '10px 12px' }}>
            <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Host (HTTPS)</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
              <code style={{ fontSize: '0.8125rem', color: 'var(--tx0)' }}>{host}</code>
              <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '0.6875rem', padding: '0 8px' }} onClick={() => copySnippet('host', host)}>
                {copiedId === 'host' ? '✓' : 'Copy'}
              </button>
            </div>
          </div>
          <div className="vg-panel" style={{ padding: '10px 12px' }}>
            <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>Port</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
              <code style={{ fontSize: '0.8125rem', color: 'var(--tx0)' }}>{tlsPort}</code>
              <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '0.6875rem', padding: '0 8px' }} onClick={() => copySnippet('port', String(tlsPort))}>
                {copiedId === 'port' ? '✓' : 'Copy'}
              </button>
            </div>
          </div>
          <div className="vg-panel" style={{ padding: '10px 12px', gridColumn: 'span 2' }}>
            <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>URI Path (Paste into ExtraHop)</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
              <code style={{ fontSize: '0.75rem', color: hookResult ? 'var(--ac)' : 'var(--tx2)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {hookResult ? hookResult.hook_path : `/api/v1/ingest/hook/${sourceId.trim() || 'src-extrahop-webhook'}/<generate-token-first>`}
              </code>
              {hookResult && (
                <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '0.6875rem', padding: '0 8px', flexShrink: 0 }} onClick={() => copySnippet('uri', hookResult.hook_path)}>
                  {copiedId === 'uri' ? '✓ Copied' : 'Copy'}
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Outbound Real-Time CrowdStrike Event Streams */}
      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div>
            <h3 className="vg-section-title" style={{ fontSize: '0.9375rem' }}>Outbound Real-Time Event Streams (CrowdStrike Falcon Cloud)</h3>
            <p style={{ margin: '3px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>
              Private LAN safe: opens an outbound HTTPS stream to Falcon Event Streams v2 (requires API scope <code>Event streams: Read</code>). Zero inbound ports, detection-only filter.
            </p>
          </div>
          <button type="button" className="vg-btn" onClick={refreshAll} style={{ minHeight: '28px', fontSize: '0.75rem' }}>
            Refresh
          </button>
        </div>

        {streams.length === 0 ? (
          <EmptyState
            title="No CrowdStrike integration configured yet"
            description="Add a CrowdStrike Falcon API integration under Add Integration with client_id and client_secret to enable real-time outbound Event Streams."
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {streams.map((s) => (
              <div key={s.integration_id} className="vg-panel" style={{ padding: '12px 14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
                <div style={{ minWidth: '220px', flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: '0.875rem', color: 'var(--tx0)' }}>{s.name}</strong>
                    <span className={`vg-pill ${streamTone(s.status)}`}>{s.status}</span>
                    {!s.credentials_ready && <span className="vg-pill poor">missing OAuth2 creds</span>}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--tx2)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                    {s.base_url} · offset={s.last_offset} · events={s.events_received} · detections={s.detections_ingested} · last={s.last_event_at_wib}
                  </div>
                  {s.last_error && (
                    <div style={{ fontSize: '0.75rem', color: 'var(--poor)', marginTop: '4px' }}>{s.last_error}</div>
                  )}
                </div>
                <button
                  type="button"
                  className={`vg-btn${s.enabled ? '' : ' vg-btn-primary'}`}
                  disabled={togglingStream === s.integration_id || (!s.enabled && !s.credentials_ready)}
                  onClick={() => toggleStream(s.integration_id, !s.enabled)}
                  style={{ minHeight: '30px', fontSize: '0.75rem' }}
                >
                  {togglingStream === s.integration_id ? 'Updating…' : s.enabled ? 'Stop Stream' : 'Start Stream'}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Live Webhook Delivery Inspector */}
      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div>
            <h3 className="vg-section-title" style={{ fontSize: '0.9375rem' }}>Live Webhook Delivery Inspector</h3>
            <p style={{ margin: '3px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>
              Recent accepted, suppressed, and rejected webhook deliveries (including 401 auth errors &amp; raw JSON preview) for instant troubleshooting.
            </p>
          </div>
          <button type="button" className="vg-btn" onClick={refreshAll} style={{ minHeight: '28px', fontSize: '0.75rem' }}>
            Refresh
          </button>
        </div>

        {deliveries.length === 0 ? (
          <EmptyState
            title="No webhook deliveries recorded yet"
            description="Send a test POST to your HTTPS :7443 URI path or webhook endpoint; every hit and error appears here."
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {deliveries.map((d) => (
              <details key={d.id} className="vg-panel" style={{ padding: '8px 12px' }}>
                <summary style={{ cursor: 'pointer', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '0.8125rem' }}>
                  <span style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span className={`vg-pill ${outcomeTone(d.outcome, d.http_status)}`}>
                      {d.http_status} {d.outcome}
                    </span>
                    <code style={{ fontSize: '0.75rem', color: 'var(--tx0)' }}>{d.source_id}</code>
                    <span className="vg-pill">{d.auth_mode}</span>
                    <span className="vg-pill">{d.detected_format}</span>
                  </span>
                  <span style={{ fontSize: '0.75rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>
                    {d.remote_ip || 'local'} · {d.created_at_wib}
                  </span>
                </summary>
                <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {d.error_detail && (
                    <div style={{ fontSize: '0.75rem', color: d.http_status >= 400 ? 'var(--poor)' : 'var(--tx2)' }}>
                      Detail: {d.error_detail}
                    </div>
                  )}
                  {d.finding_id && (
                    <div style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--good)' }}>
                      Finding ID: {d.finding_id}
                    </div>
                  )}
                  <pre
                    style={{
                      margin: 0,
                      padding: '8px 10px',
                      borderRadius: 'var(--r-sm)',
                      background: 'var(--bg2)',
                      border: '1px solid var(--ln1)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.7rem',
                      color: 'var(--tx1)',
                      overflowX: 'auto'
                    }}
                  >
                    {JSON.stringify(d.payload_preview, null, 2)}
                  </pre>
                </div>
              </details>
            ))}
          </div>
        )}
      </section>

      {/* Configuration Recipes */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {recipes.map((r) => (
          <article key={r.id} className="vg-card" style={{ padding: '14px 16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <div>
                <h3 className="vg-section-title" style={{ fontSize: '0.875rem' }}>{r.title}</h3>
                <p style={{ margin: '3px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>{r.desc}</p>
              </div>
              <button
                type="button"
                className="vg-btn"
                aria-label={`Copy ${r.title} configuration snippet`}
                onClick={() => copySnippet(r.id, r.code)}
                style={{ minHeight: '28px', fontSize: '0.75rem' }}
              >
                {copiedId === r.id ? '✓ Copied' : 'Copy snippet'}
              </button>
            </div>
            <pre
              style={{
                margin: '10px 0 0',
                padding: '10px 12px',
                borderRadius: 'var(--r-sm)',
                background: 'var(--bg2)',
                border: '1px solid var(--ln1)',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.75rem',
                color: 'var(--tx1)',
                overflowX: 'auto'
              }}
            >
              {r.code}
            </pre>
          </article>
        ))}
      </div>
    </div>
  )
}
