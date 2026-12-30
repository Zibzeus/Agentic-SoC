import { useEffect, useState } from 'react'
import { apiFetch, DatafeedStatus, formatError } from '../api'
import { LoadingSkeleton, StatusBanner } from './UiStates'

export default function PassiveDatafeedTab({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [status, setStatus] = useState<DatafeedStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copiedId, setCopiedId] = useState('')

  useEffect(() => {
    setLoading(true)
    apiFetch<DatafeedStatus>('/api/v1/datafeed/status')
      .then(setStatus)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  const host = typeof window !== 'undefined' ? window.location.hostname : '10.100.31.12'
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://10.100.31.12:7100'
  const port = status?.syslog_port ?? 5514

  const copySnippet = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(id)
      onNotify?.('Copied snippet to clipboard.')
      setTimeout(() => setCopiedId((prev) => (prev === id ? '' : prev)), 1800)
    } catch {
      onNotify?.('Clipboard permission denied; copy manually from the code block.')
    }
  }

  const recipes = [
    {
      id: 'generic-cef',
      title: 'Generic Syslog / CEF / LEEF (Recommended — Zero Polling)',
      desc: `Send detection-only events via UDP or TCP to ${host}:${port}. Agentic-Soc drops noise below '${status?.passive_min_ingest_severity ?? 'low'}' and deduplicates within ${status?.passive_dedup_window_minutes ?? 15}m.`,
      code: `# Quick live test from any allowlisted host\nlogger -n ${host} -P ${port} -d "CEF:0|Vendor|EDR|1.0|1001|Suspicious PowerShell|8|dhost=WS-01 src=10.10.1.25 duser=alice msg=T1059.001 encoded"`
    },
    {
      id: 'generic-webhook',
      title: 'Generic HTTPS / JSON Webhook (Vendor-Agnostic)',
      desc: 'POST any OCSF, ECS, Wazuh, Splunk, CrowdStrike, ExtraHop, or Generic JSON detection with HMAC-SHA256 signature.',
      code: `POST ${origin}/api/v1/ingest/webhook/src-syslog-lan\nHeaders:\n  Content-Type: application/json\n  X-Webhook-Timestamp: <unix_epoch>\n  X-Webhook-Signature: sha256=<hmac_sha256_hex>`
    },
    {
      id: 'extrahop',
      title: 'ExtraHop Reveal(x) NDR (Passive CEF → Active API Crawl)',
      desc: 'Forward ExtraHop Detections via Syslog/CEF to port 5514, then add ExtraHop API Key in Add Integration for Stage-1 device & detection crawling.',
      code: `ExtraHop Admin → System Settings → Notifications → Syslog\nHost: ${host}\nPort: ${port} (UDP or TCP)\nFormat: CEF (Detections only, risk score ≥ 60 recommended)`
    },
    {
      id: 'crowdstrike',
      title: 'CrowdStrike Falcon (Workflow Webhook / SIEM Connector)',
      desc: 'Push Falcon detections via Fusion Workflow Webhook or Falcon SIEM Connector to :5514, then add CrowdStrike API (OAuth2) for active host context & 4-Eyes containment.',
      code: `CrowdStrike Falcon → Fusion Workflows → Trigger: Alert/Detection (High/Critical)\nAction: Webhook POST ${origin}/api/v1/ingest/webhook/<source_id>\nOr Falcon SIEM Connector → syslog_host=${host}, syslog_port=${port}, output_format=cef`
    },
    {
      id: 'wazuh',
      title: 'Wazuh Manager (Active Alert Forwarding)',
      desc: 'Forward high-severity Wazuh alerts (level ≥ 8) via syslog or integration webhook instead of polling the indexer.',
      code: `<!-- ossec.conf -->\n<syslog_output>\n  <server>${host}</server>\n  <port>${port}</port>\n  <level>8</level>\n  <format>json</format>\n</syslog_output>`
    }
  ]

  if (loading && !status) return <LoadingSkeleton label="Loading passive datafeed posture…" cards={2} rows={3} />
  if (error) return <StatusBanner tone="error" message={error} />

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <h2 className="vg-section-title">Passive Detection Trigger → Active 3-Stage Evidence Crawl</h2>
            <p style={{ margin: '4px 0 0', fontSize: '0.8125rem', color: 'var(--tx2)' }}>
              Zero periodic polling required. Wait passively for detections on Syslog/Webhook, filter noise at the Smart Gate, then actively crawl only matching entities via API &amp; read-only MCP.
            </p>
          </div>
          <span className={`vg-pill ${status?.syslog_enabled ? 'good' : 'fair'}`}>
            {status?.syslog_enabled ? `● Listener :${port} READY` : '▲ Listener OFF'}
          </span>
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
