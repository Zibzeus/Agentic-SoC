import { useCallback, useEffect, useState } from 'react'
import { apiFetch, formatError, McpSurfaceInfo } from '../api'
import { LoadingSkeleton, StatusBanner } from './UiStates'

export default function McpSurfaceTab() {
  const [info, setInfo] = useState<McpSurfaceInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<McpSurfaceInfo>('/api/v1/mcp/surface')
      .then(setInfo)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  if (loading && !info) {
    return <LoadingSkeleton label="Loading MCP server surface…" cards={2} rows={3} />
  }

  if (error) {
    return <StatusBanner tone="error" message={error} onRetry={load} />
  }

  if (!info) return null

  const host = typeof window !== 'undefined' ? window.location.hostname : '10.100.31.12'
  const httpsEndpoint = info.https_endpoint ?? `https://${host}:7443/mcp`
  const snippet = JSON.stringify(
    {
      mcpServers: {
        'agentic-soc': {
          url: httpsEndpoint,
          headers: { Authorization: 'Bearer <YOUR_AGENTIC_SOC_JWT>' }
        }
      }
    },
    null,
    2
  )

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(snippet)
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    } catch (err) {
      setError(`Copy failed: ${formatError(err)}`)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <section className="vg-card" style={{ padding: '18px 20px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
          <h2 className="vg-section-title">Agentic-Soc Inbound MCP Server</h2>
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            <span className="vg-pill good">● Active</span>
            <span className="vg-pill">HTTPS :7443 · Zero-STDIO</span>
            <span className="vg-pill">JSON-RPC 2.0</span>
            <span className="vg-pill teal">RBAC + RLS Enforced</span>
          </div>
        </div>
        <p style={{ margin: '6px 0 12px', fontSize: '0.8125rem', color: 'var(--tx2)' }}>
          Connect Claude Code, Cursor, or Antigravity directly to your SOC findings, cases, 4-Eyes approvals, verdict memory, and SHA-256 ledger verification.
        </p>

        <dl style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: '8px 12px', fontSize: '0.8125rem', margin: '0 0 14px' }}>
          <dt style={{ color: 'var(--tx3)' }}>HTTPS Endpoint</dt>
          <dd style={{ margin: 0 }}><code style={{ color: 'var(--good)' }}>{httpsEndpoint}</code></dd>
          <dt style={{ color: 'var(--tx3)' }}>HTTP Endpoint</dt>
          <dd style={{ margin: 0 }}><code style={{ color: 'var(--ac)' }}>{info.endpoint}</code></dd>
          <dt style={{ color: 'var(--tx3)' }}>Auth Model</dt>
          <dd style={{ margin: 0, color: 'var(--tx1)' }}>{info.auth}</dd>
          <dt style={{ color: 'var(--tx3)' }}>Mutating Tools</dt>
          <dd style={{ margin: 0, color: 'var(--fair)' }}>{info.mutating_tools.join(', ')} (blocked for readonly)</dd>
        </dl>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--tx2)' }}>Client config snippet (Claude / Cursor / Antigravity)</span>
          <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '0.75rem' }} onClick={copy}>
            {copied ? 'Copied!' : 'Copy JSON'}
          </button>
        </div>
        <pre style={{ margin: 0, padding: '12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--ln1)', background: 'var(--bg0)', color: 'var(--tx0)', fontSize: '0.75rem', overflowX: 'auto' }}>
          {snippet}
        </pre>
      </section>

      <div tabIndex={0} role="region" aria-labelledby="frozen-tools-caption" className="table-wrapper">
        <table className="soc-table">
          <caption id="frozen-tools-caption">Frozen /mcp tools ({info.tools.length}) — contract pinned in tools/mcp/frozen_tools.snapshot.json</caption>
          <thead>
            <tr>
              <th scope="col">Tool</th>
              <th scope="col">Access</th>
              <th scope="col">Description</th>
            </tr>
          </thead>
          <tbody>
            {info.tools.map((t) => {
              const mutating = info.mutating_tools.includes(t.name)
              return (
                <tr key={t.name}>
                  <th scope="row" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--ac)' }}>{t.name}</th>
                  <td data-label="Access">
                    <span className={`vg-pill ${mutating ? 'fair' : 'good'}`}>
                      {mutating ? 'Write / Propose' : 'Read-only'}
                    </span>
                  </td>
                  <td data-label="Description" style={{ fontSize: '0.8125rem', color: 'var(--tx1)' }}>{t.description}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
