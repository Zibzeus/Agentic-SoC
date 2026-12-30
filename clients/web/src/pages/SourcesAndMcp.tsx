import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  apiFetch,
  formatError,
  IntegrationItem,
  IntegrationTestResult,
  McpCallResult,
  McpDiscoverResult,
  PullAlertsResult,
  SecretsRotateResult
} from '../api'

const PULL_ADAPTER_IDS = new Set([
  'crowdstrike-api',
  'extrahop',
  'wazuh',
  'elastic-siem',
  'opensearch',
  'splunk-selfhosted',
  'graylog',
  'azure-sentinel',
  'generic-siem'
])
import ConfirmDialog from '../components/ConfirmDialog'
import CustomMcpBuilder from '../components/CustomMcpBuilder'
import { Icon } from '../components/Icons'
import IntegrationWizard from '../components/IntegrationWizard'
import McpSurfaceTab from '../components/McpSurfaceTab'
import PassiveDatafeedTab from '../components/PassiveDatafeedTab'
import WebhookIngestTester from '../components/WebhookIngestTester'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'
import {
  CATALOG_CATEGORIES,
  findCatalogItem,
  INTEGRATION_CATALOG,
  IntegrationMetadata
} from '../config/integrationCatalog'

type IntTab = 'connected' | 'datafeed' | 'add' | 'webhook' | 'custom' | 'surface'

export default function SourcesAndMcp({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [tab, setTab] = useState<IntTab>('connected')
  const [items, setItems] = useState<IntegrationItem[]>([])
  const [loading, setLoading] = useState(true)
  const [category, setCategory] = useState('All')
  const [search, setSearch] = useState('')
  const [wizardMeta, setWizardMeta] = useState<IntegrationMetadata | null>(null)
  const [wizardExisting, setWizardExisting] = useState<IntegrationItem | null>(null)
  const [removing, setRemoving] = useState<IntegrationItem | null>(null)
  const [inspecting, setInspecting] = useState<IntegrationItem | null>(null)
  const [discovered, setDiscovered] = useState<McpDiscoverResult | null>(null)
  const [selectedTool, setSelectedTool] = useState('')
  const [toolArgsJson, setToolArgsJson] = useState('{}')
  const [toolCallOut, setToolCallOut] = useState<McpCallResult | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const reload = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<IntegrationItem[]>('/api/v1/integrations')
      .then(setItems)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reload()
  }, [reload])

  const notify = (text: string) => {
    setMsg(text)
    setError('')
    onNotify?.(text)
  }

  const connectedIds = useMemo(() => new Set(items.flatMap((i) => [i.id, i.base_id || ''])), [items])

  const stats = useMemo(() => {
    const healthy = items.filter((i) => i.enabled && i.health_state === 'healthy').length
    const attention = items.filter((i) => i.enabled && (i.health_state === 'unhealthy' || i.health_state === 'failing_once')).length
    const off = items.filter((i) => !i.enabled).length
    const unconfirmed = items.filter((i) => i.enabled && i.health_state === 'no_attempt_yet').length
    const available = INTEGRATION_CATALOG.filter((c) => !connectedIds.has(c.id)).length
    return { connected: items.length, healthy, attention, off, unconfirmed, available }
  }, [items, connectedIds])

  const catalogShown = useMemo(() => {
    const q = search.trim().toLowerCase()
    return INTEGRATION_CATALOG.filter((c) => {
      const catOk = category === 'All' || c.category === category
      const qOk = !q || `${c.name} ${c.category} ${c.description}`.toLowerCase().includes(q)
      return catOk && qOk
    })
  }, [category, search])

  const toggleEnabled = async (item: IntegrationItem) => {
    setBusy(item.id)
    setError('')
    try {
      await apiFetch(`/api/v1/integrations/${item.id}/enabled`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !item.enabled })
      })
      notify(`${item.name} ${!item.enabled ? 'enabled' : 'disabled'}.`)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const testItem = async (item: IntegrationItem) => {
    setBusy(item.id)
    setError('')
    try {
      const res = await apiFetch<IntegrationTestResult>(`/api/v1/integrations/${item.id}/test`, { method: 'POST' })
      notify(`${item.name}: ${res.success ? '✓' : '✗'} ${res.message}`)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const pullAlerts = async (item: IntegrationItem) => {
    setBusy(item.id)
    setError('')
    try {
      const res = await apiFetch<PullAlertsResult>(`/api/v1/integrations/${item.id}/pull`, {
        method: 'POST',
        body: JSON.stringify({ limit: 50 })
      })
      notify(`${item.name}: pulled ${res.fetched} alert(s), +${res.ingested} new, ${res.skipped} duplicate(s), ${res.cases_created} auto-case(s).`)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const removeItem = async (item: IntegrationItem) => {
    setBusy(item.id)
    setError('')
    try {
      await apiFetch(`/api/v1/integrations/${item.id}`, { method: 'DELETE' })
      notify(`Removed integration '${item.name}' and its stored secrets.`)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const openEdit = (item: IntegrationItem) => {
    const fallback: IntegrationMetadata = {
      id: item.id,
      name: item.name,
      category: item.category,
      transport: item.transport,
      description: `Custom ${item.transport} integration.`,
      fields:
        item.transport === 'stdio'
          ? [{ name: 'command', label: 'Command', type: 'text', required: true }]
          : [
              { name: 'url', label: 'Endpoint URL', type: 'url', required: true },
              { name: 'api_token', label: 'Bearer Token', type: 'password' }
            ]
    }
    setWizardMeta(findCatalogItem(item.id, item.base_id) || fallback)
    setWizardExisting(item)
  }

  const discoverTools = async (item: IntegrationItem) => {
    setBusy(item.id)
    setError('')
    setInspecting(item)
    setDiscovered(null)
    setToolCallOut(null)
    try {
      const res = await apiFetch<McpDiscoverResult>(`/api/v1/integrations/${item.id}/discover`, { method: 'POST' })
      setDiscovered(res)
      setSelectedTool(res.tools[0]?.name || '')
      notify(`Discovered ${res.tools.length} tool(s) from '${item.name}'.`)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const runToolCall = async () => {
    if (!inspecting || !selectedTool) return
    setBusy(inspecting.id)
    setError('')
    setToolCallOut(null)
    try {
      const parsedArgs = toolArgsJson.trim() ? JSON.parse(toolArgsJson) : {}
      const res = await apiFetch<McpCallResult>(`/api/v1/integrations/${inspecting.id}/call`, {
        method: 'POST',
        body: JSON.stringify({ tool: selectedTool, arguments: parsedArgs })
      })
      setToolCallOut(res)
      notify(`Executed tool '${selectedTool}' on '${inspecting.name}'.`)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const rotateSecrets = async () => {
    setBusy('rotate')
    setError('')
    try {
      const res = await apiFetch<SecretsRotateResult>('/api/v1/admin/secrets/rotate', { method: 'POST' })
      notify(
        `Rotated secrets to key '${res.active_key_id}' (${res.rotated_integration_fields} integration field(s), ${res.rotated_ai_provider_keys} AI key(s)).`
      )
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(null)
    }
  }

  const tabs: Array<[IntTab, string, number | null]> = [
    ['connected', 'Connected', stats.connected],
    ['datafeed', 'Passive Datafeed', null],
    ['add', 'Add integration', INTEGRATION_CATALOG.length],
    ['webhook', 'Webhook Ingest', null],
    ['custom', 'Custom MCP', null],
    ['surface', 'Agentic-Soc MCP Server', null]
  ]

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '12px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h1 className="vg-page-title">Integrations &amp; MCP Hub</h1>
            <span className="vg-pill">Vigil SOC · Apache-2.0</span>
          </div>
          <p className="vg-page-sub">
            Tools Agentic-Soc reads from and acts through. Secrets are separated from config and never returned in API responses.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" className="vg-btn" disabled={busy === 'rotate'} onClick={rotateSecrets}>
            <Icon name="lock" size={14} /> Rotate Keys
          </button>
          <button type="button" className="vg-btn" onClick={() => setTab('custom')}>
            <Icon name="sparkle" size={14} /> Build custom MCP
          </button>
          <button type="button" className="vg-btn vg-btn-primary" onClick={() => setTab('add')}>
            + Add integration
          </button>
        </div>
      </div>

      <div className="vg-stat-strip" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))' }}>
        {[
          ['Connected', stats.connected, 'var(--tx0)'],
          ['Healthy', stats.healthy, 'var(--good)'],
          ['Need attention', stats.attention, stats.attention ? 'var(--fair)' : 'var(--tx0)'],
          ['Switched off', stats.off, 'var(--tx2)'],
          ['Not confirmed', stats.unconfirmed, 'var(--tx2)'],
          ['Available', stats.available, 'var(--tx0)']
        ].map(([label, val, color]) => (
          <div key={String(label)} className="vg-stat-cell" style={{ padding: '12px 14px' }}>
            <div className="vg-stat-label">{label}</div>
            <div className="vg-stat-value" style={{ fontSize: '1.375rem', color: String(color) }}>{val}</div>
          </div>
        ))}
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={reload} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      <div role="tablist" aria-label="Integrations views" style={{ display: 'flex', gap: '4px', borderBottom: '1px solid var(--ln1)', overflowX: 'auto' }}>
        {tabs.map(([k, label, count]) => {
          const active = tab === k
          return (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(k)}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '9px 14px',
                background: 'transparent',
                border: 'none',
                borderBottom: `2px solid ${active ? 'var(--ac)' : 'transparent'}`,
                color: active ? 'var(--tx0)' : 'var(--tx2)',
                fontWeight: active ? 600 : 500,
                fontSize: '0.8125rem',
                cursor: 'pointer',
                whiteSpace: 'nowrap'
              }}
            >
              {label}
              {count !== null && <span className="vg-pill" style={{ padding: '0 6px' }}>{count}</span>}
            </button>
          )
        })}
      </div>

      {tab === 'datafeed' && <PassiveDatafeedTab onNotify={notify} />}

      {tab === 'connected' && (
        loading && items.length === 0 ? (
          <LoadingSkeleton label="Loading connected integrations…" cards={2} rows={2} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No integrations connected yet"
            description="Connect any Generic SIEM / Webhook (OCSF, ECS, Wazuh, Splunk), Elastic, Defender, or import an mcpServers JSON file."
            actionLabel={`Browse ${INTEGRATION_CATALOG.length} Integrations`}
            onAction={() => setTab('add')}
          />
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="connected-int-caption" className="table-wrapper">
            <table className="soc-table">
              <caption id="connected-int-caption">Connected integrations &amp; MCP servers</caption>
              <thead>
                <tr>
                  <th scope="col">Integration</th>
                  <th scope="col">Category</th>
                  <th scope="col">Transport</th>
                  <th scope="col">Health</th>
                  <th scope="col">Last Verified</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const meta = findCatalogItem(item.id, item.base_id)
                  const tone = item.health_state === 'healthy' ? 'good' : item.health_state === 'switched_off' || item.health_state === 'no_attempt_yet' ? '' : 'poor'
                  return (
                    <tr key={item.id}>
                      <th scope="row">
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <div style={{ width: '28px', height: '28px', borderRadius: '7px', background: 'var(--bg2)', border: '1px solid var(--ln1)', display: 'grid', placeItems: 'center', flexShrink: 0 }}>
                            {meta?.logo ? <img src={meta.logo} alt="" style={{ width: '18px', height: '18px', objectFit: 'contain' }} /> : <Icon name="sources" size={14} />}
                          </div>
                          <div>
                            <div style={{ fontWeight: 600, color: 'var(--tx0)' }}>{item.name}</div>
                            <div style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>{item.id}</div>
                          </div>
                        </div>
                      </th>
                      <td data-label="Category" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{item.category}</td>
                      <td data-label="Transport"><span className="vg-pill" style={{ fontFamily: 'var(--font-mono)' }}>{item.transport}</span></td>
                      <td data-label="Health"><span className={`vg-pill ${tone}`}>{item.health_state}</span></td>
                      <td data-label="Last Verified" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{item.last_test_wib}</td>
                      <td data-label="Actions">
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id} onClick={() => openEdit(item)}>Configure</button>
                          <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id} onClick={() => testItem(item)}>Test</button>
                          {PULL_ADAPTER_IDS.has((item.base_id || item.id).toLowerCase()) && (
                            <button type="button" className="vg-btn vg-btn-primary" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id || !item.enabled} onClick={() => pullAlerts(item)}>Pull Alerts</button>
                          )}
                          <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id || !item.enabled} onClick={() => discoverTools(item)}>Tools</button>
                          <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id} onClick={() => toggleEnabled(item)}>
                            {item.enabled ? 'Disable' : 'Enable'}
                          </button>
                          <button type="button" className="vg-btn vg-btn-danger" style={{ minHeight: '28px', fontSize: '0.75rem' }} disabled={busy === item.id} onClick={() => setRemoving(item)}>
                            Remove
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )
      )}

      {tab === 'connected' && inspecting && (
        <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h2 className="vg-section-title">MCP Tool Inspector — {inspecting.name}</h2>
            <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '0.75rem' }} onClick={() => setInspecting(null)}>
              Close
            </button>
          </div>
          {!discovered ? (
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>
              {busy === inspecting.id ? 'Discovering MCP tools…' : 'No tools discovered yet.'}
            </p>
          ) : discovered.tools.length === 0 ? (
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>Server returned 0 tools.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div className="grid gap-2 md:grid-cols-3">
                <select className="vg-select" aria-label="Select MCP tool" value={selectedTool} onChange={(e) => setSelectedTool(e.target.value)}>
                  {discovered.tools.map((t) => (
                    <option key={t.name} value={t.name}>{t.name}</option>
                  ))}
                </select>
                <input
                  type="text"
                  className="vg-input md:col-span-2 font-mono"
                  aria-label="Tool JSON arguments"
                  value={toolArgsJson}
                  onChange={(e) => setToolArgsJson(e.target.value)}
                  placeholder='{"query": "..."}'
                />
              </div>
              <button type="button" disabled={busy === inspecting.id || !selectedTool} className="vg-btn vg-btn-primary" style={{ alignSelf: 'flex-start' }} onClick={runToolCall}>
                Run Test Tool Call
              </button>
              {toolCallOut && (
                <pre style={{ margin: 0, padding: '12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--ln1)', background: 'var(--bg0)', color: 'var(--tx0)', fontSize: '0.75rem', overflowX: 'auto', maxHeight: '240px' }}>
                  {toolCallOut.wrapped}
                </pre>
              )}
            </div>
          )}
        </section>
      )}

      {tab === 'add' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
            <div role="group" aria-label="Filter by category" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
              {['All', ...CATALOG_CATEGORIES].map((cat) => {
                const active = category === cat
                return (
                  <button
                    key={cat}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setCategory(cat)}
                    className={`vg-pill${active ? ' ac' : ''}`}
                    style={{ cursor: 'pointer', padding: '4px 10px' }}
                  >
                    {cat}
                  </button>
                )
              })}
            </div>
            <div style={{ minWidth: '220px' }}>
              <label htmlFor="int-search" className="visually-hidden">Search integrations</label>
              <input id="int-search" type="search" className="vg-input" placeholder="Search integrations…" value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
          </div>

          {catalogShown.length === 0 ? (
            <EmptyState
              title="No matching integrations"
              description="Try clearing your search term or switching back to All categories."
              actionLabel="Reset Filters"
              onAction={() => { setCategory('All'); setSearch('') }}
            />
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '12px' }}>
              {catalogShown.map((c) => {
                const isConn = connectedIds.has(c.id)
                return (
                  <article key={c.id} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '10px' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
                        <div style={{ width: '32px', height: '32px', borderRadius: '8px', background: 'var(--bg2)', border: '1px solid var(--ln1)', display: 'grid', placeItems: 'center', flexShrink: 0 }}>
                          {c.logo ? <img src={c.logo} alt="" style={{ width: '20px', height: '20px', objectFit: 'contain' }} /> : <Icon name="shield" size={16} />}
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <h2 style={{ margin: 0, fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {c.name}
                          </h2>
                          <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>{c.category}</div>
                        </div>
                        <span className={`vg-pill ${isConn ? 'good' : ''}`}>
                          {isConn ? 'Connected' : 'Available'}
                        </span>
                      </div>
                      <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)', lineHeight: 1.45 }}>
                        {c.description}
                      </p>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                      <span style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                        {c.transport} {c.license ? `· ${c.license}` : ''}
                      </span>
                      <button
                        type="button"
                        className={isConn ? 'vg-btn' : 'vg-btn vg-btn-primary'}
                        style={{ minHeight: '28px', fontSize: '0.75rem' }}
                        onClick={() => {
                          setWizardMeta(c)
                          setWizardExisting(items.find((i) => i.id === c.id) || null)
                        }}
                      >
                        {isConn ? 'Configure' : 'Connect'}
                      </button>
                    </div>
                  </article>
                )
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'webhook' && <WebhookIngestTester onNotify={notify} />}

      {tab === 'custom' && (
        <CustomMcpBuilder
          onCreated={(text) => {
            notify(text)
            reload()
            setTab('connected')
          }}
        />
      )}

      {tab === 'surface' && <McpSurfaceTab />}

      <IntegrationWizard
        meta={wizardMeta}
        existing={wizardExisting}
        onClose={() => { setWizardMeta(null); setWizardExisting(null) }}
        onSaved={(text) => {
          notify(text)
          reload()
        }}
      />

      <ConfirmDialog
        open={removing !== null}
        title={`Remove ${removing?.name ?? 'integration'}?`}
        message="This permanently deletes its configuration and stored credentials from this tenant, and records the deletion in the SHA-256 ledger."
        confirmLabel="Remove"
        destructive
        onCancel={() => setRemoving(null)}
        onConfirm={() => {
          if (removing) void removeItem(removing)
          setRemoving(null)
        }}
      />
    </div>
  )
}
