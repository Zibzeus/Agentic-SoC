import { useEffect, useMemo, useState } from 'react'
import { apiFetch, IntegrationItem, IntegrationTestResult } from '../api'
import ConfirmDialog from '../components/ConfirmDialog'
import CustomMcpBuilder from '../components/CustomMcpBuilder'
import { Icon } from '../components/Icons'
import IntegrationWizard from '../components/IntegrationWizard'
import McpSurfaceTab from '../components/McpSurfaceTab'
import {
  CATALOG_CATEGORIES,
  findCatalogItem,
  INTEGRATION_CATALOG,
  IntegrationMetadata
} from '../config/integrationCatalog'

type IntTab = 'connected' | 'add' | 'custom' | 'surface'

export default function SourcesAndMcp({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [tab, setTab] = useState<IntTab>('connected')
  const [items, setItems] = useState<IntegrationItem[]>([])
  const [category, setCategory] = useState('All')
  const [search, setSearch] = useState('')
  const [wizardMeta, setWizardMeta] = useState<IntegrationMetadata | null>(null)
  const [wizardExisting, setWizardExisting] = useState<IntegrationItem | null>(null)
  const [removing, setRemoving] = useState<IntegrationItem | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const reload = () =>
    apiFetch<IntegrationItem[]>('/api/v1/integrations')
      .then(setItems)
      .catch((e) => setError(String(e)))

  useEffect(() => {
    reload()
  }, [])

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
      setError(String(err))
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
      setError(String(err))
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
      setError(String(err))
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

  const tabs: Array<[IntTab, string, number | null]> = [
    ['connected', 'Connected', stats.connected],
    ['add', 'Add integration', INTEGRATION_CATALOG.length],
    ['custom', 'Custom MCP', null],
    ['surface', 'Agentic-Soc MCP Server', null]
  ]

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Vigil 1:1 Header */}
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '12px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
              Integrations &amp; MCP Hub
            </h1>
            <span className="vg-pill ac" style={{ fontSize: '10px' }}>Adopted from Vigil SOC · Apache-2.0</span>
          </div>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
            Tools Agentic-Soc reads from and acts through. Secrets are separated from config and never returned in API responses.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" className="vg-btn" onClick={() => setTab('custom')}>
            <Icon name="sparkle" size={14} /> Build custom MCP
          </button>
          <button type="button" className="vg-btn vg-btn-primary" onClick={() => setTab('add')}>
            + Add integration
          </button>
        </div>
      </div>

      {/* Vigil 1:1 6 KPI Tiles */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(135px, 1fr))', gap: '10px' }}>
        {[
          ['Connected', stats.connected, 'var(--tx0)'],
          ['Healthy', stats.healthy, 'var(--good)'],
          ['Need attention', stats.attention, stats.attention ? 'var(--fair)' : 'var(--tx0)'],
          ['Switched off', stats.off, 'var(--tx2)'],
          ['Not confirmed', stats.unconfirmed, 'var(--ac)'],
          ['Available to add', stats.available, 'var(--tx0)']
        ].map(([label, val, color]) => (
          <div key={String(label)} className="vg-card" style={{ padding: '12px 14px' }}>
            <div style={{ fontSize: '10.5px', fontWeight: 600, color: 'var(--tx2)' }}>{label}</div>
            <div style={{ marginTop: '4px', fontSize: '22px', fontWeight: 700, fontFamily: 'var(--font-mono)', color: String(color) }}>{val}</div>
          </div>
        ))}
      </div>

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}
      {msg && (
        <div role="status" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--good-ln)', background: 'var(--good-bg)', color: 'var(--good)', fontSize: '12.5px' }}>
          {msg}
        </div>
      )}

      {/* Tabs */}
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
                fontSize: '13px',
                cursor: 'pointer',
                whiteSpace: 'nowrap'
              }}
            >
              {label}
              {count !== null && <span className="vg-pill" style={{ padding: '0 6px', fontSize: '10px' }}>{count}</span>}
            </button>
          )
        })}
      </div>

      {/* Tab 1: Connected */}
      {tab === 'connected' && (
        items.length === 0 ? (
          <div className="vg-card" style={{ padding: '40px', textAlign: 'center' }}>
            <p style={{ margin: '0 0 12px', color: 'var(--tx2)' }}>No integrations connected yet. Connect RastroSOC, Splunk, Defender, Elastic, or import an MCP JSON file.</p>
            <button type="button" className="vg-btn vg-btn-primary" onClick={() => setTab('add')}>
              Browse {INTEGRATION_CATALOG.length} Integrations
            </button>
          </div>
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
                  const tone = item.health_state === 'healthy' ? 'good' : item.health_state === 'switched_off' ? '' : item.health_state === 'no_attempt_yet' ? 'ac' : 'poor'
                  return (
                    <tr key={item.id}>
                      <th scope="row">
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <div style={{ width: '28px', height: '28px', borderRadius: '7px', background: 'var(--bg2)', border: '1px solid var(--ln1)', display: 'grid', placeItems: 'center', flexShrink: 0 }}>
                            {meta?.logo ? <img src={meta.logo} alt="" style={{ width: '18px', height: '18px', objectFit: 'contain' }} /> : <Icon name="sources" size={14} />}
                          </div>
                          <div>
                            <div style={{ fontWeight: 600, color: 'var(--tx0)' }}>{item.name}</div>
                            <div style={{ fontSize: '10.5px', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>{item.id}</div>
                          </div>
                        </div>
                      </th>
                      <td data-label="Category" style={{ fontSize: '12px', color: 'var(--tx2)' }}>{item.category}</td>
                      <td data-label="Transport"><span className="vg-pill" style={{ fontFamily: 'var(--font-mono)', fontSize: '10px' }}>{item.transport}</span></td>
                      <td data-label="Health"><span className={`vg-pill ${tone}`}>{item.health_state}</span></td>
                      <td data-label="Last Verified" className="font-mono" style={{ fontSize: '11px', color: 'var(--tx2)' }}>{item.last_test_wib}</td>
                      <td data-label="Actions">
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '11px' }} disabled={busy === item.id} onClick={() => openEdit(item)}>Configure</button>
                          <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '11px' }} disabled={busy === item.id} onClick={() => testItem(item)}>Test</button>
                          <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '11px' }} disabled={busy === item.id} onClick={() => toggleEnabled(item)}>
                            {item.enabled ? 'Disable' : 'Enable'}
                          </button>
                          <button type="button" className="vg-btn vg-btn-danger" style={{ minHeight: '26px', fontSize: '11px' }} disabled={busy === item.id} onClick={() => setRemoving(item)}>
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

      {/* Tab 2: Add integration (Vigil 1:1 Catalog Card Grid) */}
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
                        <h2 style={{ margin: 0, fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {c.name}
                        </h2>
                        <div style={{ fontSize: '10.5px', color: 'var(--tx3)' }}>{c.category}</div>
                      </div>
                      <span className={`vg-pill ${isConn ? 'good' : ''}`} style={{ fontSize: '10px' }}>
                        {isConn ? 'Connected' : 'Available'}
                      </span>
                    </div>
                    <p style={{ margin: 0, fontSize: '12px', color: 'var(--tx2)', lineHeight: 1.45 }}>
                      {c.description}
                    </p>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '10px', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                      {c.transport} {c.license ? `· ${c.license}` : ''}
                    </span>
                    <button
                      type="button"
                      className={isConn ? 'vg-btn' : 'vg-btn vg-btn-primary'}
                      style={{ minHeight: '28px', fontSize: '11.5px' }}
                      onClick={() => {
                        setWizardMeta(c)
                        setWizardExisting(items.find((i) => i.id === c.id) || null)
                      }}
                    >
                      {isConn ? 'Configure / Add another' : 'Connect'}
                    </button>
                  </div>
                </article>
              )
            })}
          </div>
        </div>
      )}

      {/* Tab 3: Custom MCP Builder & Import JSON */}
      {tab === 'custom' && (
        <CustomMcpBuilder
          onCreated={(text) => {
            notify(text)
            reload()
            setTab('connected')
          }}
        />
      )}

      {/* Tab 4: Inbound MCP Server Surface */}
      {tab === 'surface' && <McpSurfaceTab />}

      {/* Slide-Over Setup Wizard (Vigil 1:1) */}
      <IntegrationWizard
        meta={wizardMeta}
        existing={wizardExisting}
        onClose={() => { setWizardMeta(null); setWizardExisting(null) }}
        onSaved={(text) => {
          notify(text)
          reload()
        }}
      />

      {/* Native Confirm Remove Dialog */}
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
