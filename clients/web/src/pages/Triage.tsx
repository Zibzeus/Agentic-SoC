import { useCallback, useEffect, useMemo, useState } from 'react'
import { apiFetch, DeviceTriageRow, EvidenceCrawlItem, Finding, formatError } from '../api'
import type { Tab } from '../App'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const KILL_CHAIN_STAGES = [
  { key: 'recon', label: 'Recon' },
  { key: 'initial_access', label: 'Initial' },
  { key: 'execution', label: 'Exec' },
  { key: 'persistence_privesc', label: 'Persist' },
  { key: 'defense_evasion_cred', label: 'Cred/Evade' },
  { key: 'lateral_movement', label: 'Lateral' },
  { key: 'exfil_impact', label: 'Exfil' }
]

const BUCKETS = ['all', 'recommended', 'needs_look', 'investigating', 'watching', 'not_a_concern'] as const

function sevPill(sev: string): string {
  const s = sev.toLowerCase()
  if (s.startsWith('crit')) return 'poor'
  if (s.startsWith('high') || s.startsWith('med')) return 'fair'
  return ''
}

export default function Triage({
  onNotify,
  onNavigate,
  refreshKey = 0
}: {
  onNotify?: (msg: string) => void
  onNavigate?: (tab: Tab) => void
  refreshKey?: number
}) {
  const [mode, setMode] = useState<'devices' | 'queue'>('devices')
  const [bucket, setBucket] = useState<(typeof BUCKETS)[number]>('all')
  const [devices, setDevices] = useState<DeviceTriageRow[]>([])
  const [queue, setQueue] = useState<Finding[]>([])
  const [crawls, setCrawls] = useState<Record<string, EvidenceCrawlItem>>({})
  const [crawlingId, setCrawlingId] = useState('')
  const [loading, setLoading] = useState(true)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const reload = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<DeviceTriageRow[]>('/api/v1/triage/devices'),
      apiFetch<Finding[]>('/api/v1/triage/queue')
    ])
      .then(([d, q]) => {
        setDevices(d)
        setQueue(q)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reload()
  }, [reload, refreshKey])

  const visibleDevices = useMemo(() => {
    if (bucket === 'all') return devices
    return devices.filter((d) => d.bucket === bucket)
  }, [devices, bucket])

  const act = async (entityKey: string, action: 'investigate' | 'watch' | 'snooze' | 'dismiss') => {
    setError('')
    try {
      const res = await apiFetch<{ case_id?: string; bucket: string }>('/api/v1/triage/actions', {
        method: 'POST',
        body: JSON.stringify({ entity_key: entityKey, action, days: 30 })
      })
      const note = res.case_id
        ? `Escalated ${entityKey} -> created case ${res.case_id}`
        : `Updated ${entityKey} -> bucket '${res.bucket}'`
      setMessage(note)
      onNotify?.(note)
      reload()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const crawlFinding = async (findingId: string) => {
    setError('')
    setCrawlingId(findingId)
    try {
      const res = await apiFetch<EvidenceCrawlItem>(`/api/v1/findings/${findingId}/crawl`, {
        method: 'POST',
        body: JSON.stringify({ trigger_mode: 'manual' })
      })
      setCrawls((prev) => ({ ...prev, [findingId]: res }))
      const note = `Crawled ${findingId}: ${res.evidence_count} evidence hit(s), ${res.mcp_calls} MCP call(s) (${res.duration_ms} ms).`
      setMessage(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setCrawlingId('')
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Human-First Triage</h1>
          <p className="vg-page-sub">
            Grouped by device with 7-stage Kill Chain progression. Investigations open only on human escalation.
          </p>
        </div>

        <div role="group" aria-label="Triage view mode" style={{ display: 'flex', gap: '4px', padding: '3px', borderRadius: 'var(--r-sm)', background: 'var(--bg1)', border: '1px solid var(--ln1)' }}>
          <button
            type="button"
            aria-pressed={mode === 'devices'}
            className={`vg-btn${mode === 'devices' ? ' vg-btn-primary' : ''}`}
            style={{ minHeight: '28px', border: 'none' }}
            onClick={() => setMode('devices')}
          >
            Grouped by Device
          </button>
          <button
            type="button"
            aria-pressed={mode === 'queue'}
            className={`vg-btn${mode === 'queue' ? ' vg-btn-primary' : ''}`}
            style={{ minHeight: '28px', border: 'none' }}
            onClick={() => setMode('queue')}
          >
            Findings Queue
          </button>
        </div>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={reload} />}
      {message && <StatusBanner tone="success" message={message} />}

      {loading && devices.length === 0 && queue.length === 0 ? (
        <LoadingSkeleton label="Loading triage queue…" cards={2} rows={3} />
      ) : mode === 'devices' ? (
        <>
          <div role="group" aria-label="Filter devices by bucket" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            {BUCKETS.map((b) => {
              const count = b === 'all' ? devices.length : devices.filter((d) => d.bucket === b).length
              const active = bucket === b
              return (
                <button
                  key={b}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setBucket(b)}
                  className={`vg-pill${active ? ' ac' : ''}`}
                  style={{ cursor: 'pointer', padding: '4px 10px', textTransform: 'capitalize' }}
                >
                  {b.replace(/_/g, ' ')} <span style={{ fontFamily: 'var(--font-mono)' }}>{count}</span>
                </button>
              )
            })}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {visibleDevices.length === 0 ? (
              <EmptyState
                title="No devices in this bucket"
                description={
                  bucket === 'all'
                    ? 'Waiting for passive detections on Syslog :5514 or Webhook — High & Critical alerts automatically trigger Active Evidence Crawl.'
                    : `No endpoints currently sit in "${bucket.replace(/_/g, ' ')}".`
                }
                actionLabel={bucket !== 'all' ? 'Show All Buckets' : onNavigate ? 'Open Passive Datafeed' : undefined}
                onAction={bucket !== 'all' ? () => setBucket('all') : onNavigate ? () => onNavigate('sources') : undefined}
              />
            ) : (
              visibleDevices.map((d) => (
                <article key={d.entity_key} className="vg-card" style={{ padding: '16px 18px' }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
                      <h2 style={{ margin: 0, fontSize: '0.9375rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
                        {d.entity_host}
                      </h2>
                      <span style={{ fontSize: '0.75rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>
                        {d.entity_ip || 'Not recorded'}
                      </span>
                      <span className={`vg-pill ${sevPill(d.max_severity)}`}>{d.max_severity}</span>
                      <span className="vg-pill">{d.bucket.replace(/_/g, ' ')}</span>
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
                      Risk <strong style={{ color: d.max_risk_score >= 80 ? 'var(--poor)' : 'var(--fair)' }}>{d.max_risk_score}</strong> · {d.finding_count} alerts · {d.latest_finding_wib}
                    </div>
                  </div>

                  <p style={{ margin: '10px 0 10px', fontSize: '0.8125rem', color: 'var(--tx1)' }}>
                    <span style={{ color: 'var(--tx3)', fontWeight: 600 }}>What is new: </span>
                    {d.what_is_new}
                  </p>

                  <div className="kc-bar" aria-label={`Kill chain progress for ${d.entity_host}`}>
                    {KILL_CHAIN_STAGES.map((st, idx) => {
                      const active = d.kill_chain_stages.includes(st.key)
                      const isCrit = active && idx >= 4
                      const glyph = isCrit ? '▲ ' : active ? '● ' : ''
                      return (
                        <div
                          key={st.key}
                          className={`kc-seg${isCrit ? ' crit' : active ? ' active' : ''}`}
                          title={`${st.label}: ${active ? 'observed' : 'not observed'}`}
                        >
                          <span aria-hidden="true">{glyph}</span>
                          {st.label}
                        </div>
                      )
                    })}
                  </div>

                  {d.mitre_techniques.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '5px', marginTop: '10px' }}>
                      {d.mitre_techniques.map((t) => (
                        <span key={t} className="vg-pill vio" style={{ fontFamily: 'var(--font-mono)' }}>
                          {t}
                        </span>
                      ))}
                    </div>
                  )}

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginTop: '14px' }}>
                    <button type="button" onClick={() => act(d.entity_key, 'investigate')} className="vg-btn vg-btn-primary">
                      Investigate {d.entity_host}
                    </button>
                    <button type="button" onClick={() => act(d.entity_key, 'watch')} className="vg-btn">
                      Watch
                    </button>
                    <button type="button" onClick={() => act(d.entity_key, 'snooze')} className="vg-btn">
                      Snooze 30d
                    </button>
                    <button type="button" onClick={() => act(d.entity_key, 'dismiss')} className="vg-btn">
                      Not a concern
                    </button>
                  </div>
                </article>
              ))
            )}
          </div>
        </>
      ) : queue.length === 0 ? (
        <EmptyState
          title="Waiting for passive detections"
          description="Forward CEF/Syslog to port 5514 or JSON Webhooks. Zero periodic polling is active by default."
          actionLabel={onNavigate ? 'Open Passive Datafeed' : undefined}
          onAction={onNavigate ? () => onNavigate('sources') : undefined}
        />
      ) : (
        <div tabIndex={0} role="region" aria-labelledby="triage-queue-caption" className="table-wrapper">
          <table className="soc-table">
            <caption id="triage-queue-caption">Normalized findings ranked by risk score (WIB)</caption>
            <thead>
              <tr>
                <th scope="col">Finding</th>
                <th scope="col">Severity</th>
                <th scope="col">Risk</th>
                <th scope="col">Entity</th>
                <th scope="col">Kill Chain</th>
                <th scope="col">Time (WIB)</th>
                <th scope="col">Evidence Crawl</th>
              </tr>
            </thead>
            <tbody>
              {queue.map((f) => {
                const crawl = crawls[f.id]
                return (
                  <tr key={f.id}>
                    <th scope="row">{f.title}</th>
                    <td data-label="Severity">
                      <span className={`vg-pill ${sevPill(f.severity)}`}>{f.severity}</span>
                    </td>
                    <td data-label="Risk" className="font-mono">{f.risk_score}</td>
                    <td data-label="Entity" className="font-mono" style={{ fontSize: '0.75rem' }}>
                      {f.entity_host || f.entity_ip || 'Not recorded'}
                    </td>
                    <td data-label="Kill Chain">
                      <span className="vg-pill vio">{f.kill_chain_stage}</span>
                    </td>
                    <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>
                      {f.created_at_wib}
                    </td>
                    <td data-label="Evidence Crawl">
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <button
                          type="button"
                          className="vg-btn"
                          style={{ minHeight: '26px', fontSize: '0.75rem' }}
                          disabled={crawlingId === f.id}
                          onClick={() => crawlFinding(f.id)}
                        >
                          {crawlingId === f.id ? 'Crawling…' : 'Crawl Evidence'}
                        </button>
                        {crawl && (
                          <details style={{ fontSize: '0.6875rem', color: 'var(--tx2)' }}>
                            <summary style={{ cursor: 'pointer', color: 'var(--ac)' }}>
                              {crawl.evidence_count} hit(s) · {crawl.mcp_calls} MCP · {crawl.duration_ms}ms
                            </summary>
                            <div style={{ marginTop: '4px' }}>{crawl.ai_summary}</div>
                          </details>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
