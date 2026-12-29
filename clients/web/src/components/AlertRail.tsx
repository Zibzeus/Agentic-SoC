import { useMemo, useState } from 'react'
import { Finding } from '../api'

const TABS = ['all', 'critical', 'high', 'medium', 'low'] as const
type SevTab = (typeof TABS)[number]

function sevColor(sev: string): string {
  const s = sev.toLowerCase()
  if (s.startsWith('crit')) return 'var(--sev-crit)'
  if (s.startsWith('high')) return 'var(--sev-high)'
  if (s.startsWith('med')) return 'var(--sev-med)'
  if (s.startsWith('low')) return 'var(--sev-low)'
  return 'var(--sev-none)'
}

interface AlertRailProps {
  findings: Finding[]
  onOpenTriage: () => void
}

export default function AlertRail({ findings, onOpenTriage }: AlertRailProps) {
  const [filter, setFilter] = useState<SevTab>('all')

  const filtered = useMemo(() => {
    if (filter === 'all') return findings
    return findings.filter((f) => f.severity.toLowerCase() === filter)
  }, [findings, filter])

  return (
    <section className="vg-card" style={{ display: 'flex', flexDirection: 'column', overflow: 'hidden', maxHeight: '460px' }}>
      <div style={{ padding: '12px 14px', borderBottom: '1px solid var(--ln0)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
          <h2 style={{ margin: 0, fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)' }}>Live Alert Rail</h2>
          <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '11px', padding: '0 8px' }} onClick={onOpenTriage}>
            Open Triage
          </button>
        </div>
        <div role="group" aria-label="Filter alerts by severity" style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
          {TABS.map((t) => {
            const active = filter === t
            return (
              <button
                key={t}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(t)}
                style={{
                  padding: '3px 8px',
                  fontSize: '10.5px',
                  fontWeight: 600,
                  borderRadius: '6px',
                  border: `1px solid ${active ? 'var(--ac-ln)' : 'var(--ln1)'}`,
                  background: active ? 'var(--ac-bg)' : 'var(--bg2)',
                  color: active ? 'var(--ac)' : 'var(--tx2)',
                  textTransform: 'capitalize',
                  cursor: 'pointer'
                }}
              >
                {t}
              </button>
            )
          })}
        </div>
      </div>

      <ul style={{ listStyle: 'none', margin: 0, padding: '8px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '6px' }}>
        {filtered.length === 0 ? (
          <li style={{ padding: '24px 12px', textAlign: 'center', fontSize: '12.5px', color: 'var(--tx3)' }}>
            No {filter === 'all' ? '' : `${filter} `}findings recorded yet.
          </li>
        ) : (
          filtered.map((f) => (
            <li key={f.id}>
              <button
                type="button"
                onClick={onOpenTriage}
                style={{
                  width: '100%',
                  textAlign: 'start',
                  padding: '10px 11px',
                  borderRadius: 'var(--r-md)',
                  border: '1px solid var(--ln0)',
                  background: 'var(--bg2)',
                  cursor: 'pointer'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                  <span className="vg-sev-mark" style={{ color: sevColor(f.severity) }}>
                    <i style={{ background: sevColor(f.severity) }} aria-hidden="true" />
                    {f.severity}
                  </span>
                  <span style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>
                    {f.created_at_wib.replace(' WIB', '')}
                  </span>
                </div>
                <div style={{ fontSize: '0.8125rem', fontWeight: 500, color: 'var(--tx0)', marginBottom: '5px' }}>
                  {f.title}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '5px', alignItems: 'center' }}>
                  <span className="vg-pill" style={{ fontFamily: 'var(--font-mono)' }}>
                    {f.entity_host || f.entity_ip || 'Not recorded'}
                  </span>
                  <span className="vg-pill vio">
                    {f.kill_chain_stage}
                  </span>
                  {f.case_id && (
                    <span className="vg-pill ac">
                      {f.case_id.slice(0, 14)}
                    </span>
                  )}
                </div>
              </button>
            </li>
          ))
        )}
      </ul>
    </section>
  )
}
