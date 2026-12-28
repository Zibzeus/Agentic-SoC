import { useEffect, useMemo, useState } from 'react'
import { apiFetch, DeviceTriageRow, Finding } from '../api'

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
  if (s.startsWith('high')) return 'fair'
  if (s.startsWith('med')) return 'ac'
  return ''
}

export default function Triage({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [mode, setMode] = useState<'devices' | 'queue'>('devices')
  const [bucket, setBucket] = useState<(typeof BUCKETS)[number]>('all')
  const [devices, setDevices] = useState<DeviceTriageRow[]>([])
  const [queue, setQueue] = useState<Finding[]>([])
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const reload = () => {
    apiFetch<DeviceTriageRow[]>('/api/v1/triage/devices')
      .then(setDevices)
      .catch((e) => setError(String(e)))
    apiFetch<Finding[]>('/api/v1/triage/queue')
      .then(setQueue)
      .catch((e) => setError(String(e)))
  }

  useEffect(() => {
    reload()
  }, [])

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
    } catch (e) {
      setError(String(e))
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
            Human-First Triage
          </h1>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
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

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}
      {message && (
        <div role="status" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--good-ln)', background: 'var(--good-bg)', color: 'var(--good)', fontSize: '12.5px' }}>
          {message}
        </div>
      )}

      {mode === 'devices' ? (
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
              <div className="vg-card" style={{ padding: '32px', textAlign: 'center', color: 'var(--tx3)' }}>
                No devices in this triage bucket.
              </div>
            ) : (
              visibleDevices.map((d) => (
                <article key={d.entity_key} className="vg-card" style={{ padding: '16px 18px' }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
                      <h2 style={{ margin: 0, fontSize: '15px', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
                        {d.entity_host}
                      </h2>
                      <span style={{ fontSize: '12px', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>
                        {d.entity_ip || 'Not recorded'}
                      </span>
                      <span className={`vg-pill ${sevPill(d.max_severity)}`}>{d.max_severity}</span>
                      <span className="vg-pill ac">{d.bucket.replace(/_/g, ' ')}</span>
                    </div>
                    <div style={{ fontSize: '12px', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
                      Risk <strong style={{ color: d.max_risk_score >= 80 ? 'var(--poor)' : 'var(--fair)' }}>{d.max_risk_score}</strong> · {d.finding_count} alerts · {d.latest_finding_wib}
                    </div>
                  </div>

                  <p style={{ margin: '10px 0 8px', fontSize: '13px', color: 'var(--tx1)' }}>
                    <span style={{ color: 'var(--tx3)', fontWeight: 600 }}>What is new: </span>
                    {d.what_is_new}
                  </p>

                  {/* 7-Stage Segmented Kill Chain Bar (RastroSOC) */}
                  <div className="kc-bar" aria-label={`Kill chain progress for ${d.entity_host}`}>
                    {KILL_CHAIN_STAGES.map((st, idx) => {
                      const active = d.kill_chain_stages.includes(st.key)
                      const isCrit = active && idx >= 4
                      return (
                        <div key={st.key} className={`kc-seg${isCrit ? ' crit' : active ? ' active' : ''}`}>
                          {st.label}
                        </div>
                      )
                    })}
                  </div>

                  {d.mitre_techniques.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '5px', marginTop: '10px' }}>
                      {d.mitre_techniques.map((t) => (
                        <span key={t} className="vg-pill vio" style={{ fontSize: '10px', fontFamily: 'var(--font-mono)' }}>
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
              </tr>
            </thead>
            <tbody>
              {queue.map((f) => (
                <tr key={f.id}>
                  <th scope="row">{f.title}</th>
                  <td data-label="Severity">
                    <span className={`vg-pill ${sevPill(f.severity)}`}>{f.severity}</span>
                  </td>
                  <td data-label="Risk" className="font-mono">{f.risk_score}</td>
                  <td data-label="Entity" className="font-mono" style={{ fontSize: '12px' }}>
                    {f.entity_host || f.entity_ip || 'Not recorded'}
                  </td>
                  <td data-label="Kill Chain">
                    <span className="vg-pill vio" style={{ fontSize: '10.5px' }}>{f.kill_chain_stage}</span>
                  </td>
                  <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '11.5px', color: 'var(--tx2)' }}>
                    {f.created_at_wib}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
