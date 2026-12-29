import { useCallback, useEffect, useState } from 'react'
import { apiFetch, CaseItem, formatError, LedgerEntry, LedgerVerification } from '../api'
import { Icon } from '../components/Icons'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const LIFECYCLE = ['planned', 'investigating', 'verdict', 'closed']

export default function Investigations() {
  const [cases, setCases] = useState<CaseItem[]>([])
  const [selected, setSelected] = useState<CaseItem | null>(null)
  const [verify, setVerify] = useState<LedgerVerification | null>(null)
  const [replay, setReplay] = useState<LedgerEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [replayError, setReplayError] = useState('')
  const [error, setError] = useState('')

  const loadCases = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<CaseItem[]>('/api/v1/cases'),
      apiFetch<LedgerVerification>('/api/v1/ledger/verify')
    ])
      .then(([list, lv]) => {
        setCases(list)
        setVerify(lv)
        setSelected((prev) => (prev && list.some((c) => c.id === prev.id) ? prev : list[0] ?? null))
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    loadCases()
  }, [loadCases])

  useEffect(() => {
    if (!selected) {
      setReplay([])
      return
    }
    setReplayError('')
    apiFetch<LedgerEntry[]>(`/api/v1/cases/${selected.id}/replay`)
      .then(setReplay)
      .catch((err) => {
        setReplay([])
        setReplayError(formatError(err))
      })
  }, [selected?.id])

  const activeIdx = selected ? Math.max(0, LIFECYCLE.indexOf(selected.status)) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Epistemic Investigations</h1>
          <p className="vg-page-sub">
            3-column forensic workspace: competing hypotheses, falsification criteria, blind spots, and SHA-256 replay.
          </p>
        </div>
        {verify && (
          <span className={`vg-pill ${verify.valid ? 'good' : 'poor'}`} style={{ fontFamily: 'var(--font-mono)' }}>
            <Icon name="lock" size={11} />
            Ledger {verify.valid ? 'INTACT' : 'TAMPERED'} ({verify.checked_entries})
          </span>
        )}
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={loadCases} />}

      {loading && cases.length === 0 ? (
        <LoadingSkeleton label="Loading investigations…" cards={2} rows={4} />
      ) : (
        <div className="grid gap-4 xl:grid-cols-12">
          <section className="vg-card xl:col-span-3" style={{ padding: '12px', maxHeight: '72vh', overflowY: 'auto' }}>
            <h2 className="vg-eyebrow">Cases ({cases.length})</h2>
            {cases.length === 0 ? (
              <p style={{ fontSize: '0.8125rem', color: 'var(--tx3)', margin: 0 }}>Escalate a device in Triage to open a case.</p>
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                {cases.map((c) => {
                  const active = selected?.id === c.id
                  return (
                    <li key={c.id}>
                      <button
                        type="button"
                        aria-pressed={active}
                        onClick={() => setSelected(c)}
                        style={{
                          width: '100%',
                          textAlign: 'start',
                          padding: '10px 11px',
                          borderRadius: 'var(--r-md)',
                          border: `1px solid ${active ? 'var(--ac-ln)' : 'var(--ln0)'}`,
                          background: active ? 'var(--ac-bg)' : 'var(--bg2)',
                          cursor: 'pointer'
                        }}
                      >
                        <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--tx0)' }}>{c.title}</div>
                        <div style={{ marginTop: '5px', display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                          <span className={`vg-pill${active ? ' ac' : ''}`}>{c.status}</span>
                          <span className="vg-pill">{c.finding_count} alerts</span>
                        </div>
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}
          </section>

          <div className="xl:col-span-6" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {!selected ? (
              <EmptyState
                title="No case selected"
                description="Choose a case from the queue or escalate a device from Triage to inspect its Epistemic Brief."
              />
            ) : (
              <>
                <section className="vg-card" style={{ padding: '16px 18px' }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <h2 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 700, color: 'var(--tx0)' }}>{selected.title}</h2>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx3)' }}>{selected.id}</span>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px', margin: '12px 0' }}>
                    {LIFECYCLE.map((step, i) => (
                      <div
                        key={step}
                        style={{
                          padding: '5px 8px',
                          borderRadius: '6px',
                          fontSize: '0.6875rem',
                          fontWeight: 700,
                          textTransform: 'uppercase',
                          textAlign: 'center',
                          border: `1px solid ${i <= activeIdx ? 'var(--ac-ln)' : 'var(--ln0)'}`,
                          background: i <= activeIdx ? 'var(--ac-bg)' : 'var(--bg2)',
                          color: i <= activeIdx ? 'var(--ac)' : 'var(--tx3)'
                        }}
                      >
                        {i + 1}. {step}
                      </div>
                    ))}
                  </div>

                  <p style={{ margin: '6px 0 12px', fontSize: '0.8125rem', color: 'var(--tx1)' }}>
                    {selected.epistemic_brief.summary}
                  </p>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '8px' }}>
                    {Object.entries(selected.epistemic_brief.measured_telemetry).map(([k, v]) => (
                      <div key={k} className="vg-panel" style={{ padding: '8px 10px' }}>
                        <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>{k}</div>
                        <div style={{ marginTop: '2px', fontSize: '0.8125rem', fontWeight: 600, fontFamily: 'var(--font-mono)', color: `${v}` === 'Not recorded' ? 'var(--tx3)' : 'var(--tx0)' }}>
                          {`${v}`}
                        </div>
                      </div>
                    ))}
                  </div>
                </section>

                <section className="vg-card" style={{ padding: '16px 18px' }}>
                  <h3 className="vg-section-title" style={{ marginBottom: '10px' }}>
                    Hypotheses &amp; Falsification Criteria
                  </h3>
                  <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {selected.epistemic_brief.hypotheses.map((h, idx) => (
                      <li key={idx} className="vg-panel" style={{ padding: '10px 12px' }}>
                        <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--tx0)' }}>{h.statement}</div>
                        <div style={{ marginTop: '4px', fontSize: '0.75rem', color: 'var(--fair)' }}>
                          Falsified if: {h.falsification_criteria}
                        </div>
                      </li>
                    ))}
                  </ul>
                </section>

                <div className="grid gap-3 md:grid-cols-2">
                  <section className="vg-card" style={{ padding: '14px 16px', borderColor: 'var(--fair-ln)', background: 'var(--fair-bg)' }}>
                    <h3 style={{ margin: '0 0 8px', fontSize: '0.8125rem', fontWeight: 700, color: 'var(--fair)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <span aria-hidden="true">◆</span> Would Settle It
                    </h3>
                    <ul style={{ margin: 0, paddingInlineStart: '18px', fontSize: '0.8125rem', color: 'var(--tx0)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      {selected.epistemic_brief.would_settle_it.map((gap, i) => <li key={i}>{gap}</li>)}
                    </ul>
                  </section>

                  <section className="vg-card" style={{ padding: '14px 16px', borderColor: 'var(--poor-ln)', background: 'var(--poor-bg)' }}>
                    <h3 style={{ margin: '0 0 8px', fontSize: '0.8125rem', fontWeight: 700, color: 'var(--poor)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <Icon name="shield" size={14} /> What It Cannot See
                    </h3>
                    {(selected.epistemic_brief.what_it_cannot_see || []).length === 0 ? (
                      <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>Not recorded</p>
                    ) : (
                      <ul style={{ margin: 0, paddingInlineStart: '18px', fontSize: '0.8125rem', color: 'var(--tx0)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        {selected.epistemic_brief.what_it_cannot_see.map((spot, i) => <li key={i}>{spot}</li>)}
                      </ul>
                    )}
                  </section>
                </div>
              </>
            )}
          </div>

          <section className="vg-card xl:col-span-3" style={{ padding: '14px', maxHeight: '72vh', overflowY: 'auto' }}>
            <h3 className="vg-eyebrow">SHA-256 Ledger Replay ({replay.length})</h3>
            {replayError ? (
              <StatusBanner tone="error" message={replayError} />
            ) : replay.length === 0 ? (
              <p style={{ fontSize: '0.8125rem', color: 'var(--tx3)', margin: 0 }}>No ledger entries recorded for this case yet.</p>
            ) : (
              <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {replay.map((entry) => (
                  <li key={entry.id} className="vg-panel" style={{ padding: '9px 10px', borderInlineStart: '2px solid var(--good)' }}>
                    <div style={{ fontSize: '0.75rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
                      {entry.event_type}
                    </div>
                    <div style={{ fontSize: '0.6875rem', color: 'var(--tx2)', marginTop: '2px' }}>
                      {entry.actor} · {entry.created_at_wib}
                    </div>
                    <div style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--good)', marginTop: '3px' }}>
                      sha256:{entry.entry_hash.slice(0, 14)}…
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </section>
        </div>
      )}
    </div>
  )
}
