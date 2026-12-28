import { useEffect, useState } from 'react'
import { apiFetch, CaseItem, LedgerEntry, LedgerVerification } from '../api'
import { Icon } from '../components/Icons'

const LIFECYCLE = ['planned', 'investigating', 'verdict', 'closed']

export default function Investigations() {
  const [cases, setCases] = useState<CaseItem[]>([])
  const [selected, setSelected] = useState<CaseItem | null>(null)
  const [verify, setVerify] = useState<LedgerVerification | null>(null)
  const [replay, setReplay] = useState<LedgerEntry[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    apiFetch<CaseItem[]>('/api/v1/cases')
      .then((list) => {
        setCases(list)
        if (list.length > 0) setSelected(list[0])
      })
      .catch((e) => setError(String(e)))
    apiFetch<LedgerVerification>('/api/v1/ledger/verify').then(setVerify).catch(() => {})
  }, [])

  useEffect(() => {
    if (!selected) {
      setReplay([])
      return
    }
    apiFetch<LedgerEntry[]>(`/api/v1/cases/${selected.id}/replay`)
      .then(setReplay)
      .catch(() => setReplay([]))
  }, [selected?.id])

  const activeIdx = selected ? Math.max(0, LIFECYCLE.indexOf(selected.status)) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
            Epistemic Investigations
          </h1>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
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

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}

      {/* 3-Column Epistemic Workspace (RastroSOC + Vigil) */}
      <div className="grid gap-4 xl:grid-cols-12">
        {/* Column 1: Case Queue */}
        <section className="vg-card xl:col-span-3" style={{ padding: '12px', maxHeight: '72vh', overflowY: 'auto' }}>
          <h2 style={{ margin: '0 0 10px', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--tx2)' }}>
            Cases ({cases.length})
          </h2>
          {cases.length === 0 ? (
            <p style={{ fontSize: '12.5px', color: 'var(--tx3)' }}>Escalate a device in Triage to open a case.</p>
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
                      <div style={{ fontSize: '12.75px', fontWeight: 600, color: 'var(--tx0)' }}>{c.title}</div>
                      <div style={{ marginTop: '4px', display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                        <span className="vg-pill ac" style={{ fontSize: '10px' }}>{c.status}</span>
                        <span className="vg-pill" style={{ fontSize: '10px' }}>{c.finding_count} alerts</span>
                      </div>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </section>

        {/* Column 2: Epistemic Brief */}
        <div className="xl:col-span-6" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {!selected ? (
            <div className="vg-card" style={{ padding: '40px', textAlign: 'center', color: 'var(--tx3)' }}>
              Select a case to inspect its Epistemic Brief.
            </div>
          ) : (
            <>
              <section className="vg-card" style={{ padding: '16px 18px' }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                  <h2 style={{ margin: 0, fontSize: '17px', fontWeight: 700, color: 'var(--tx0)' }}>{selected.title}</h2>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: 'var(--tx3)' }}>{selected.id}</span>
                </div>

                {/* Lifecycle Stepper */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px', margin: '12px 0' }}>
                  {LIFECYCLE.map((step, i) => (
                    <div
                      key={step}
                      style={{
                        padding: '5px 8px',
                        borderRadius: '6px',
                        fontSize: '10.5px',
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

                <p style={{ margin: '6px 0 12px', fontSize: '13px', color: 'var(--tx1)' }}>
                  {selected.epistemic_brief.summary}
                </p>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '8px' }}>
                  {Object.entries(selected.epistemic_brief.measured_telemetry).map(([k, v]) => (
                    <div key={k} className="vg-panel" style={{ padding: '8px 10px' }}>
                      <div style={{ fontSize: '10px', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>{k}</div>
                      <div style={{ marginTop: '2px', fontSize: '12.5px', fontWeight: 600, fontFamily: 'var(--font-mono)', color: String(v) === 'Not recorded' ? 'var(--tx3)' : 'var(--tx0)' }}>
                        {String(v)}
                      </div>
                    </div>
                  ))}
                </div>
              </section>

              <section className="vg-card" style={{ padding: '16px 18px' }}>
                <h3 style={{ margin: '0 0 10px', fontSize: '13px', fontWeight: 700, color: 'var(--tx0)' }}>
                  Hypotheses &amp; Falsification Criteria
                </h3>
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {selected.epistemic_brief.hypotheses.map((h, idx) => (
                    <li key={idx} className="vg-panel" style={{ padding: '10px 12px' }}>
                      <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--tx0)' }}>{h.statement}</div>
                      <div style={{ marginTop: '4px', fontSize: '11.5px', color: 'var(--fair)' }}>
                        Falsified if: {h.falsification_criteria}
                      </div>
                    </li>
                  ))}
                </ul>
              </section>

              <div className="grid gap-3 md:grid-cols-2">
                <section className="vg-card" style={{ padding: '14px', borderColor: 'var(--fair-ln)', background: 'var(--fair-bg)' }}>
                  <h3 style={{ margin: '0 0 6px', fontSize: '12.5px', fontWeight: 700, color: 'var(--fair)' }}>
                    Would Settle It
                  </h3>
                  <ul style={{ margin: 0, paddingInlineStart: '18px', fontSize: '12px', color: 'var(--tx0)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    {selected.epistemic_brief.would_settle_it.map((gap, i) => <li key={i}>{gap}</li>)}
                  </ul>
                </section>

                <section className="vg-card" style={{ padding: '14px', borderColor: 'var(--poor-ln)', background: 'var(--poor-bg)' }}>
                  <h3 style={{ margin: '0 0 6px', fontSize: '12.5px', fontWeight: 700, color: 'var(--poor)' }}>
                    What It Cannot See
                  </h3>
                  {(selected.epistemic_brief.what_it_cannot_see || []).length === 0 ? (
                    <p style={{ margin: 0, fontSize: '12px', color: 'var(--tx2)' }}>Not recorded</p>
                  ) : (
                    <ul style={{ margin: 0, paddingInlineStart: '18px', fontSize: '12px', color: 'var(--tx0)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      {selected.epistemic_brief.what_it_cannot_see.map((spot, i) => <li key={i}>{spot}</li>)}
                    </ul>
                  )}
                </section>
              </div>
            </>
          )}
        </div>

        {/* Column 3: Chronological SHA-256 Decision Ledger Replay */}
        <section className="vg-card xl:col-span-3" style={{ padding: '14px', maxHeight: '72vh', overflowY: 'auto' }}>
          <h3 style={{ margin: '0 0 10px', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--tx2)' }}>
            SHA-256 Ledger Replay ({replay.length})
          </h3>
          {replay.length === 0 ? (
            <p style={{ fontSize: '12px', color: 'var(--tx3)' }}>No ledger entries recorded for this case yet.</p>
          ) : (
            <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {replay.map((entry) => (
                <li key={entry.id} className="vg-panel" style={{ padding: '9px 10px', borderInlineStart: '2px solid var(--good)' }}>
                  <div style={{ fontSize: '11.5px', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
                    {entry.event_type}
                  </div>
                  <div style={{ fontSize: '10.5px', color: 'var(--tx2)', marginTop: '2px' }}>
                    {entry.actor} · {entry.created_at_wib}
                  </div>
                  <div style={{ fontSize: '10px', fontFamily: 'var(--font-mono)', color: 'var(--good)', marginTop: '3px' }}>
                    sha256:{entry.entry_hash.slice(0, 14)}…
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </div>
  )
}
