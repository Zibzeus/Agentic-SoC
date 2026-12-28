import React, { useEffect, useState } from 'react'
import { apiFetch, IOCItem, ResweepMatch, VerdictMatch } from '../api'

export default function LearningAndIntel({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [query, setQuery] = useState('')
  const [matches, setMatches] = useState<VerdictMatch[]>([])
  const [iocs, setIocs] = useState<IOCItem[]>([])
  const [hits, setHits] = useState<ResweepMatch[]>([])
  const [iocValue, setIocValue] = useState('')
  const [iocType, setIocType] = useState('ip')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const reloadIntel = () => {
    apiFetch<IOCItem[]>('/api/v1/threat-intel/iocs').then(setIocs).catch(() => {})
    apiFetch<ResweepMatch[]>('/api/v1/threat-intel/resweep/matches').then(setHits).catch(() => {})
  }

  useEffect(() => {
    reloadIntel()
  }, [])

  const recall = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!query.trim()) return
    setError('')
    try {
      const res = await apiFetch<VerdictMatch[]>(`/api/v1/memory/recall?q=${encodeURIComponent(query)}`)
      setMatches(res)
    } catch (err) {
      setError(String(err))
    }
  }

  const addIocAndSweep = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!iocValue.trim()) return
    setError('')
    try {
      const res = await apiFetch<{ resweep?: { swept_findings: number; new_matches: number } }>(
        '/api/v1/threat-intel/iocs',
        {
          method: 'POST',
          body: JSON.stringify({ ioc_type: iocType, value: iocValue, auto_resweep: true })
        }
      )
      const note = `Added IOC ${iocValue}. Re-sweep scanned ${res.resweep?.swept_findings ?? 0} findings, found ${res.resweep?.new_matches ?? 0} new hit(s).`
      setMsg(note)
      onNotify?.(note)
      setIocValue('')
      reloadIntel()
    } catch (err) {
      setError(String(err))
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
          System of Learning &amp; Retrospective TI Re-Sweep
        </h1>
        <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
          Semantic verdict recall (`pgvector`) paired with automated historical re-sweeps on every new IOC/KEV.
        </p>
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

      <div className="grid gap-4 md:grid-cols-2">
        <section className="vg-card" style={{ padding: '16px 18px' }}>
          <h2 style={{ margin: '0 0 10px', fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>Recall Historical Verdicts</h2>
          <search>
            <form onSubmit={recall} style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
              <div style={{ flex: 1, minWidth: '180px' }}>
                <label htmlFor="recall-query" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>
                  Host, IP, or MITRE technique
                </label>
                <input id="recall-query" name="q" type="search" required value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. WIN-FIN-01 or T1059" className="vg-input" />
              </div>
              <button type="submit" className="vg-btn vg-btn-primary" style={{ minHeight: '36px' }}>Recall</button>
            </form>
          </search>
          <ul style={{ listStyle: 'none', margin: '12px 0 0', padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {matches.length === 0 ? (
              <li style={{ fontSize: '12px', color: 'var(--tx3)' }}>No recalled verdicts shown yet.</li>
            ) : (
              matches.map((m) => (
                <li key={m.id} className="vg-panel" style={{ padding: '10px 12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '12px', fontWeight: 600, color: 'var(--ac)' }}>{m.entity_key}</span>
                    <span className="vg-pill good" style={{ fontSize: '10px' }}>sim {m.similarity}</span>
                  </div>
                  <div style={{ marginTop: '4px', fontSize: '12px', color: 'var(--tx1)' }}>
                    <strong>{m.verdict}</strong> · {m.summary}
                  </div>
                </li>
              ))
            )}
          </ul>
        </section>

        <section className="vg-card" style={{ padding: '16px 18px' }}>
          <h2 style={{ margin: '0 0 10px', fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>Add IOC / CISA KEV &amp; Re-Sweep</h2>
          <form onSubmit={addIocAndSweep} style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <div style={{ width: '96px' }}>
              <label htmlFor="ioc-type" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Type</label>
              <select id="ioc-type" name="ioc_type" value={iocType} onChange={(e) => setIocType(e.target.value)} className="vg-select">
                <option value="ip">ip</option>
                <option value="domain">domain</option>
                <option value="hash">hash</option>
                <option value="cve">cve</option>
              </select>
            </div>
            <div style={{ flex: 1, minWidth: '160px' }}>
              <label htmlFor="ioc-value" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Indicator Value</label>
              <input id="ioc-value" name="value" type="text" required autoCorrect="off" autoCapitalize="none" spellCheck={false} value={iocValue} onChange={(e) => setIocValue(e.target.value)} placeholder="203.0.113.99" className="vg-input" />
            </div>
            <button type="submit" className="vg-btn vg-btn-primary" style={{ minHeight: '36px' }}>Add &amp; Sweep</button>
          </form>

          <p style={{ margin: '12px 0 8px', fontSize: '11.5px', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
            Watchlist: {iocs.length} IOC(s) · Retrospective hits: {hits.length}
          </p>

          <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {hits.map((h) => (
              <li key={h.id} style={{ padding: '8px 10px', borderRadius: 'var(--r-sm)', border: '1px solid var(--fair-ln)', background: 'var(--fair-bg)', fontSize: '12px', fontFamily: 'var(--font-mono)' }}>
                <span style={{ color: 'var(--fair)', fontWeight: 600 }}>{h.ioc_value}</span>
                <span style={{ color: 'var(--tx1)' }}> matched {h.finding_id} ({h.matched_field})</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  )
}
