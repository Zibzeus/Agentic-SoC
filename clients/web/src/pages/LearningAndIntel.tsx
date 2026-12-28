import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, formatError, IOCItem, ResweepMatch, VerdictMatch } from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

export default function LearningAndIntel({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [query, setQuery] = useState('')
  const [matches, setMatches] = useState<VerdictMatch[]>([])
  const [iocs, setIocs] = useState<IOCItem[]>([])
  const [hits, setHits] = useState<ResweepMatch[]>([])
  const [iocValue, setIocValue] = useState('')
  const [iocType, setIocType] = useState('ip')
  const [loading, setLoading] = useState(true)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const reloadIntel = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<IOCItem[]>('/api/v1/threat-intel/iocs'),
      apiFetch<ResweepMatch[]>('/api/v1/threat-intel/resweep/matches')
    ])
      .then(([iocList, matchList]) => {
        setIocs(iocList)
        setHits(matchList)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reloadIntel()
  }, [reloadIntel])

  const recall = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!query.trim()) return
    setError('')
    try {
      const res = await apiFetch<VerdictMatch[]>(`/api/v1/memory/recall?q=${encodeURIComponent(query)}`)
      setMatches(res)
    } catch (err) {
      setError(formatError(err))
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
      setError(formatError(err))
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 className="vg-page-title">System of Learning &amp; Retrospective TI Re-Sweep</h1>
        <p className="vg-page-sub">
          Semantic verdict recall (pgvector) paired with automated historical re-sweeps on every new IOC/KEV.
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={reloadIntel} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {loading && iocs.length === 0 && hits.length === 0 ? (
        <LoadingSkeleton label="Loading threat intelligence watchlist…" cards={2} rows={3} />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          <section className="vg-card" style={{ padding: '16px 18px' }}>
            <h2 className="vg-section-title" style={{ marginBottom: '10px' }}>Recall Historical Verdicts</h2>
            <search>
              <form onSubmit={recall} style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ flex: 1, minWidth: '180px' }}>
                  <label htmlFor="recall-query" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>
                    Host, IP, or MITRE technique
                  </label>
                  <input id="recall-query" name="q" type="search" required value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. WIN-FIN-01 or T1059" className="vg-input" />
                </div>
                <button type="submit" className="vg-btn vg-btn-primary" style={{ minHeight: '36px' }}>Recall</button>
              </form>
            </search>
            {matches.length === 0 ? (
              <div style={{ marginTop: '12px' }}>
                <EmptyState
                  title="No recalled verdicts yet"
                  description="Search by host, IP, or MITRE technique to query semantic verdict memory."
                />
              </div>
            ) : (
              <ul style={{ listStyle: 'none', margin: '12px 0 0', padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {matches.map((m) => (
                  <li key={m.id} className="vg-panel" style={{ padding: '10px 12px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', fontWeight: 600, color: 'var(--ac)' }}>{m.entity_key}</span>
                      <span className="vg-pill good">sim {m.similarity}</span>
                    </div>
                    <div style={{ marginTop: '4px', fontSize: '0.8125rem', color: 'var(--tx1)' }}>
                      <strong>{m.verdict}</strong> · {m.summary}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="vg-card" style={{ padding: '16px 18px' }}>
            <h2 className="vg-section-title" style={{ marginBottom: '10px' }}>Add IOC / CISA KEV &amp; Re-Sweep</h2>
            <form onSubmit={addIocAndSweep} style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
              <div style={{ width: '96px' }}>
                <label htmlFor="ioc-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Type</label>
                <select id="ioc-type" name="ioc_type" value={iocType} onChange={(e) => setIocType(e.target.value)} className="vg-select">
                  <option value="ip">ip</option>
                  <option value="domain">domain</option>
                  <option value="hash">hash</option>
                  <option value="cve">cve</option>
                </select>
              </div>
              <div style={{ flex: 1, minWidth: '160px' }}>
                <label htmlFor="ioc-value" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Indicator Value</label>
                <input id="ioc-value" name="value" type="text" required autoCorrect="off" autoCapitalize="none" spellCheck={false} value={iocValue} onChange={(e) => setIocValue(e.target.value)} placeholder="203.0.113.99" className="vg-input" />
              </div>
              <button type="submit" className="vg-btn vg-btn-primary" style={{ minHeight: '36px' }}>Add &amp; Sweep</button>
            </form>

            <p style={{ margin: '12px 0 8px', fontSize: '0.75rem', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
              Watchlist: {iocs.length} IOC(s) · Retrospective hits: {hits.length}
            </p>

            {hits.length === 0 ? (
              <EmptyState
                title="No retrospective hits"
                description="Add an IP, domain, hash, or CVE above to sweep historical findings automatically."
              />
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                {hits.map((h) => (
                  <li key={h.id} style={{ padding: '8px 10px', borderRadius: 'var(--r-sm)', border: '1px solid var(--fair-ln)', background: 'var(--fair-bg)', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>
                    <span style={{ color: 'var(--fair)', fontWeight: 600 }}>{h.ioc_value}</span>
                    <span style={{ color: 'var(--tx1)' }}> matched {h.finding_id} ({h.matched_field})</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  )
}
