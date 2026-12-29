import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  apiFetch,
  downloadFile,
  formatError,
  IngestedIocPreview,
  IocEnrichmentResult,
  IOCItem,
  PublicTiSyncResult,
  ResweepMatch,
  StixIngestResult,
  TaxiiFeed,
  VerdictMatch
} from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const SAMPLE_STIX_BUNDLE = JSON.stringify(
  {
    type: 'bundle',
    id: 'bundle--00000000-0000-4000-8000-000000000001',
    objects: [
      {
        type: 'indicator',
        spec_version: '2.1',
        id: 'indicator--00000000-0000-4000-8000-000000000002',
        name: 'Sample C2 IP',
        pattern: "[ipv4-addr:value = '198.51.100.25']",
        pattern_type: 'stix',
        labels: ['high', 'c2']
      }
    ]
  },
  null,
  2
)

function severityTone(sev: string): string {
  const s = sev.toLowerCase()
  if (s === 'critical' || s === 'high') return 'poor'
  if (s === 'medium') return 'fair'
  return 'good'
}

export default function LearningAndIntel({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [query, setQuery] = useState('')
  const [matches, setMatches] = useState<VerdictMatch[]>([])
  const [iocs, setIocs] = useState<IOCItem[]>([])
  const [hits, setHits] = useState<ResweepMatch[]>([])
  const [feeds, setFeeds] = useState<TaxiiFeed[]>([])
  const [iocValue, setIocValue] = useState('')
  const [iocType, setIocType] = useState('ip')
  const [kevLimit, setKevLimit] = useState(25)
  const [stixDraft, setStixDraft] = useState(SAMPLE_STIX_BUNDLE)
  const [feedForm, setFeedForm] = useState({
    name: '',
    discovery_url: '',
    api_root: '',
    collection_id: '',
    auth_type: 'none' as TaxiiFeed['auth_type'],
    api_key: ''
  })
  const [lastIngestMeta, setLastIngestMeta] = useState<{ label: string; ingested: number; skipped: number; items: IngestedIocPreview[] } | null>(null)
  const [enrichType, setEnrichType] = useState('ip')
  const [enrichValue, setEnrichValue] = useState('')
  const [enrichResult, setEnrichResult] = useState<IocEnrichmentResult | null>(null)
  const [iocSearch, setIocSearch] = useState('')
  const [iocSourceFilter, setIocSourceFilter] = useState('all')
  const [iocTypeFilter, setIocTypeFilter] = useState('all')
  const [pageSize, setPageSize] = useState(25)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(true)
  const [busyAction, setBusyAction] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const reloadIntel = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<IOCItem[]>('/api/v1/threat-intel/iocs'),
      apiFetch<ResweepMatch[]>('/api/v1/threat-intel/resweep/matches'),
      apiFetch<TaxiiFeed[]>('/api/v1/threat-intel/taxii/feeds')
    ])
      .then(([iocList, matchList, feedList]) => {
        setIocs(iocList)
        setHits(matchList)
        setFeeds(feedList)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reloadIntel()
  }, [reloadIntel])

  const sources = useMemo(() => Array.from(new Set(iocs.map((i) => i.source))).sort(), [iocs])

  const filteredIocs = useMemo(() => {
    const q = iocSearch.trim().toLowerCase()
    return iocs.filter((i) => {
      if (iocSourceFilter !== 'all' && i.source !== iocSourceFilter) return false
      if (iocTypeFilter !== 'all' && i.ioc_type !== iocTypeFilter) return false
      if (!q) return true
      return (
        i.value.toLowerCase().includes(q) ||
        i.description.toLowerCase().includes(q) ||
        i.source.toLowerCase().includes(q) ||
        (i.cve_id || '').toLowerCase().includes(q)
      )
    })
  }, [iocs, iocSearch, iocSourceFilter, iocTypeFilter])

  const totalPages = Math.max(1, Math.ceil(filteredIocs.length / pageSize))
  const safePage = Math.min(page, totalPages)
  const startIdx = (safePage - 1) * pageSize
  const visibleIocs = filteredIocs.slice(startIdx, startIdx + pageSize)

  useEffect(() => {
    setPage(1)
  }, [iocSearch, iocSourceFilter, iocTypeFilter, pageSize])

  const announce = (note: string) => {
    setMsg(note)
    onNotify?.(note)
  }

  const recordIngestPreview = (label: string, res: StixIngestResult) => {
    setLastIngestMeta({
      label,
      ingested: res.ingested,
      skipped: res.skipped,
      items: res.ingested_items || []
    })
  }

  const recall = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!query.trim()) return
    setError('')
    try {
      setMatches(await apiFetch<VerdictMatch[]>(`/api/v1/memory/recall?q=${encodeURIComponent(query)}`))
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
        { method: 'POST', body: JSON.stringify({ ioc_type: iocType, value: iocValue, auto_resweep: true }) }
      )
      announce(`Added IOC ${iocValue}. Re-sweep scanned ${res.resweep?.swept_findings ?? 0} findings, found ${res.resweep?.new_matches ?? 0} new hit(s).`)
      setIocValue('')
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const removeIoc = async (ioc: IOCItem) => {
    setError('')
    setBusyAction(`del-${ioc.id}`)
    try {
      await apiFetch(`/api/v1/threat-intel/iocs/${encodeURIComponent(ioc.id)}`, { method: 'DELETE' })
      announce(`Deleted IOC ${ioc.value} (${ioc.source}).`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const syncCisaKev = async () => {
    setError('')
    setBusyAction('cisa')
    try {
      const res = await apiFetch<StixIngestResult>(`/api/v1/threat-intel/feeds/cisa-kev/sync?limit=${kevLimit}`, { method: 'POST' })
      recordIngestPreview(`CISA KEV v${res.catalog_version || 'latest'}`, res)
      announce(`CISA KEV synced (v${res.catalog_version || 'latest'}): ${res.ingested} new, ${res.skipped} skipped, ${res.resweep_matches} re-sweep hit(s).`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const exportStix = async () => {
    setError('')
    setBusyAction('export')
    try {
      await downloadFile('/api/v1/threat-intel/stix/export', 'agentic-soc-stix-2.1.json')
      announce('Exported tenant Threat Intel watchlist as STIX 2.1 bundle.')
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const addTaxiiFeed = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusyAction('add-feed')
    try {
      const created = await apiFetch<TaxiiFeed>('/api/v1/threat-intel/taxii/feeds', {
        method: 'POST',
        body: JSON.stringify(feedForm)
      })
      setFeedForm({ name: '', discovery_url: '', api_root: '', collection_id: '', auth_type: 'none', api_key: '' })
      announce(`Saved TAXII 2.1 feed "${created.name}".`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const syncFeed = async (feed: TaxiiFeed) => {
    setError('')
    setBusyAction(`sync-${feed.id}`)
    try {
      const res = await apiFetch<StixIngestResult>(`/api/v1/threat-intel/taxii/feeds/${encodeURIComponent(feed.id)}/sync`, { method: 'POST' })
      recordIngestPreview(`TAXII: ${feed.name}`, res)
      announce(`Synced "${feed.name}": ${res.ingested} new, ${res.skipped} skipped, ${res.resweep_matches} re-sweep hit(s).`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
      reloadIntel()
    } finally {
      setBusyAction('')
    }
  }

  const deleteFeed = async (feed: TaxiiFeed) => {
    setError('')
    try {
      await apiFetch(`/api/v1/threat-intel/taxii/feeds/${encodeURIComponent(feed.id)}`, { method: 'DELETE' })
      announce(`Deleted TAXII feed "${feed.name}".`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const pushStixBundle = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusyAction('stix')
    try {
      const parsed = JSON.parse(stixDraft)
      const res = await apiFetch<StixIngestResult>('/api/v1/threat-intel/stix/bundle', {
        method: 'POST',
        body: JSON.stringify(parsed)
      })
      recordIngestPreview('STIX 2.1 Push', res)
      announce(`STIX 2.1 ingested: ${res.ingested} new, ${res.skipped} skipped, ${res.resweep_matches} re-sweep hit(s).`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const syncPublicFeed = async (feed: 'feodo' | 'cins' | 'blocklist_de', label: string) => {
    setError('')
    setBusyAction(`pub-${feed}`)
    try {
      const res = await apiFetch<PublicTiSyncResult>('/api/v1/threat-intel/feeds/public/sync', {
        method: 'POST',
        body: JSON.stringify({ feed, limit: 50 })
      })
      setLastIngestMeta({ label, ingested: res.ingested, skipped: res.skipped, items: res.ingested_items || [] })
      announce(`${label}: +${res.ingested} new IOC(s), ${res.skipped} skipped, ${res.resweep_matches} re-sweep hit(s).`)
      reloadIntel()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  const runEnrich = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!enrichValue.trim()) return
    setError('')
    setBusyAction('enrich')
    try {
      const res = await apiFetch<IocEnrichmentResult>('/api/v1/threat-intel/enrich', {
        method: 'POST',
        body: JSON.stringify({ ioc_type: enrichType, value: enrichValue.trim(), force_refresh: false })
      })
      setEnrichResult(res)
      announce(`Enriched ${res.value}: ${res.local_watchlist_hits.length} local hit(s), ${res.results.length} BYOK result(s).`)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyAction('')
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">System of Learning &amp; STIX/TAXII Threat Intel</h1>
          <p className="vg-page-sub">
            Semantic verdict recall (pgvector), hybrid active/passive STIX 2.1 &amp; TAXII 2.1, official CISA KEV sync, and automated re-sweeps.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <label htmlFor="kev-limit" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>KEV limit</label>
          <select
            id="kev-limit"
            value={kevLimit}
            onChange={(e) => setKevLimit(Number(e.target.value))}
            className="vg-select"
            style={{ width: '132px' }}
          >
            <option value={25}>Latest 25</option>
            <option value={100}>Latest 100</option>
            <option value={500}>Latest 500</option>
            <option value={0}>All CISA KEV</option>
          </select>
          <button type="button" className="vg-btn vg-btn-primary" disabled={busyAction === 'cisa'} onClick={syncCisaKev}>
            {busyAction === 'cisa' ? 'Syncing…' : 'Sync CISA KEV'}
          </button>
          <button type="button" className="vg-btn" disabled={busyAction === 'export'} onClick={exportStix}>
            {busyAction === 'export' ? 'Exporting…' : 'Export STIX 2.1'}
          </button>
        </div>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={reloadIntel} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      <section className="vg-card" style={{ padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <h2 className="vg-section-title">Free Public TI Feeds (No API Key Required)</h2>
            <p style={{ margin: '2px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>
              Pull live botnet C2 and active attacker IPs directly into the watchlist and run retrospective re-sweep.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            <button type="button" className="vg-btn vg-btn-primary" disabled={busyAction === 'pub-feodo'} onClick={() => syncPublicFeed('feodo', 'Abuse.ch Feodo Tracker')}>
              {busyAction === 'pub-feodo' ? 'Syncing…' : 'Sync Feodo C2'}
            </button>
            <button type="button" className="vg-btn" disabled={busyAction === 'pub-cins'} onClick={() => syncPublicFeed('cins', 'CINS Army')}>
              {busyAction === 'pub-cins' ? 'Syncing…' : 'Sync CINS Army'}
            </button>
            <button type="button" className="vg-btn" disabled={busyAction === 'pub-blocklist_de'} onClick={() => syncPublicFeed('blocklist_de', 'Blocklist.de')}>
              {busyAction === 'pub-blocklist_de' ? 'Syncing…' : 'Sync Blocklist.de'}
            </button>
          </div>
        </div>
      </section>

      <section className="vg-card" style={{ padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">Live IOC Enrichment (Local Watchlist + BYOK Providers)</h2>
        <form onSubmit={runEnrich} style={{ display: 'flex', gap: '8px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div style={{ width: '110px' }}>
            <label htmlFor="enrich-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Type</label>
            <select id="enrich-type" className="vg-select" value={enrichType} onChange={(e) => setEnrichType(e.target.value)}>
              <option value="ip">ip</option>
              <option value="domain">domain</option>
              <option value="hash">hash</option>
              <option value="url">url</option>
            </select>
          </div>
          <div style={{ flex: 1, minWidth: '200px' }}>
            <label htmlFor="enrich-value" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Indicator</label>
            <input id="enrich-value" className="vg-input" placeholder="e.g. 50.16.16.211 or suspicious.example" value={enrichValue} onChange={(e) => setEnrichValue(e.target.value)} />
          </div>
          <button type="submit" className="vg-btn vg-btn-primary" disabled={busyAction === 'enrich'}>
            {busyAction === 'enrich' ? 'Enriching…' : 'Enrich IOC'}
          </button>
        </form>
        {enrichResult && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '0.8125rem' }}>
            <div style={{ color: 'var(--tx2)', fontSize: '0.75rem' }}>
              Local watchlist hits: <strong style={{ color: 'var(--tx0)' }}>{enrichResult.local_watchlist_hits.length}</strong> · Configured BYOK providers: <span className="font-mono">{enrichResult.configured_providers.length ? enrichResult.configured_providers.join(', ') : 'none (add VT / AbuseIPDB / GreyNoise / Shodan / OTX / MISP in Integrations)'}</span>
            </div>
            {enrichResult.results.map((r) => (
              <div key={r.provider} className="vg-panel" style={{ padding: '8px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <div>
                  <span className="font-mono" style={{ fontWeight: 600, color: 'var(--ac)' }}>{r.provider}</span>{' '}
                  <span className={`vg-pill ${r.verdict === 'malicious' ? 'poor' : r.verdict === 'suspicious' ? 'fair' : r.verdict === 'benign' ? 'good' : ''}`}>{r.verdict}</span>
                  {r.score !== null && <span className="font-mono" style={{ marginLeft: '6px', color: 'var(--tx2)' }}>score {r.score}</span>}
                  <span style={{ marginLeft: '8px', color: 'var(--tx1)' }}>{r.summary}</span>
                </div>
                <span className="font-mono" style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>{r.cached ? 'cached · ' : ''}{r.enriched_at_wib}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {lastIngestMeta && (
        <section className="vg-card" style={{ padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <h2 className="vg-section-title">Recently Ingested ({lastIngestMeta.label})</h2>
              <span className="vg-pill good">{lastIngestMeta.ingested} new</span>
              <span className="vg-pill">{lastIngestMeta.skipped} skipped</span>
            </div>
            <button type="button" className="vg-btn" onClick={() => setLastIngestMeta(null)}>Dismiss</button>
          </div>
          {lastIngestMeta.items.length === 0 ? (
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>
              All parsed indicators already exist in the watchlist (no duplicates added).
            </p>
          ) : (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px', maxHeight: '210px', overflowY: 'auto' }}>
              {lastIngestMeta.items.map((item) => (
                <li key={item.id} className="vg-panel" style={{ padding: '7px 10px', fontSize: '0.75rem', display: 'flex', justifyContent: 'space-between', gap: '8px', alignItems: 'center' }}>
                  <div style={{ minWidth: 0 }}>
                    <span className="font-mono" style={{ fontWeight: 600, color: 'var(--ac)' }}>{item.value}</span>
                    <span style={{ color: 'var(--tx2)', marginLeft: '8px' }}>{item.description}</span>
                  </div>
                  <div style={{ display: 'flex', gap: '6px', flexShrink: 0 }}>
                    <span className="vg-pill">{item.ioc_type}</span>
                    <span className={`vg-pill ${severityTone(item.severity)}`}>{item.severity}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {loading && iocs.length === 0 && hits.length === 0 && feeds.length === 0 ? (
        <LoadingSkeleton label="Loading threat intelligence watchlist…" cards={2} rows={3} />
      ) : (
        <>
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
                  <EmptyState title="No recalled verdicts yet" description="Search by host, IP, or MITRE technique to query semantic verdict memory." />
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
                    <option value="url">url</option>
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
                <EmptyState title="No retrospective hits" description="Add an IOC, push a STIX bundle, or sync CISA KEV/TAXII to sweep historical findings." />
              ) : (
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {hits.slice(0, 8).map((h) => (
                    <li key={h.id} style={{ padding: '8px 10px', borderRadius: 'var(--r-sm)', border: '1px solid var(--fair-ln)', background: 'var(--fair-bg)', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>
                      <span style={{ color: 'var(--fair)', fontWeight: 600 }}>{h.ioc_value}</span>
                      <span style={{ color: 'var(--tx1)' }}> matched {h.finding_id} ({h.matched_field})</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <h2 className="vg-section-title">Threat Intel Watchlist</h2>
                <span className="vg-pill">{filteredIocs.length} / {iocs.length}</span>
              </div>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                <label htmlFor="ioc-search" className="visually-hidden">Search watchlist</label>
                <input
                  id="ioc-search"
                  type="search"
                  className="vg-input"
                  style={{ minWidth: '210px' }}
                  placeholder="Search CVE, vendor, IP, description…"
                  value={iocSearch}
                  onChange={(e) => setIocSearch(e.target.value)}
                />
                <label htmlFor="ioc-source-filter" className="visually-hidden">Filter by source</label>
                <select id="ioc-source-filter" className="vg-select" value={iocSourceFilter} onChange={(e) => setIocSourceFilter(e.target.value)} style={{ width: '150px' }}>
                  <option value="all">All sources</option>
                  {sources.map((src) => <option key={src} value={src}>{src}</option>)}
                </select>
                <label htmlFor="ioc-type-filter" className="visually-hidden">Filter by type</label>
                <select id="ioc-type-filter" className="vg-select" value={iocTypeFilter} onChange={(e) => setIocTypeFilter(e.target.value)} style={{ width: '110px' }}>
                  <option value="all">All types</option>
                  <option value="cve">cve</option>
                  <option value="ip">ip</option>
                  <option value="domain">domain</option>
                  <option value="url">url</option>
                  <option value="hash">hash</option>
                </select>
                <label htmlFor="ioc-page-size" className="visually-hidden">Rows per page</label>
                <select id="ioc-page-size" className="vg-select" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} style={{ width: '96px' }}>
                  <option value={25}>25 / pg</option>
                  <option value={50}>50 / pg</option>
                  <option value={100}>100 / pg</option>
                </select>
              </div>
            </div>

            {filteredIocs.length === 0 ? (
              <EmptyState title="No matching indicators" description="Try clearing the search/filters or sync CISA KEV above." />
            ) : (
              <>
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', fontSize: '0.8125rem', borderCollapse: 'collapse' }}>
                    <thead>
                      <tr>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Value</th>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Type</th>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Source</th>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Severity</th>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Description</th>
                        <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)', whiteSpace: 'nowrap' }}>Added (WIB)</th>
                        <th style={{ textAlign: 'right', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleIocs.map((i) => (
                        <tr key={i.id}>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', fontWeight: 600, color: 'var(--ac)', whiteSpace: 'nowrap' }}>{i.value}</td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}><span className="vg-pill">{i.ioc_type}</span></td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx1)', whiteSpace: 'nowrap' }}>{i.source}</td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}><span className={`vg-pill ${severityTone(i.severity)}`}>{i.severity}</span></td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontSize: '0.75rem', color: 'var(--tx1)', maxWidth: '380px' }}>{i.description || 'Not recorded'}</td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx2)', whiteSpace: 'nowrap' }}>{i.created_at_wib}</td>
                          <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', textAlign: 'right' }}>
                            <button type="button" className="vg-btn" disabled={busyAction === `del-${i.id}`} onClick={() => removeIoc(i)}>
                              {busyAction === `del-${i.id}` ? '…' : 'Delete'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.75rem', color: 'var(--tx2)', flexWrap: 'wrap', gap: '8px' }}>
                  <span>
                    Showing {startIdx + 1}–{Math.min(startIdx + pageSize, filteredIocs.length)} of {filteredIocs.length}
                  </span>
                  <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                    <button type="button" className="vg-btn" disabled={safePage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Prev</button>
                    <span className="font-mono" style={{ padding: '0 6px', color: 'var(--tx0)' }}>Page {safePage} / {totalPages}</span>
                    <button type="button" className="vg-btn" disabled={safePage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</button>
                  </div>
                </div>
              </>
            )}
          </section>

          <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
              <h2 className="vg-section-title">Active TAXII 2.1 Feeds (Encrypted enc:v2-pq)</h2>
              <span className="vg-pill">{feeds.length} feed(s)</span>
            </div>

            <form onSubmit={addTaxiiFeed} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '8px', alignItems: 'end' }}>
              <div>
                <label htmlFor="taxii-name" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Feed Name</label>
                <input id="taxii-name" required className="vg-input" placeholder="e.g. Abuse.ch / Internal MISP" value={feedForm.name} onChange={(e) => setFeedForm({ ...feedForm, name: e.target.value })} />
              </div>
              <div>
                <label htmlFor="taxii-url" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Discovery / Objects URL</label>
                <input id="taxii-url" type="url" required className="vg-input" placeholder="https://taxii.example.org/taxii2/" value={feedForm.discovery_url} onChange={(e) => setFeedForm({ ...feedForm, discovery_url: e.target.value })} />
              </div>
              <div>
                <label htmlFor="taxii-root" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>API Root (optional)</label>
                <input id="taxii-root" type="url" className="vg-input" placeholder="https://taxii.example.org/root/" value={feedForm.api_root} onChange={(e) => setFeedForm({ ...feedForm, api_root: e.target.value })} />
              </div>
              <div>
                <label htmlFor="taxii-col" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Collection ID (optional)</label>
                <input id="taxii-col" className="vg-input" placeholder="collection-id" value={feedForm.collection_id} onChange={(e) => setFeedForm({ ...feedForm, collection_id: e.target.value })} />
              </div>
              <div>
                <label htmlFor="taxii-auth" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Auth</label>
                <select id="taxii-auth" className="vg-select" value={feedForm.auth_type} onChange={(e) => setFeedForm({ ...feedForm, auth_type: e.target.value as TaxiiFeed['auth_type'] })}>
                  <option value="none">None</option>
                  <option value="bearer">Bearer Token</option>
                  <option value="api_key">X-API-Key</option>
                  <option value="basic">Basic (Base64)</option>
                </select>
              </div>
              <div>
                <label htmlFor="taxii-key" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>API Key / Token</label>
                <input id="taxii-key" type="password" className="vg-input" placeholder="Optional secret" value={feedForm.api_key} onChange={(e) => setFeedForm({ ...feedForm, api_key: e.target.value })} />
              </div>
              <button type="submit" className="vg-btn vg-btn-primary" disabled={busyAction === 'add-feed'} style={{ minHeight: '36px' }}>
                {busyAction === 'add-feed' ? 'Saving…' : 'Add TAXII Feed'}
              </button>
            </form>

            {feeds.length === 0 ? (
              <EmptyState title="No TAXII 2.1 feeds configured" description="Add an HTTPS TAXII 2.1 feed above (anti-SSRF enforced) or use Sync CISA KEV for live CVEs." />
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', fontSize: '0.8125rem', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr>
                      <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Name</th>
                      <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Endpoint</th>
                      <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Last Sync (WIB)</th>
                      <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Status</th>
                      <th style={{ textAlign: 'right', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {feeds.map((f) => (
                      <tr key={f.id}>
                        <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontWeight: 600, color: 'var(--tx0)' }}>
                          {f.name}
                          {f.api_key_set && <span className="vg-pill good" style={{ marginLeft: '6px', fontSize: '0.6875rem' }}>key</span>}
                        </td>
                        <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx2)' }}>{f.discovery_url}</td>
                        <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx1)' }}>{f.last_sync_at_wib}</td>
                        <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}>
                          <span className={`vg-pill ${f.last_status === 'ok' ? 'good' : f.last_status.startsWith('error') ? 'poor' : ''}`}>
                            {f.last_status} ({f.last_ingested_count})
                          </span>
                        </td>
                        <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <button type="button" className="vg-btn" disabled={busyAction === `sync-${f.id}`} onClick={() => syncFeed(f)} style={{ marginRight: '6px' }}>
                            {busyAction === `sync-${f.id}` ? 'Syncing…' : 'Sync Now'}
                          </button>
                          <button type="button" className="vg-btn" onClick={() => deleteFeed(f)}>Delete</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
              <h2 className="vg-section-title">Passive STIX 2.1 Bundle Push</h2>
              <button type="button" className="vg-btn" onClick={() => setStixDraft(SAMPLE_STIX_BUNDLE)}>Reset Sample</button>
            </div>
            <form onSubmit={pushStixBundle} style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <label htmlFor="stix-bundle" className="visually-hidden">STIX 2.1 JSON bundle</label>
              <textarea
                id="stix-bundle"
                rows={7}
                className="vg-input"
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', resize: 'vertical' }}
                value={stixDraft}
                onChange={(e) => setStixDraft(e.target.value)}
              />
              <div>
                <button type="submit" className="vg-btn vg-btn-primary" disabled={busyAction === 'stix'}>
                  {busyAction === 'stix' ? 'Ingesting…' : 'Ingest STIX 2.1 Bundle'}
                </button>
              </div>
            </form>
          </section>
        </>
      )}
    </div>
  )
}
