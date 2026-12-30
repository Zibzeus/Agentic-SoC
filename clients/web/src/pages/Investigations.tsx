import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, ApprovalItem, CaseItem, downloadFile, EvidenceCrawlItem, formatError, LedgerEntry, LedgerVerification } from '../api'
import AttackGraph from '../components/AttackGraph'
import ConfirmDialog from '../components/ConfirmDialog'
import { Icon } from '../components/Icons'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const LIFECYCLE = ['planned', 'investigating', 'verdict', 'closed']

interface InvestigationsProps {
  userRole?: string
  onNotify?: (msg: string) => void
  refreshKey?: number
}

function hypothesisTone(status: string): string {
  if (status === 'confirmed' || status === 'supported') return 'good'
  if (status === 'falsified' || status === 'refuted') return 'poor'
  return ''
}

function claimTone(status: string): string {
  if (status === 'verified') return 'good'
  if (status === 'disputed' || status === 'contradicted') return 'poor'
  return ''
}

export default function Investigations({ userRole = 'admin', onNotify, refreshKey = 0 }: InvestigationsProps) {
  const isReadonly = userRole === 'readonly'
  const [cases, setCases] = useState<CaseItem[]>([])
  const [selected, setSelected] = useState<CaseItem | null>(null)
  const [viewMode, setViewMode] = useState<'brief' | 'graph'>('brief')
  const [verify, setVerify] = useState<LedgerVerification | null>(null)
  const [replay, setReplay] = useState<LedgerEntry[]>([])
  const [crawls, setCrawls] = useState<EvidenceCrawlItem[]>([])
  const [loading, setLoading] = useState(true)
  const [replayError, setReplayError] = useState('')
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)

  // Evidence claim form
  const [claimText, setClaimText] = useState('')
  const [evidenceRef, setEvidenceRef] = useState('')
  const [claimStatus, setClaimStatus] = useState<'verified' | 'disputed' | 'unverified'>('verified')

  // Hypothesis reason draft per index
  const [hypReasons, setHypReasons] = useState<Record<number, string>>({})

  // Verdict form (confidence intentionally blank string -> null -> Not recorded)
  const [verdictVal, setVerdictVal] = useState('inconclusive')
  const [confidenceInput, setConfidenceInput] = useState('')
  const [verdictSummary, setVerdictSummary] = useState('')
  const [closeCase, setCloseCase] = useState(false)

  // Containment proposal form
  const [containAction, setContainAction] = useState<'isolate_host' | 'block_ip' | 'disable_user' | 'rtr_exec'>('isolate_host')
  const [containConnector, setContainConnector] = useState('crowdstrike-api')
  const [containTarget, setContainTarget] = useState('')
  const [containReason, setContainReason] = useState('')
  const [confirmContain, setConfirmContain] = useState(false)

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
        setSelected((prev) => {
          if (!prev) return list[0] ?? null
          return list.find((c) => c.id === prev.id) ?? list[0] ?? null
        })
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    loadCases()
  }, [loadCases, refreshKey])

  const loadReplay = useCallback((caseId: string) => {
    setReplayError('')
    apiFetch<LedgerEntry[]>(`/api/v1/cases/${caseId}/replay`)
      .then(setReplay)
      .catch((err) => {
        setReplay([])
        setReplayError(formatError(err))
      })
    apiFetch<EvidenceCrawlItem[]>(`/api/v1/evidence-crawls?case_id=${encodeURIComponent(caseId)}`)
      .then(setCrawls)
      .catch(() => setCrawls([]))
  }, [])

  const handleCrawlCase = async () => {
    if (!selected) return
    setBusy(true)
    setError('')
    try {
      const res = await apiFetch<EvidenceCrawlItem>(`/api/v1/cases/${selected.id}/crawl`, {
        method: 'POST',
        body: JSON.stringify({ trigger_mode: 'manual' })
      })
      const note = `Evidence crawl completed: ${res.evidence_count} hit(s), ${res.mcp_calls} read-only MCP call(s) (${res.duration_ms} ms).`
      setMsg(note)
      onNotify?.(note)
      loadCases()
      loadReplay(selected.id)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    if (!selected) {
      setReplay([])
      return
    }
    loadReplay(selected.id)
  }, [selected?.id, refreshKey, loadReplay])

  useEffect(() => {
    if (!selected) return
    setVerdictVal(selected.verdict || 'inconclusive')
    setConfidenceInput(selected.confidence_pct === null ? '' : `${selected.confidence_pct}`)
    setVerdictSummary(selected.epistemic_brief.summary || '')
  }, [selected?.id])

  const applyUpdatedCase = (updated: CaseItem, note: string) => {
    setSelected(updated)
    setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)))
    setMsg(note)
    setError('')
    onNotify?.(note)
    loadReplay(updated.id)
  }

  const handleAddClaim = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selected) return
    setBusy(true)
    setError('')
    try {
      const updated = await apiFetch<CaseItem>(`/api/v1/cases/${selected.id}/claims`, {
        method: 'POST',
        body: JSON.stringify({ claim: claimText, evidence_ref: evidenceRef, status: claimStatus })
      })
      setClaimText('')
      setEvidenceRef('')
      applyUpdatedCase(updated, 'Added evidence claim and appended to SHA-256 ledger.')
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleAutoCorrelate = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await apiFetch<{ linked_findings: number; created_cases: string[]; updated_cases: string[] }>(
        '/api/v1/cases/auto-correlate',
        { method: 'POST' }
      )
      setMsg(`Auto-correlated ${res.linked_findings} finding(s): ${res.created_cases.length} new case(s), ${res.updated_cases.length} updated.`)
      loadCases()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleAiBrief = async () => {
    if (!selected) return
    setBusy(true)
    setError('')
    try {
      const updated = await apiFetch<CaseItem>(`/api/v1/cases/${selected.id}/ai-brief`, { method: 'POST' })
      applyUpdatedCase(updated, 'Generated live Epistemic Brief via Bifrost AI.')
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleHypothesis = async (index: number, status: 'open' | 'confirmed' | 'falsified') => {
    if (!selected) return
    setBusy(true)
    setError('')
    try {
      const updated = await apiFetch<CaseItem>(`/api/v1/cases/${selected.id}/hypotheses/${index}`, {
        method: 'PATCH',
        body: JSON.stringify({ status, reason: hypReasons[index] || '' })
      })
      applyUpdatedCase(updated, `Hypothesis ${index + 1} marked '${status}'.`)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleSubmitVerdict = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selected) return
    setBusy(true)
    setError('')
    const trimmed = confidenceInput.trim()
    const parsedConfidence = trimmed === '' ? null : Math.max(0, Math.min(100, Number(trimmed)))
    try {
      const updated = await apiFetch<CaseItem>(`/api/v1/cases/${selected.id}/verdict`, {
        method: 'POST',
        body: JSON.stringify({
          verdict: verdictVal,
          confidence_pct: parsedConfidence,
          summary: verdictSummary,
          close_case: closeCase
        })
      })
      const confLabel = parsedConfidence === null ? 'Not recorded' : `${parsedConfidence}%`
      applyUpdatedCase(
        updated,
        `Verdict '${verdictVal}' saved (confidence: ${confLabel}) and synced to Verdict Memory.`
      )
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleContainment = async () => {
    if (!selected) return
    setBusy(true)
    setError('')
    try {
      const apr = await apiFetch<ApprovalItem>(`/api/v1/cases/${selected.id}/containment`, {
        method: 'POST',
        body: JSON.stringify({
          action_type: containAction,
          target_connector: containConnector,
          parameters: { target: containTarget || selected.title, device_id: containTarget || undefined },
          reason: containReason
        })
      })
      setContainTarget('')
      setContainReason('')
      const note = `Queued 4-Eyes proposal ${apr.id} (${apr.action_type}). A distinct approver is required.`
      setMsg(note)
      onNotify?.(note)
      loadReplay(selected.id)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleExport = async (fmt: 'json' | 'md') => {
    if (!selected) return
    setError('')
    try {
      await downloadFile(`/api/v1/cases/${selected.id}/export?format=${fmt}`, `${selected.id}.${fmt}`)
      const note = `Exported ${selected.id}.${fmt}.`
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    }
  }

  const activeIdx = selected ? Math.max(0, LIFECYCLE.indexOf(selected.status)) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Epistemic Investigations</h1>
          <p className="vg-page-sub">
            3-column forensic workspace: competing hypotheses, evidence claims, blind spots, verdict memory, and SHA-256 export.
          </p>
        </div>
        {verify && (
          <span className={`vg-pill ${verify.valid ? 'good' : 'poor'}`} style={{ fontFamily: 'var(--font-mono)' }}>
            <Icon name="lock" size={11} />
            Ledger {verify.valid ? 'INTACT' : 'TAMPERED'} ({verify.checked_entries})
          </span>
        )}
      </div>

      {isReadonly && (
        <div className="vg-panel no-print" style={{ padding: '9px 12px', fontSize: '0.8125rem', color: 'var(--tx2)' }}>
          Read-only auditor mode: mutations are disabled (HTTP 403 enforced). Forensic JSON/Markdown export and Print remain available.
        </div>
      )}

      {error && <StatusBanner tone="error" message={error} onRetry={loadCases} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {loading && cases.length === 0 ? (
        <LoadingSkeleton label="Loading investigations…" cards={2} rows={4} />
      ) : (
        <div className="grid gap-4 xl:grid-cols-12">
          <section className="vg-card xl:col-span-3 no-print" style={{ padding: '12px', maxHeight: '78vh', overflowY: 'auto' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px', gap: '6px' }}>
              <h2 className="vg-eyebrow" style={{ margin: 0 }}>Cases ({cases.length})</h2>
              {!isReadonly && (
                <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '0.6875rem', padding: '0 8px' }} disabled={busy} onClick={handleAutoCorrelate}>
                  Auto-Correlate
                </button>
              )}
            </div>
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
                    <div>
                      <h2 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 700, color: 'var(--tx0)' }}>{selected.title}</h2>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx3)', marginTop: '2px' }}>
                        {selected.id} · Updated {selected.updated_at_wib} · Verdict: {selected.verdict} (Confidence:{' '}
                        {selected.confidence_pct === null ? 'Not recorded' : `${selected.confidence_pct}%`})
                      </div>
                    </div>
                    <div className="no-print" style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className={`vg-btn${viewMode === 'brief' ? ' vg-btn-primary' : ''}`}
                        style={{ minHeight: '28px', fontSize: '0.75rem' }}
                        onClick={() => setViewMode('brief')}
                      >
                        Brief
                      </button>
                      <button
                        type="button"
                        className={`vg-btn${viewMode === 'graph' ? ' vg-btn-primary' : ''}`}
                        style={{ minHeight: '28px', fontSize: '0.75rem' }}
                        onClick={() => setViewMode('graph')}
                      >
                        Attack Graph
                      </button>
                      {!isReadonly && (
                        <>
                          <button
                            type="button"
                            className="vg-btn vg-btn-primary"
                            style={{ minHeight: '28px', fontSize: '0.75rem' }}
                            disabled={busy}
                            onClick={handleCrawlCase}
                          >
                            {busy ? 'Working…' : 'Crawl Evidence'}
                          </button>
                          <button
                            type="button"
                            className="vg-btn"
                            style={{ minHeight: '28px', fontSize: '0.75rem' }}
                            disabled={busy}
                            onClick={handleAiBrief}
                          >
                            {busy ? 'Working…' : 'AI Brief'}
                          </button>
                        </>
                      )}
                      <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => handleExport('json')}>
                        Export JSON
                      </button>
                      <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => handleExport('md')}>
                        Export MD
                      </button>
                      <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => window.print()}>
                        Print / PDF
                      </button>
                    </div>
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

                {viewMode === 'graph' && <AttackGraph caseId={selected.id} />}

                {crawls.length > 0 && (
                  <section className="vg-card" style={{ padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
                      <h3 className="vg-section-title">Evidence Crawl Trail</h3>
                      <span className="vg-pill good">{crawls.length} run(s)</span>
                    </div>
                    {crawls.slice(0, 5).map((cr) => (
                      <details key={cr.id} className="vg-panel" style={{ padding: '8px 12px' }} open={cr.id === crawls[0].id}>
                        <summary style={{ cursor: 'pointer', fontSize: '0.8125rem', fontWeight: 600, color: 'var(--tx0)' }}>
                          <span className={`vg-pill ${cr.trigger_mode === 'auto' ? 'ac' : ''}`} style={{ marginRight: '6px' }}>{cr.trigger_mode}</span>
                          {cr.evidence_count} evidence hit(s) · {cr.mcp_calls} MCP call(s) · {cr.duration_ms}ms · <span className="font-mono" style={{ color: 'var(--tx3)', fontWeight: 400 }}>{cr.created_at_wib}</span>
                        </summary>
                        <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '0.75rem' }}>
                          {cr.ai_summary && <p style={{ margin: 0, color: 'var(--tx1)' }}>{cr.ai_summary}</p>}
                          {cr.stages.map((st) => (
                            <div key={st.stage} style={{ borderTop: '1px solid var(--ln0)', paddingTop: '6px' }}>
                              <div style={{ fontWeight: 600, color: 'var(--tx2)', marginBottom: '4px' }}>Stage {st.stage}: {st.name}</div>
                              {st.items.length === 0 ? (
                                <div style={{ color: 'var(--tx3)' }}>No lookups executed in this stage.</div>
                              ) : (
                                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '3px' }}>
                                  {st.items.map((it, i) => (
                                    <li key={i} style={{ fontFamily: 'var(--font-mono)', fontSize: '0.6875rem', color: it.ok ? 'var(--tx1)' : 'var(--fair)' }}>
                                      [{it.ok ? 'OK' : 'SKIP'}] {it.source}{it.tool ? `/${it.tool}` : ''} ({it.latency_ms}ms): {it.summary}
                                    </li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          ))}
                          {cr.blind_spots.length > 0 && (
                            <div style={{ color: 'var(--fair)', fontSize: '0.6875rem' }}>
                              Blind spots: {cr.blind_spots.join(' · ')}
                            </div>
                          )}
                        </div>
                      </details>
                    ))}
                  </section>
                )}

                <section className="vg-card" style={{ padding: '16px 18px' }}>
                  <h3 className="vg-section-title" style={{ marginBottom: '10px' }}>
                    Hypotheses &amp; Falsification Criteria
                  </h3>
                  <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {selected.epistemic_brief.hypotheses.map((h, idx) => (
                      <li key={idx} className="vg-panel" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '8px', flexWrap: 'wrap' }}>
                          <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--tx0)', flex: 1 }}>{h.statement}</div>
                          <span className={`vg-pill ${hypothesisTone(h.status)}`}>{h.status}</span>
                        </div>
                        <div style={{ fontSize: '0.75rem', color: 'var(--fair)' }}>
                          Falsified if: {h.falsification_criteria}
                        </div>
                        {h.reason && (
                          <div style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>
                            Note: {h.reason}
                          </div>
                        )}
                        {!isReadonly && (
                          <div className="no-print" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '2px', alignItems: 'center' }}>
                            <input
                              type="text"
                              className="vg-input"
                              aria-label={`Reason for hypothesis ${idx + 1}`}
                              placeholder="Optional justification"
                              value={hypReasons[idx] || ''}
                              onChange={(e) => setHypReasons((r) => ({ ...r, [idx]: e.target.value }))}
                              style={{ flex: 1, minWidth: '150px', minHeight: '28px', fontSize: '0.75rem' }}
                            />
                            <button type="button" disabled={busy} className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => handleHypothesis(idx, 'confirmed')}>
                              Confirm
                            </button>
                            <button type="button" disabled={busy} className="vg-btn vg-btn-danger" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => handleHypothesis(idx, 'falsified')}>
                              Falsify
                            </button>
                            <button type="button" disabled={busy} className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => handleHypothesis(idx, 'open')}>
                              Reset Open
                            </button>
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                </section>

                <section className="vg-card" style={{ padding: '16px 18px' }}>
                  <h3 className="vg-section-title" style={{ marginBottom: '10px' }}>
                    Evidence Claims ({selected.epistemic_brief.claims.length})
                  </h3>
                  {selected.epistemic_brief.claims.length === 0 ? (
                    <p style={{ margin: '0 0 10px', fontSize: '0.8125rem', color: 'var(--tx3)' }}>Not recorded</p>
                  ) : (
                    <ul style={{ listStyle: 'none', margin: '0 0 12px', padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      {selected.epistemic_brief.claims.map((c, idx) => (
                        <li key={idx} className="vg-panel" style={{ padding: '9px 11px', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '8px', flexWrap: 'wrap' }}>
                          <div>
                            <div style={{ fontSize: '0.8125rem', color: 'var(--tx0)' }}>{c.claim}</div>
                            <div style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx2)', marginTop: '2px' }}>
                              ref: {c.evidence_ref}
                            </div>
                          </div>
                          <span className={`vg-pill ${claimTone(c.status)}`}>{c.status}</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  {!isReadonly && (
                    <form onSubmit={handleAddClaim} className="no-print grid gap-2 md:grid-cols-6">
                      <input
                        type="text"
                        required
                        className="vg-input md:col-span-3"
                        aria-label="Evidence claim"
                        placeholder="Claim statement"
                        value={claimText}
                        onChange={(e) => setClaimText(e.target.value)}
                      />
                      <input
                        type="text"
                        required
                        className="vg-input md:col-span-2"
                        aria-label="Evidence reference"
                        placeholder="Evidence ref (e.g. sysmon-evt-4688)"
                        value={evidenceRef}
                        onChange={(e) => setEvidenceRef(e.target.value)}
                      />
                      <select
                        className="vg-select"
                        aria-label="Claim status"
                        value={claimStatus}
                        onChange={(e) => setClaimStatus(e.target.value as 'verified' | 'disputed' | 'unverified')}
                      >
                        <option value="verified">verified</option>
                        <option value="disputed">disputed</option>
                        <option value="unverified">unverified</option>
                      </select>
                      <div className="md:col-span-6">
                        <button type="submit" disabled={busy} className="vg-btn vg-btn-primary" style={{ minHeight: '30px', fontSize: '0.75rem' }}>
                          Add Evidence Claim
                        </button>
                      </div>
                    </form>
                  )}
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

                {!isReadonly && (
                  <div className="grid gap-3 md:grid-cols-2 no-print">
                    <form onSubmit={handleSubmitVerdict} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      <h3 className="vg-section-title">Submit Final Verdict</h3>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 120px', gap: '8px' }}>
                        <div>
                          <label htmlFor="case-verdict" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Verdict</label>
                          <select id="case-verdict" className="vg-select" value={verdictVal} onChange={(e) => setVerdictVal(e.target.value)}>
                            <option value="true_positive">true_positive</option>
                            <option value="false_positive">false_positive</option>
                            <option value="benign_true_positive">benign_true_positive</option>
                            <option value="inconclusive">inconclusive</option>
                          </select>
                        </div>
                        <div>
                          <label htmlFor="case-conf" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Confidence %</label>
                          <input
                            id="case-conf"
                            type="number"
                            min={0}
                            max={100}
                            className="vg-input"
                            placeholder="Not recorded"
                            value={confidenceInput}
                            onChange={(e) => setConfidenceInput(e.target.value)}
                          />
                        </div>
                      </div>
                      <textarea
                        required
                        rows={2}
                        aria-label="Verdict summary"
                        className="vg-input"
                        style={{ padding: '8px 11px', minHeight: '58px' }}
                        placeholder="Summary synced to Verdict Memory (pgvector)…"
                        value={verdictSummary}
                        onChange={(e) => setVerdictSummary(e.target.value)}
                      />
                      <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--tx1)' }}>
                        <input type="checkbox" checked={closeCase} onChange={(e) => setCloseCase(e.target.checked)} />
                        Close case after verdict
                      </label>
                      <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
                        Save Verdict &amp; Sync Memory
                      </button>
                    </form>

                    <div className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      <h3 className="vg-section-title">Propose 4-Eyes Containment</h3>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '8px' }}>
                        <div>
                          <label htmlFor="case-contain-act" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Action</label>
                          <select
                            id="case-contain-act"
                            className="vg-select"
                            value={containAction}
                            onChange={(e) => setContainAction(e.target.value as 'isolate_host' | 'block_ip' | 'disable_user' | 'rtr_exec')}
                          >
                            <option value="isolate_host">isolate_host</option>
                            <option value="block_ip">block_ip</option>
                            <option value="disable_user">disable_user</option>
                            <option value="rtr_exec">rtr_exec</option>
                          </select>
                        </div>
                        <div>
                          <label htmlFor="case-contain-conn" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Connector</label>
                          <select
                            id="case-contain-conn"
                            className="vg-select"
                            value={containConnector}
                            onChange={(e) => setContainConnector(e.target.value)}
                          >
                            <option value="crowdstrike-api">crowdstrike-api</option>
                            <option value="wazuh">wazuh</option>
                            <option value="firewall-webhook">firewall-webhook</option>
                            <option value="generic-siem">generic-siem</option>
                          </select>
                        </div>
                        <div>
                          <label htmlFor="case-contain-target" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Target / Device ID</label>
                          <input
                            id="case-contain-target"
                            type="text"
                            className="vg-input"
                            placeholder="host / IP / user"
                            value={containTarget}
                            onChange={(e) => setContainTarget(e.target.value)}
                          />
                        </div>
                      </div>
                      <textarea
                        rows={2}
                        aria-label="Containment justification"
                        className="vg-input"
                        style={{ padding: '8px 11px', minHeight: '58px' }}
                        placeholder="Justification for 4-Eyes containment reviewers…"
                        value={containReason}
                        onChange={(e) => setContainReason(e.target.value)}
                      />
                      <button
                        type="button"
                        disabled={busy || !containReason.trim()}
                        className="vg-btn vg-btn-danger"
                        onClick={() => setConfirmContain(true)}
                      >
                        Propose 4-Eyes Action
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>

          <section className="vg-card xl:col-span-3" style={{ padding: '14px', maxHeight: '78vh', overflowY: 'auto' }}>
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

      <ConfirmDialog
        open={confirmContain}
        title={`Propose ${containAction} for 4-Eyes review?`}
        message="This queues a destructive containment proposal bound to this case. You cannot approve your own proposal; two distinct reviewers are required."
        confirmLabel="Queue Proposal"
        destructive
        onCancel={() => setConfirmContain(false)}
        onConfirm={() => {
          setConfirmContain(false)
          void handleContainment()
        }}
      />
    </div>
  )
}
