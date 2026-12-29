import React, { useCallback, useEffect, useState } from 'react'
import { AIProviderConfig, apiFetch, BifrostModelsResponse, DeepHuntItem, FinOpsSummary, formatError } from '../api'
import { Icon } from '../components/Icons'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

function meterTone(ratio: number): string {
  if (ratio >= 0.9) return 'crit'
  if (ratio >= 0.7) return 'warn'
  return 'good'
}

export default function DeepHunt({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [hunts, setHunts] = useState<DeepHuntItem[]>([])
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [hypothesis, setHypothesis] = useState('')
  const [maxRounds, setMaxRounds] = useState(3)
  const [maxTokens, setMaxTokens] = useState(2000)
  const [budgetUsd, setBudgetUsd] = useState(0)
  const [model, setModel] = useState('ollama/foundation-sec-8b-reasoning')
  const [modelOptions, setModelOptions] = useState<string[]>(['ollama/foundation-sec-8b-reasoning'])
  const [mockMode, setMockMode] = useState(false)
  const [selected, setSelected] = useState<DeepHuntItem | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const reload = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<DeepHuntItem[]>('/api/v1/hunts/deep'),
      apiFetch<FinOpsSummary>('/api/v1/finops/summary'),
      apiFetch<AIProviderConfig>('/api/v1/ai/providers').catch(() => null),
      apiFetch<BifrostModelsResponse>('/api/v1/ai/bifrost/models').catch(() => null)
    ])
      .then(([list, fo, aiCfg, bf]) => {
        setHunts(list)
        setFinops(fo)
        const pool = Array.from(
          new Set([
            ...(bf?.models || []),
            ...(aiCfg?.tier_models?.hunt ? [aiCfg.tier_models.hunt] : []),
            'ollama/foundation-sec-8b-reasoning'
          ])
        )
        setModelOptions(pool)
        if (aiCfg?.tier_models?.hunt) setModel(aiCfg.tier_models.hunt)
        setSelected((prev) => (prev && list.some((h) => h.id === prev.id) ? prev : list[0] ?? null))
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reload()
  }, [reload])

  const launch = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const created = await apiFetch<DeepHuntItem>('/api/v1/hunts/deep', {
        method: 'POST',
        body: JSON.stringify({
          hypothesis,
          max_rounds: Number(maxRounds),
          max_tokens: Number(maxTokens),
          budget_usd: Number(budgetUsd),
          model,
          mock_mode: mockMode
        })
      })
      setSelected(created)
      setHypothesis('')
      onNotify?.(`Deep Hunt ${created.id} finished (${created.stop_reason}).`)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 className="vg-page-title">Bounded Deep Hunt &amp; FinOps Router</h1>
        <p className="vg-page-sub">
          Hard max rounds, token limit, and $ budget cap enforced before every LLM call.
        </p>
      </div>

      {finops && (
        <div className="vg-stat-strip">
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Total LLM Calls</div>
            <div className="vg-stat-value">{finops.total_calls}</div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Total Tokens</div>
            <div className="vg-stat-value">{finops.total_tokens}</div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Measured Spend</div>
            <div className="vg-stat-value">
              {typeof finops.total_spent_usd === 'number' ? `$${finops.total_spent_usd.toFixed(6)}` : finops.total_spent_usd}
            </div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Zero-Cost Local Share</div>
            <div className="vg-stat-value" style={{ color: 'var(--good)' }}>
              {typeof finops.zero_cost_share_pct === 'number' ? `${finops.zero_cost_share_pct}%` : finops.zero_cost_share_pct}
            </div>
          </div>
        </div>
      )}

      {error && <StatusBanner tone="error" message={error} onRetry={reload} />}

      <form onSubmit={launch} className="vg-card grid gap-3 md:grid-cols-6" style={{ padding: '16px 18px' }}>
        <div className="md:col-span-6">
          <label htmlFor="hunt-hypothesis" style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: 'var(--tx1)', marginBottom: '4px' }}>
            Hunt Hypothesis <span aria-hidden="true">*</span>
          </label>
          <input
            id="hunt-hypothesis"
            name="hypothesis"
            type="text"
            required
            minLength={3}
            value={hypothesis}
            onChange={(e) => setHypothesis(e.target.value)}
            placeholder="e.g. Encoded PowerShell beacon or LSASS access across finance hosts"
            className="vg-input"
          />
        </div>
        <div>
          <label htmlFor="hunt-rounds" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Max Rounds</label>
          <input id="hunt-rounds" name="max_rounds" type="number" min={1} max={10} value={maxRounds} onChange={(e) => setMaxRounds(Number(e.target.value))} className="vg-input" />
        </div>
        <div>
          <label htmlFor="hunt-tokens" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Max Tokens</label>
          <input id="hunt-tokens" name="max_tokens" type="number" min={256} max={32000} value={maxTokens} onChange={(e) => setMaxTokens(Number(e.target.value))} className="vg-input" />
        </div>
        <div>
          <label htmlFor="hunt-budget" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Budget Cap ($)</label>
          <input id="hunt-budget" name="budget_usd" type="number" step="0.01" min={0} max={50} value={budgetUsd} onChange={(e) => setBudgetUsd(Number(e.target.value))} className="vg-input" />
        </div>
        <div className="md:col-span-2">
          <label htmlFor="hunt-model" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Model Route (Live Bifrost)</label>
          <input
            id="hunt-model"
            name="model"
            type="text"
            list="hunt-models-list"
            value={model}
            onChange={(e) => setModel(e.target.value)}
            className="vg-input"
            style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}
          />
          <datalist id="hunt-models-list">
            {modelOptions.map((m) => <option key={m} value={m} />)}
          </datalist>
        </div>
        <div style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: '8px' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--tx1)' }}>
            <input type="checkbox" checked={mockMode} onChange={(e) => setMockMode(e.target.checked)} />
            Dry mock
          </label>
        </div>
        <div className="md:col-span-6">
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
            {busy ? 'Running Deep Hunt…' : 'Launch Bounded Deep Hunt'}
          </button>
        </div>
      </form>

      {loading && hunts.length === 0 ? (
        <LoadingSkeleton label="Loading Deep Hunt history…" cards={2} rows={3} />
      ) : (
        <>
          {selected && (
            <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                <h2 style={{ margin: 0, fontSize: '0.9375rem', fontWeight: 700, color: 'var(--tx0)' }}>{selected.hypothesis}</h2>
                <span className="vg-pill fair" style={{ fontFamily: 'var(--font-mono)' }}>{selected.stop_reason}</span>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <CapMeter label="Rounds" used={selected.rounds_completed} cap={selected.max_rounds} text={`${selected.rounds_completed}/${selected.max_rounds}`} />
                <CapMeter label="Tokens" used={selected.tokens_used} cap={selected.max_tokens} text={`${selected.tokens_used}/${selected.max_tokens}`} />
                <CapMeter label="Budget Cap ($)" used={selected.spent_usd} cap={selected.budget_usd} text={`$${selected.spent_usd} / $${selected.budget_usd}`} />
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                <div style={{ padding: '12px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--good-ln)', background: 'var(--good-bg)', fontSize: '0.8125rem' }}>
                  <h3 style={{ margin: '0 0 6px', fontWeight: 700, color: 'var(--good)', fontSize: '0.8125rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span aria-hidden="true">✓</span> What This Checks
                  </h3>
                  <ul style={{ margin: 0, paddingInlineStart: '16px', color: 'var(--tx0)' }}>
                    {selected.what_this_checks.map((x, i) => <li key={i}>{x}</li>)}
                  </ul>
                </div>
                <div style={{ padding: '12px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', fontSize: '0.8125rem' }}>
                  <h3 style={{ margin: '0 0 6px', fontWeight: 700, color: 'var(--poor)', fontSize: '0.8125rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Icon name="shield" size={14} /> What It Cannot See
                  </h3>
                  <ul style={{ margin: 0, paddingInlineStart: '16px', color: 'var(--tx0)' }}>
                    {selected.what_it_cannot_see.map((x, i) => <li key={i}>{x}</li>)}
                  </ul>
                </div>
              </div>

              <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {selected.rounds.map((r) => (
                  <li key={r.round} className="vg-panel" style={{ padding: '10px 12px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '6px', fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--ac)' }}>
                      <span>Round {r.round} · query=&apos;{r.query}&apos;</span>
                      <span style={{ color: 'var(--tx2)' }}>findings={r.matched_findings} · iocs={r.matched_iocs} · tok={r.tokens_used} · ${r.estimated_usd}</span>
                    </div>
                    <p style={{ margin: '5px 0 0', fontSize: '0.8125rem', color: 'var(--tx0)' }}>{r.synthesis}</p>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {hunts.length === 0 ? (
            <EmptyState
              title="No deep hunts executed yet"
              description="Submit a hypothesis above to run a bounded hunt with strict round, token, and budget guardrails."
            />
          ) : (
            <div tabIndex={0} role="region" aria-labelledby="hunts-table-caption" className="table-wrapper">
              <table className="soc-table">
                <caption id="hunts-table-caption">Deep Hunt history (WIB)</caption>
                <thead>
                  <tr>
                    <th scope="col">Hypothesis</th>
                    <th scope="col">Model</th>
                    <th scope="col">Rounds</th>
                    <th scope="col">Tokens</th>
                    <th scope="col">Spend / Cap</th>
                    <th scope="col">Stop Reason</th>
                    <th scope="col">Time (WIB)</th>
                  </tr>
                </thead>
                <tbody>
                  {hunts.map((h) => (
                    <tr key={h.id}>
                      <th scope="row">
                        <button type="button" onClick={() => setSelected(h)} style={{ background: 'none', border: 'none', padding: 0, color: 'var(--ac)', cursor: 'pointer', textAlign: 'start', fontWeight: 600 }}>
                          {h.hypothesis}
                        </button>
                      </th>
                      <td data-label="Model" className="font-mono" style={{ fontSize: '0.75rem' }}>{h.model}</td>
                      <td data-label="Rounds">{h.rounds_completed}/{h.max_rounds}</td>
                      <td data-label="Tokens">{h.tokens_used}/{h.max_tokens}</td>
                      <td data-label="Spend / Cap" className="font-mono" style={{ fontSize: '0.75rem' }}>${h.spent_usd}/${h.budget_usd}</td>
                      <td data-label="Stop Reason">
                        <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          <span className="vg-pill fair" style={{ fontFamily: 'var(--font-mono)' }}>{h.stop_reason}</span>
                          {h.routing_note?.startsWith('budget_auto_fallback_ollama:') && (
                            <span className="vg-pill poor" style={{ fontFamily: 'var(--font-mono)' }}>ollama-fallback</span>
                          )}
                        </div>
                      </td>
                      <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{h.created_at_wib}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}

function CapMeter({ label, used, cap, text }: { label: string; used: number; cap: number; text: string }) {
  const ratio = cap > 0 ? Math.min(1, used / cap) : used > 0 ? 1 : 0
  return (
    <div className="vg-panel" style={{ padding: '10px 12px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '6px' }}>
        <span style={{ color: 'var(--tx2)', fontWeight: 600 }}>{label}</span>
        <span className="font-mono" style={{ color: 'var(--tx0)' }}>{text}</span>
      </div>
      <div className="vg-meter" role="progressbar" aria-label={`${label} usage`} aria-valuenow={Math.round(ratio * 100)} aria-valuemin={0} aria-valuemax={100}>
        <div className={`vg-meter-bar ${meterTone(ratio)}`} style={{ width: `${Math.max(ratio > 0 ? 4 : 0, Math.round(ratio * 100))}%` }} />
      </div>
    </div>
  )
}
