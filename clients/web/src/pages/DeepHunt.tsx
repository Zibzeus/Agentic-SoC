import React, { useEffect, useState } from 'react'
import { apiFetch, DeepHuntItem, FinOpsSummary } from '../api'

export default function DeepHunt({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [hunts, setHunts] = useState<DeepHuntItem[]>([])
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [hypothesis, setHypothesis] = useState('')
  const [maxRounds, setMaxRounds] = useState(3)
  const [maxTokens, setMaxTokens] = useState(2000)
  const [budgetUsd, setBudgetUsd] = useState(0)
  const [model, setModel] = useState('ollama/qwen2.5:7b')
  const [mockMode, setMockMode] = useState(true)
  const [selected, setSelected] = useState<DeepHuntItem | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const reload = () => {
    apiFetch<DeepHuntItem[]>('/api/v1/hunts/deep')
      .then((list) => {
        setHunts(list)
        if (!selected && list.length > 0) setSelected(list[0])
      })
      .catch(() => {})
    apiFetch<FinOpsSummary>('/api/v1/finops/summary').then(setFinops).catch(() => {})
  }

  useEffect(() => {
    reload()
  }, [])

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
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
          Bounded Deep Hunt &amp; FinOps Router
        </h1>
        <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
          Hard max rounds, token limit, and $ budget cap enforced before every LLM call.
        </p>
      </div>

      {finops && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '12px' }}>
          <StatCard label="Total LLM Calls" value={finops.total_calls} color="var(--ac)" />
          <StatCard label="Total Tokens" value={finops.total_tokens} color="var(--tx0)" />
          <StatCard
            label="Measured Spend"
            value={typeof finops.total_spent_usd === 'number' ? `$${finops.total_spent_usd.toFixed(6)}` : finops.total_spent_usd}
            color="var(--fair)"
          />
          <StatCard
            label="Zero-Cost Local Share"
            value={typeof finops.zero_cost_share_pct === 'number' ? `${finops.zero_cost_share_pct}%` : finops.zero_cost_share_pct}
            color="var(--good)"
          />
        </div>
      )}

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}

      <form onSubmit={launch} className="vg-card grid gap-3 md:grid-cols-6" style={{ padding: '16px 18px' }}>
        <div className="md:col-span-6">
          <label htmlFor="hunt-hypothesis" style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '4px' }}>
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
          <label htmlFor="hunt-rounds" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Max Rounds</label>
          <input id="hunt-rounds" name="max_rounds" type="number" min={1} max={10} value={maxRounds} onChange={(e) => setMaxRounds(Number(e.target.value))} className="vg-input" />
        </div>
        <div>
          <label htmlFor="hunt-tokens" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Max Tokens</label>
          <input id="hunt-tokens" name="max_tokens" type="number" min={256} max={32000} value={maxTokens} onChange={(e) => setMaxTokens(Number(e.target.value))} className="vg-input" />
        </div>
        <div>
          <label htmlFor="hunt-budget" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Budget Cap ($)</label>
          <input id="hunt-budget" name="budget_usd" type="number" step="0.01" min={0} max={50} value={budgetUsd} onChange={(e) => setBudgetUsd(Number(e.target.value))} className="vg-input" />
        </div>
        <div className="md:col-span-2">
          <label htmlFor="hunt-model" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Model Route</label>
          <select id="hunt-model" name="model" value={model} onChange={(e) => setModel(e.target.value)} className="vg-select">
            <option value="ollama/qwen2.5:7b">ollama/qwen2.5:7b ($0.00 air-gapped)</option>
            <option value="gpt-4o-mini">gpt-4o-mini (FinOps metered)</option>
            <option value="gemini-2.0-flash">gemini-2.0-flash (FinOps metered)</option>
            <option value="claude-3-5-sonnet">claude-3-5-sonnet (FinOps metered)</option>
          </select>
        </div>
        <div style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: '8px' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--tx1)' }}>
            <input type="checkbox" checked={mockMode} onChange={(e) => setMockMode(e.target.checked)} />
            Mock mode
          </label>
        </div>
        <div className="md:col-span-6">
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
            {busy ? 'Running Deep Hunt...' : 'Launch Bounded Deep Hunt'}
          </button>
        </div>
      </form>

      {selected && (
        <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
            <h2 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--tx0)' }}>{selected.hypothesis}</h2>
            <span className="vg-pill fair" style={{ fontFamily: 'var(--font-mono)' }}>
              {selected.stop_reason} · {selected.rounds_completed}/{selected.max_rounds}r · {selected.tokens_used}/{selected.max_tokens} tok · ${selected.spent_usd}/${selected.budget_usd}
            </span>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div style={{ padding: '12px', borderRadius: 'var(--r-md)', border: '1px solid var(--good-ln)', background: 'var(--good-bg)', fontSize: '12px' }}>
              <h3 style={{ margin: '0 0 6px', fontWeight: 700, color: 'var(--good)', fontSize: '12px' }}>What This Checks</h3>
              <ul style={{ margin: 0, paddingInlineStart: '16px', color: 'var(--tx0)' }}>
                {selected.what_this_checks.map((x, i) => <li key={i}>{x}</li>)}
              </ul>
            </div>
            <div style={{ padding: '12px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', fontSize: '12px' }}>
              <h3 style={{ margin: '0 0 6px', fontWeight: 700, color: 'var(--poor)', fontSize: '12px' }}>What It Cannot See</h3>
              <ul style={{ margin: 0, paddingInlineStart: '16px', color: 'var(--tx0)' }}>
                {selected.what_it_cannot_see.map((x, i) => <li key={i}>{x}</li>)}
              </ul>
            </div>
          </div>
          <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {selected.rounds.map((r) => (
              <li key={r.round} className="vg-panel" style={{ padding: '10px 12px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--ac)' }}>
                  <span>Round {r.round} · query='{r.query}'</span>
                  <span style={{ color: 'var(--tx2)' }}>findings={r.matched_findings} · iocs={r.matched_iocs} · tok={r.tokens_used} · ${r.estimated_usd}</span>
                </div>
                <p style={{ margin: '5px 0 0', fontSize: '12.5px', color: 'var(--tx0)' }}>{r.synthesis}</p>
              </li>
            ))}
          </ul>
        </section>
      )}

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
            {hunts.length === 0 ? (
              <tr><td colSpan={7} style={{ color: 'var(--tx3)' }}>No deep hunts executed yet.</td></tr>
            ) : (
              hunts.map((h) => (
                <tr key={h.id}>
                  <th scope="row">
                    <button type="button" onClick={() => setSelected(h)} style={{ background: 'none', border: 'none', padding: 0, color: 'var(--ac)', cursor: 'pointer', textAlign: 'start', fontWeight: 600 }}>
                      {h.hypothesis}
                    </button>
                  </th>
                  <td data-label="Model" className="font-mono" style={{ fontSize: '11.5px' }}>{h.model}</td>
                  <td data-label="Rounds">{h.rounds_completed}/{h.max_rounds}</td>
                  <td data-label="Tokens">{h.tokens_used}/{h.max_tokens}</td>
                  <td data-label="Spend / Cap" className="font-mono" style={{ fontSize: '11.5px' }}>${h.spent_usd}/${h.budget_usd}</td>
                  <td data-label="Stop Reason"><span className="vg-pill fair" style={{ fontSize: '10.5px', fontFamily: 'var(--font-mono)' }}>{h.stop_reason}</span></td>
                  <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '11.5px', color: 'var(--tx2)' }}>{h.created_at_wib}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function StatCard({ label, value, color }: { label: string; value: string | number; color: string }) {
  return (
    <div className="vg-card" style={{ padding: '14px 16px', borderTop: `2px solid ${color}` }}>
      <div style={{ fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--tx2)' }}>{label}</div>
      <div style={{ marginTop: '4px', fontSize: '22px', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>{value}</div>
    </div>
  )
}
