import React, { useCallback, useEffect, useState } from 'react'
import { AIProviderConfig, apiFetch, FinOpsSummary, FinOpsUsageStatus, formatError } from '../api'
import { LoadingSkeleton, StatusBanner } from '../components/UiStates'

const MODEL_OPTIONS = [
  'ollama/qwen2.5:7b',
  'ollama/llama3.1:8b',
  'gpt-4o-mini',
  'gpt-4o',
  'gemini-2.0-flash',
  'claude-3-5-sonnet'
]

const OLLAMA_MODELS = ['ollama/llama3.1:8b', 'ollama/qwen2.5:7b', 'ollama/mistral:7b']

function budgetTone(pct: number, warnPct: number, criticalPct: number): string {
  if (pct >= criticalPct) return 'poor'
  if (pct >= warnPct) return 'fair'
  return 'good'
}

export default function AiModels({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [cfg, setCfg] = useState<AIProviderConfig | null>(null)
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [budget, setBudget] = useState<FinOpsUsageStatus | null>(null)
  const [keysDraft, setKeysDraft] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [savingPolicy, setSavingPolicy] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<AIProviderConfig>('/api/v1/ai/providers'),
      apiFetch<FinOpsSummary>('/api/v1/finops/summary'),
      apiFetch<FinOpsUsageStatus>('/api/v1/finops/policy')
    ])
      .then(([c, fo, bp]) => {
        setCfg(c)
        setFinops(fo)
        setBudget(bp)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!cfg) return
    setError('')
    setBusy(true)
    try {
      const providersPayload: Record<string, Record<string, unknown>> = {}
      for (const [k, v] of Object.entries(cfg.providers)) {
        providersPayload[k] = {
          enabled: v.enabled,
          base_url: v.base_url,
          ...(keysDraft[k] ? { api_key: keysDraft[k] } : {})
        }
      }
      const updated = await apiFetch<AIProviderConfig>('/api/v1/ai/providers', {
        method: 'PUT',
        body: JSON.stringify({
          default_model: cfg.default_model,
          tier_models: cfg.tier_models,
          providers: providersPayload
        })
      })
      setCfg(updated)
      setKeysDraft({})
      const note = `Saved AI provider settings & per-tier routing (${updated.default_model}).`
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const savePolicy = async () => {
    if (!budget) return
    setError('')
    setSavingPolicy(true)
    try {
      const p = budget.policy
      const updated = await apiFetch<FinOpsUsageStatus>('/api/v1/finops/policy', {
        method: 'PUT',
        body: JSON.stringify({
          daily_budget_usd: p.daily_budget_usd,
          monthly_budget_usd: p.monthly_budget_usd,
          daily_token_limit: p.daily_token_limit,
          warn_pct: p.warn_pct,
          critical_pct: p.critical_pct,
          ollama_fallback_enabled: p.ollama_fallback_enabled,
          ollama_fallback_model: p.ollama_fallback_model
        })
      })
      setBudget(updated)
      const note = `Saved FinOps tenant budget policy (status: ${updated.status}).`
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setSavingPolicy(false)
    }
  }

  if (loading && !cfg) {
    return <LoadingSkeleton label="Loading AI provider configuration…" cards={2} rows={3} />
  }

  if (error && !cfg) {
    return <StatusBanner tone="error" message={error} onRetry={load} />
  }

  if (!cfg) return null

  return (
    <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h1 className="vg-page-title">AI Models &amp; Providers (Bifrost)</h1>
            <span className="vg-pill">Bifrost + Vigil Pattern · Apache-2.0</span>
          </div>
          <p className="vg-page-sub">
            Configure Ollama air-gapped or cloud API keys, per-tier routing, and tenant FinOps budget guardrails.
          </p>
        </div>
        <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
          {busy ? 'Saving…' : 'Save AI Settings'}
        </button>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {budget && (
        <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <h2 className="vg-section-title">FinOps Tenant Budget Policy &amp; Ollama Fallback</h2>
              <span className={`vg-pill ${budget.status === 'ok' ? 'good' : budget.status === 'warning' ? 'fair' : 'poor'}`}>
                {budget.status} ({budget.max_pct}%)
              </span>
            </div>
            <button type="button" disabled={savingPolicy} className="vg-btn" onClick={savePolicy}>
              {savingPolicy ? 'Saving Policy…' : 'Save Budget Policy'}
            </button>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
            <BudgetBar
              label="Daily Spend"
              pct={budget.daily_pct}
              tone={budgetTone(budget.daily_pct, budget.policy.warn_pct, budget.policy.critical_pct)}
              detail={`$${budget.daily_spent_usd.toFixed(4)} / $${budget.policy.daily_budget_usd.toFixed(2)}`}
            />
            <BudgetBar
              label="Monthly Spend"
              pct={budget.monthly_pct}
              tone={budgetTone(budget.monthly_pct, budget.policy.warn_pct, budget.policy.critical_pct)}
              detail={`$${budget.monthly_spent_usd.toFixed(4)} / $${budget.policy.monthly_budget_usd.toFixed(2)}`}
            />
            <BudgetBar
              label="Daily Tokens"
              pct={budget.token_pct}
              tone={budgetTone(budget.token_pct, budget.policy.warn_pct, budget.policy.critical_pct)}
              detail={`${budget.daily_tokens_used.toLocaleString()} / ${budget.policy.daily_token_limit.toLocaleString()}`}
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px', alignItems: 'end' }}>
            <div>
              <label htmlFor="fo-daily-usd" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Daily Cap ($)</label>
              <input
                id="fo-daily-usd"
                type="number"
                step="0.5"
                min="0.1"
                className="vg-input"
                value={budget.policy.daily_budget_usd}
                onChange={(e) => setBudget({ ...budget, policy: { ...budget.policy, daily_budget_usd: Number(e.target.value) } })}
              />
            </div>
            <div>
              <label htmlFor="fo-monthly-usd" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Monthly Cap ($)</label>
              <input
                id="fo-monthly-usd"
                type="number"
                step="1"
                min="1"
                className="vg-input"
                value={budget.policy.monthly_budget_usd}
                onChange={(e) => setBudget({ ...budget, policy: { ...budget.policy, monthly_budget_usd: Number(e.target.value) } })}
              />
            </div>
            <div>
              <label htmlFor="fo-daily-tok" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Daily Token Limit</label>
              <input
                id="fo-daily-tok"
                type="number"
                step="1000"
                min="1000"
                className="vg-input"
                value={budget.policy.daily_token_limit}
                onChange={(e) => setBudget({ ...budget, policy: { ...budget.policy, daily_token_limit: Number(e.target.value) } })}
              />
            </div>
            <div>
              <label htmlFor="fo-ollama-model" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Fallback Model</label>
              <select
                id="fo-ollama-model"
                className="vg-select"
                value={budget.policy.ollama_fallback_model}
                onChange={(e) => setBudget({ ...budget, policy: { ...budget.policy, ollama_fallback_model: e.target.value } })}
              >
                {OLLAMA_MODELS.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--tx1)', minHeight: '34px' }}>
              <input
                type="checkbox"
                checked={budget.policy.ollama_fallback_enabled}
                onChange={(e) => setBudget({ ...budget, policy: { ...budget.policy, ollama_fallback_enabled: e.target.checked } })}
              />
              Auto-fallback to Ollama at 100%
            </label>
          </div>
          <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)' }}>
            SSE alerts fire at {budget.policy.warn_pct}% and {budget.policy.critical_pct}%. At 100%, requests route to local Ollama ($0) or fail closed with HTTP 429 if unavailable/disabled.
          </p>
        </section>
      )}

      <section className="vg-card" style={{ padding: '16px 18px' }}>
        <h2 className="vg-section-title" style={{ marginBottom: '12px' }}>Per-Tier Model Routing (FinOps)</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' }}>
          {Object.entries(cfg.tier_models).map(([tier, modelVal]) => (
            <div key={tier}>
              <label htmlFor={`tier-${tier}`} style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: 'var(--tx2)', marginBottom: '4px' }}>
                {tier} Agent Tier
              </label>
              <select
                id={`tier-${tier}`}
                className="vg-select"
                value={modelVal}
                onChange={(e) => setCfg({ ...cfg, tier_models: { ...cfg.tier_models, [tier]: e.target.value } })}
              >
                {MODEL_OPTIONS.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
            </div>
          ))}
        </div>
      </section>

      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: '12px' }}>
        {Object.entries(cfg.providers).map(([pname, p]) => (
          <article key={pname} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ margin: 0, fontSize: '0.9375rem', fontWeight: 700, textTransform: 'capitalize', color: 'var(--tx0)' }}>{pname}</h2>
              <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--tx1)' }}>
                <input
                  type="checkbox"
                  checked={p.enabled}
                  onChange={(e) =>
                    setCfg({
                      ...cfg,
                      providers: { ...cfg.providers, [pname]: { ...p, enabled: e.target.checked } }
                    })
                  }
                />
                Enabled
              </label>
            </div>

            <div>
              <label htmlFor={`prov-url-${pname}`} style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Base URL</label>
              <input
                id={`prov-url-${pname}`}
                type="url"
                className="vg-input"
                value={p.base_url}
                onChange={(e) =>
                  setCfg({
                    ...cfg,
                    providers: { ...cfg.providers, [pname]: { ...p, base_url: e.target.value } }
                  })
                }
              />
            </div>

            {pname !== 'ollama' && (
              <div>
                <label htmlFor={`prov-key-${pname}`} style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>
                  API Key {p.api_key_set && <span style={{ color: 'var(--good)' }}>(saved)</span>}
                </label>
                <input
                  id={`prov-key-${pname}`}
                  type="password"
                  className="vg-input"
                  value={keysDraft[pname] || ''}
                  placeholder={p.api_key_set ? '•••••••• saved — leave blank to keep' : 'sk-...'}
                  onChange={(e) => setKeysDraft({ ...keysDraft, [pname]: e.target.value })}
                />
              </div>
            )}
          </article>
        ))}
      </section>

      {finops && (
        <div className="vg-card" style={{ padding: '14px 18px', fontSize: '0.75rem', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
          FinOps Ledger: calls={finops.total_calls} · tokens={finops.total_tokens} · spend={typeof finops.total_spent_usd === 'number' ? `$${finops.total_spent_usd.toFixed(6)}` : finops.total_spent_usd} · zero-cost={finops.zero_cost_share_pct}%
        </div>
      )}
    </form>
  )
}

function BudgetBar({ label, pct, tone, detail }: { label: string; pct: number; tone: string; detail: string }) {
  const clamped = Math.min(100, Math.max(0, Math.round(pct)))
  return (
    <div className="vg-panel" style={{ padding: '10px 12px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '6px' }}>
        <span style={{ color: 'var(--tx2)', fontWeight: 600 }}>{label}</span>
        <span className="font-mono" style={{ color: 'var(--tx0)' }}>{detail}</span>
      </div>
      <div className="vg-meter" role="progressbar" aria-label={`${label} utilization`} aria-valuenow={clamped} aria-valuemin={0} aria-valuemax={100}>
        <div className={`vg-meter-bar ${tone}`} style={{ width: `${clamped > 0 ? Math.max(4, clamped) : 0}%` }} />
      </div>
    </div>
  )
}
