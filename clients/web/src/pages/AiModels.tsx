import React, { useCallback, useEffect, useState } from 'react'
import { AIProviderConfig, apiFetch, FinOpsSummary, formatError } from '../api'
import { LoadingSkeleton, StatusBanner } from '../components/UiStates'

const MODEL_OPTIONS = [
  'ollama/qwen2.5:7b',
  'ollama/llama3.1:8b',
  'gpt-4o-mini',
  'gpt-4o',
  'gemini-2.0-flash',
  'claude-3-5-sonnet'
]

export default function AiModels({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [cfg, setCfg] = useState<AIProviderConfig | null>(null)
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [keysDraft, setKeysDraft] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<AIProviderConfig>('/api/v1/ai/providers'),
      apiFetch<FinOpsSummary>('/api/v1/finops/summary')
    ])
      .then(([c, fo]) => {
        setCfg(c)
        setFinops(fo)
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
            Configure Ollama air-gapped or cloud API keys and route each agent tier to the right model.
          </p>
        </div>
        <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
          {busy ? 'Saving…' : 'Save AI Settings'}
        </button>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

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
