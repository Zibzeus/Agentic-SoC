import React, { useEffect, useState } from 'react'
import { AIProviderConfig, apiFetch, FinOpsSummary } from '../api'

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
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    apiFetch<AIProviderConfig>('/api/v1/ai/providers').then(setCfg).catch((e) => setError(String(e)))
    apiFetch<FinOpsSummary>('/api/v1/finops/summary').then(setFinops).catch(() => {})
  }, [])

  if (!cfg) {
    return <div className="vg-card" style={{ padding: '24px', color: 'var(--tx2)' }}>Loading AI provider configuration…</div>
  }

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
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
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
              AI Models &amp; Providers (Bifrost)
            </h1>
            <span className="vg-pill ac" style={{ fontSize: '10px' }}>Bifrost + Vigil Pattern · Apache-2.0</span>
          </div>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
            Configure Ollama air-gapped or cloud API keys and route each agent tier to the right model.
          </p>
        </div>
        <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
          {busy ? 'Saving…' : 'Save AI Settings'}
        </button>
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

      {/* Per-Tier Routing */}
      <section className="vg-card" style={{ padding: '16px 18px' }}>
        <h2 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>Per-Tier Model Routing (FinOps)</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' }}>
          {Object.entries(cfg.tier_models).map(([tier, modelVal]) => (
            <div key={tier}>
              <label htmlFor={`tier-${tier}`} style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: 'var(--tx2)', marginBottom: '4px' }}>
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

      {/* Providers Grid */}
      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: '12px' }}>
        {Object.entries(cfg.providers).map(([pname, p]) => (
          <article key={pname} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ margin: 0, fontSize: '14.5px', fontWeight: 700, textTransform: 'capitalize', color: 'var(--tx0)' }}>{pname}</h2>
              <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--tx1)' }}>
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
              <label htmlFor={`prov-url-${pname}`} style={{ display: 'block', fontSize: '11px', color: 'var(--tx2)', marginBottom: '3px' }}>Base URL</label>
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
                <label htmlFor={`prov-key-${pname}`} style={{ display: 'block', fontSize: '11px', color: 'var(--tx2)', marginBottom: '3px' }}>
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
        <div className="vg-card" style={{ padding: '14px 18px', fontSize: '12px', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>
          FinOps Ledger: calls={finops.total_calls} · tokens={finops.total_tokens} · spend={typeof finops.total_spent_usd === 'number' ? `$${finops.total_spent_usd.toFixed(6)}` : finops.total_spent_usd} · zero-cost={finops.zero_cost_share_pct}%
        </div>
      )}
    </form>
  )
}
