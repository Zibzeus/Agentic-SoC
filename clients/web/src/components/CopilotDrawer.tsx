import React, { useState } from 'react'
import { apiFetch, DeepHuntItem, formatError, LedgerVerification, VerdictMatch } from '../api'
import { Icon } from './Icons'

interface CopilotMessage {
  id: string
  role: 'user' | 'assistant'
  title: string
  body: string
  meta?: string
}

interface CopilotDrawerProps {
  open: boolean
  onClose: () => void
  onNavigate?: (tab: string) => void
}

export default function CopilotDrawer({ open, onClose, onNavigate }: CopilotDrawerProps) {
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [messages, setMessages] = useState<CopilotMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      title: 'Agentic-Soc Copilot',
      body: 'Query System of Learning verdict memory, run a quick zero-cost air-gapped Deep Hunt, or verify the SHA-256 decision ledger directly from any screen.',
      meta: 'Human-on-the-loop · Read/propose only'
    }
  ])

  if (!open) return null

  const pushMsg = (m: Omit<CopilotMessage, 'id'>) =>
    setMessages((prev) => [...prev, { ...m, id: `${Date.now()}-${Math.random()}` }])

  const verifyLedger = async () => {
    setBusy(true)
    pushMsg({ role: 'user', title: 'Command', body: 'Verify SHA-256 decision ledger integrity' })
    try {
      const v = await apiFetch<LedgerVerification>('/api/v1/ledger/verify')
      pushMsg({
        role: 'assistant',
        title: v.valid ? 'Ledger Integrity: INTACT' : 'Ledger Integrity: TAMPERED',
        body: v.message,
        meta: `${v.checked_entries} entries verified`
      })
    } catch (e) {
      pushMsg({ role: 'assistant', title: 'Error', body: formatError(e) })
    } finally {
      setBusy(false)
    }
  }

  const submitQuery = async (e: React.FormEvent) => {
    e.preventDefault()
    const q = input.trim()
    if (!q) return
    setInput('')
    setBusy(true)
    pushMsg({ role: 'user', title: 'Operator', body: q })
    try {
      if (q.toLowerCase().startsWith('hunt ')) {
        const res = await apiFetch<DeepHuntItem>('/api/v1/hunts/deep', {
          method: 'POST',
          body: JSON.stringify({
            hypothesis: q.slice(5).trim(),
            max_rounds: 2,
            max_tokens: 1200,
            budget_usd: 0.0,
            model: 'ollama/qwen2.5:7b',
            mock_mode: true
          })
        })
        pushMsg({
          role: 'assistant',
          title: `Deep Hunt (${res.stop_reason})`,
          body: res.rounds.map((r) => `R${r.round}: ${r.synthesis}`).join('\n'),
          meta: `${res.tokens_used} tokens · $${res.spent_usd} · ${res.what_it_cannot_see.length} blind spots noted`
        })
      } else {
        const matches = await apiFetch<VerdictMatch[]>(
          `/api/v1/memory/recall?q=${encodeURIComponent(q)}&top_k=3`
        )
        pushMsg({
          role: 'assistant',
          title: matches.length ? `Recalled ${matches.length} similar verdict(s)` : 'No prior verdict match',
          body: matches.length
            ? matches
                .map((m) => `• ${m.entity_key} [${m.verdict}] (sim ${m.similarity}): ${m.summary}`)
                .join('\n')
            : 'No historical verdicts matched that query yet. Prefix with "hunt " to run a bounded zero-cost hunt.',
          meta: 'System of Learning · pgvector recall'
        })
      }
    } catch (err) {
      pushMsg({ role: 'assistant', title: 'Request failed', body: formatError(err) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <aside className="vg-copilot" aria-label="Ask Agentic-Soc Copilot">
      <div
        style={{
          height: 'var(--topbar-h)',
          padding: '0 14px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid var(--ln1)'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ color: 'var(--ac)', display: 'inline-flex' }}>
            <Icon name="sparkle" size={16} />
          </span>
          <strong style={{ fontSize: '0.875rem' }}>Ask Agentic-Soc</strong>
          <span className="vg-pill ac" style={{ fontSize: '0.6875rem' }}>Copilot</span>
        </div>
        <button
          type="button"
          className="vg-btn"
          style={{ minHeight: '28px', width: '28px', padding: 0 }}
          onClick={onClose}
          aria-label="Close Copilot"
        >
          <Icon name="close" size={14} />
        </button>
      </div>

      <div style={{ padding: '10px 12px', display: 'flex', gap: '6px', borderBottom: '1px solid var(--ln0)', flexWrap: 'wrap' }}>
        <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '0.6875rem' }} disabled={busy} onClick={verifyLedger}>
          <Icon name="lock" size={12} /> Verify Ledger
        </button>
        <button
          type="button"
          className="vg-btn"
          style={{ minHeight: '26px', fontSize: '0.6875rem' }}
          disabled={busy}
          onClick={() => setInput('hunt PowerShell LSASS lateral')}
        >
          <Icon name="hunt" size={12} /> Draft Deep Hunt
        </button>
        {onNavigate && (
          <button
            type="button"
            className="vg-btn"
            style={{ minHeight: '26px', fontSize: '0.6875rem' }}
            onClick={() => onNavigate('cases')}
          >
            <Icon name="cases" size={12} /> Cases
          </button>
        )}
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: '12px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {messages.map((m) => (
          <div
            key={m.id}
            style={{
              padding: '10px 12px',
              borderRadius: 'var(--r-md)',
              border: `1px solid ${m.role === 'user' ? 'var(--ac-ln)' : 'var(--ln1)'}`,
              background: m.role === 'user' ? 'var(--ac-bg)' : 'var(--bg2)',
              whiteSpace: 'pre-wrap',
              fontSize: '0.8125rem'
            }}
          >
            <div style={{ fontSize: '0.6875rem', fontWeight: 700, textTransform: 'uppercase', color: m.role === 'user' ? 'var(--ac)' : 'var(--tx2)', marginBottom: '4px' }}>
              {m.title}
            </div>
            <div style={{ color: 'var(--tx0)' }}>{m.body}</div>
            {m.meta && <div style={{ marginTop: '6px', fontSize: '0.6875rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>{m.meta}</div>}
          </div>
        ))}
      </div>

      <form onSubmit={submitQuery} style={{ padding: '10px 12px', borderTop: '1px solid var(--ln1)', display: 'flex', gap: '6px' }}>
        <label htmlFor="copilot-input" className="visually-hidden">
          Query verdict memory or prefix with hunt
        </label>
        <input
          id="copilot-input"
          className="vg-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask memory or type 'hunt ...'"
        />
        <button type="submit" className="vg-btn vg-btn-primary" disabled={busy}>
          Run
        </button>
      </form>
    </aside>
  )
}
