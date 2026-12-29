import React, { useState } from 'react'
import { apiFetch, CopilotChatResponse, DeepHuntItem, formatError, LedgerVerification } from '../api'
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
      title: 'Agentic-Soc Copilot (Live Bifrost)',
      body: 'Ask questions grounded in live cases, findings, CISA KEV threat intel, and verdict memory. Prefix with "hunt " to launch a real bounded Deep Hunt, or click Verify Ledger.',
      meta: 'Human-on-the-loop · Read/propose only · Strict fail-closed'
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

  const sendPrompt = async (promptText: string) => {
    const q = promptText.trim()
    if (!q) return
    setInput('')
    setBusy(true)
    const userMsg: CopilotMessage = { id: `${Date.now()}-u`, role: 'user', title: 'Operator', body: q }
    const nextHistory = [...messages, userMsg]
    setMessages(nextHistory)

    try {
      if (q.toLowerCase().startsWith('hunt ')) {
        const res = await apiFetch<DeepHuntItem>('/api/v1/hunts/deep', {
          method: 'POST',
          body: JSON.stringify({
            hypothesis: q.slice(5).trim(),
            max_rounds: 1,
            max_tokens: 512,
            budget_usd: 0.0,
            mock_mode: false
          })
        })
        pushMsg({
          role: 'assistant',
          title: `Deep Hunt (${res.stop_reason})`,
          body: res.rounds.map((r) => `R${r.round}: ${r.synthesis}`).join('\n'),
          meta: `${res.model} · ${res.tokens_used} tokens · $${res.spent_usd} · ${res.what_it_cannot_see.length} blind spots`
        })
      } else {
        const historyPayload = nextHistory
          .filter((m) => m.id !== 'welcome')
          .slice(-8)
          .map((m) => ({ role: m.role, content: m.body }))
        const res = await apiFetch<CopilotChatResponse>('/api/v1/copilot/chat', {
          method: 'POST',
          body: JSON.stringify({ messages: historyPayload, max_tokens: 400 })
        })
        pushMsg({
          role: 'assistant',
          title: 'Copilot',
          body: res.reply,
          meta: `${res.model} · ${res.usage.total_tokens} tok · $${res.usage.estimated_usd.toFixed(6)} · ${res.latency_ms} ms · ctx(c=${res.context_counts.cases}, f=${res.context_counts.findings}, ti=${res.context_counts.iocs})`
        })
      }
    } catch (err) {
      pushMsg({ role: 'assistant', title: 'Bifrost Request Failed', body: formatError(err) })
    } finally {
      setBusy(false)
    }
  }

  const submitQuery = async (e: React.FormEvent) => {
    e.preventDefault()
    await sendPrompt(input)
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
          <span className="vg-pill ac" style={{ fontSize: '0.6875rem' }}>Live AI</span>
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
          onClick={() => void sendPrompt('Summarize open cases, recent critical findings, and top CISA KEV items briefly.')}
        >
          <Icon name="cases" size={12} /> Summarize Cases
        </button>
        <button
          type="button"
          className="vg-btn"
          style={{ minHeight: '26px', fontSize: '0.6875rem' }}
          disabled={busy}
          onClick={() => setInput('hunt PowerShell WINWORD')}
        >
          <Icon name="hunt" size={12} /> Real Deep Hunt
        </button>
        {onNavigate && (
          <button
            type="button"
            className="vg-btn"
            style={{ minHeight: '26px', fontSize: '0.6875rem' }}
            onClick={() => onNavigate('cases')}
          >
            Cases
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
        {busy && (
          <div style={{ fontSize: '0.75rem', color: 'var(--tx2)', fontFamily: 'var(--font-mono)', padding: '6px 10px' }}>
            Thinking via Bifrost…
          </div>
        )}
      </div>

      <form onSubmit={submitQuery} style={{ padding: '10px 12px', borderTop: '1px solid var(--ln1)', display: 'flex', gap: '6px' }}>
        <label htmlFor="copilot-input" className="visually-hidden">
          Ask Copilot or prefix with hunt
        </label>
        <input
          id="copilot-input"
          className="vg-input"
          value={input}
          disabled={busy}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask Copilot or type 'hunt ...'"
        />
        <button type="submit" className="vg-btn vg-btn-primary" disabled={busy}>
          Send
        </button>
      </form>
    </aside>
  )
}
