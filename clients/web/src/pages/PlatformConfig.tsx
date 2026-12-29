import { useCallback, useEffect, useMemo, useState } from 'react'
import { apiFetch, formatError, PlatformSettingEntry, PlatformSettingsResponse } from '../api'
import ConfirmDialog from '../components/ConfirmDialog'
import { LoadingSkeleton, StatusBanner } from '../components/UiStates'

export default function PlatformConfig({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [data, setData] = useState<PlatformSettingsResponse | null>(null)
  const [draft, setDraft] = useState<Record<string, unknown>>({})
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [confirmSaveOpen, setConfirmSaveOpen] = useState(false)
  const [pendingHighRiskNotes, setPendingHighRiskNotes] = useState<string[]>([])

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<PlatformSettingsResponse>('/api/v1/settings')
      .then((res) => {
        setData(res)
        const next: Record<string, unknown> = {}
        for (const s of res.settings) {
          next[s.key] = Array.isArray(s.effective_value)
            ? s.effective_value.join(', ')
            : s.effective_value
        }
        setDraft(next)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const grouped = useMemo(() => {
    const out: Record<string, PlatformSettingEntry[]> = {}
    for (const s of data?.settings || []) {
      out[s.category] = out[s.category] || []
      out[s.category].push(s)
    }
    return out
  }, [data])

  const buildUpdates = (): Record<string, unknown> => {
    const updates: Record<string, unknown> = {}
    for (const s of data?.settings || []) {
      const raw = draft[s.key]
      if (s.type === 'bool') updates[s.key] = Boolean(raw)
      else if (s.type === 'int') updates[s.key] = Number(raw)
      else if (s.type === 'float') updates[s.key] = Number(raw)
      else if (s.type === 'string_list') {
        updates[s.key] = String(raw || '')
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean)
      } else updates[s.key] = String(raw || '')
    }
    return updates
  }

  const performSave = async (updates: Record<string, unknown>) => {
    setBusy(true)
    setError('')
    setMsg('')
    try {
      const res = await apiFetch<PlatformSettingsResponse>('/api/v1/settings', {
        method: 'PUT',
        body: JSON.stringify({ updates })
      })
      setData(res)
      const note = 'Saved live Platform Config overrides & synced to mcp-runner.'
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleSaveClick = () => {
    const updates = buildUpdates()
    const risks: string[] = []
    for (const s of data?.settings || []) {
      if (s.high_risk && s.type === 'bool' && typeof s.high_risk_when === 'boolean') {
        if (updates[s.key] === s.high_risk_when && s.effective_value !== s.high_risk_when) {
          risks.push(`${s.label} → ${String(updates[s.key])}`)
        }
      }
    }
    if (risks.length > 0) {
      setPendingHighRiskNotes(risks)
      setConfirmSaveOpen(true)
      return
    }
    void performSave(updates)
  }

  const handleReset = async () => {
    setBusy(true)
    setError('')
    setMsg('')
    try {
      const res = await apiFetch<PlatformSettingsResponse>('/api/v1/settings/reset', { method: 'POST' })
      setData(res)
      const next: Record<string, unknown> = {}
      for (const s of res.settings) {
        next[s.key] = Array.isArray(s.effective_value) ? s.effective_value.join(', ') : s.effective_value
      }
      setDraft(next)
      const note = 'Reset all Platform Config settings back to .env defaults.'
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  if (loading && !data) {
    return <LoadingSkeleton label="Loading runtime platform configuration…" cards={2} rows={4} />
  }
  if (error && !data) {
    return <StatusBanner tone="error" message={error} onRetry={load} />
  }
  if (!data) return null

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Platform Config</h1>
          <p className="vg-page-sub">
            Toggle runtime flags live from the Web UI without editing code or restarting containers. All changes are audited in the SHA-256 ledger.
          </p>
        </div>
        {data.can_edit && (
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <button type="button" disabled={busy} className="vg-btn" onClick={handleReset}>
              Reset to ENV Defaults
            </button>
            <button type="button" disabled={busy} className="vg-btn vg-btn-primary" onClick={handleSaveClick}>
              {busy ? 'Applying…' : 'Save & Apply Live'}
            </button>
          </div>
        )}
      </div>

      <div className="vg-card" style={{ padding: '12px 16px', display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: '8px', fontSize: '0.8125rem' }}>
        <span>
          <strong>Console Gateway:</strong> <code className="font-mono" style={{ color: 'var(--ac)' }}>{window.location.origin}</code> (Nginx gateway exposes port 7100 on LAN; internal DB/NATS/API remain bound to 127.0.0.1).
        </span>
        <span className="vg-pill">Updated: {data.updated_at_wib} · {data.updated_by}</span>
      </div>

      {!data.can_edit && (
        <div className="vg-panel" style={{ padding: '9px 12px', fontSize: '0.8125rem', color: 'var(--tx2)' }}>
          Read-only view: only <strong>admin</strong> users can modify live runtime platform settings (HTTP 403 enforced).
        </div>
      )}

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {Object.entries(grouped).map(([category, items]) => (
        <section key={category} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <h2 className="vg-section-title">{category}</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {items.map((s) => (
              <div
                key={s.key}
                className="vg-panel"
                style={{ padding: '12px 14px', display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}
              >
                <div style={{ flex: '1 1 320px', minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <label htmlFor={`cfg-${s.key}`} style={{ fontWeight: 600, fontSize: '0.875rem', color: 'var(--tx0)' }}>
                      {s.label}
                    </label>
                    <code className="font-mono" style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>{s.env_var}</code>
                    <span className={`vg-pill ${s.overridden ? 'ac' : ''}`}>
                      {s.overridden ? 'Web Override' : 'ENV Default'}
                    </span>
                    {s.high_risk && <span className="vg-pill fair">High Risk</span>}
                  </div>
                  <p style={{ margin: '4px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>{s.description}</p>
                </div>

                <div style={{ minWidth: '210px', display: 'flex', justifyContent: 'flex-end', alignItems: 'center' }}>
                  {s.type === 'bool' && (
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: data.can_edit ? 'pointer' : 'default', fontSize: '0.8125rem', fontWeight: 600 }}>
                      <input
                        id={`cfg-${s.key}`}
                        type="checkbox"
                        disabled={!data.can_edit}
                        checked={Boolean(draft[s.key])}
                        onChange={(e) => setDraft({ ...draft, [s.key]: e.target.checked })}
                      />
                      <span className={`vg-pill ${draft[s.key] ? 'good' : ''}`}>{draft[s.key] ? 'true' : 'false'}</span>
                    </label>
                  )}
                  {(s.type === 'int' || s.type === 'float') && (
                    <input
                      id={`cfg-${s.key}`}
                      type="number"
                      className="vg-input font-mono"
                      disabled={!data.can_edit}
                      min={s.min}
                      max={s.max}
                      step={s.type === 'float' ? '0.1' : '1'}
                      value={String(draft[s.key] ?? '')}
                      onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })}
                    />
                  )}
                  {s.type === 'select' && (
                    <select
                      id={`cfg-${s.key}`}
                      className="vg-select font-mono"
                      disabled={!data.can_edit}
                      value={String(draft[s.key] ?? '')}
                      onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })}
                    >
                      {(s.options || []).map((opt) => <option key={opt} value={opt}>{opt}</option>)}
                    </select>
                  )}
                  {s.type === 'string_list' && (
                    <input
                      id={`cfg-${s.key}`}
                      type="text"
                      className="vg-input font-mono"
                      disabled={!data.can_edit}
                      placeholder="comma, separated, values"
                      value={String(draft[s.key] ?? '')}
                      onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })}
                    />
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      ))}

      <ConfirmDialog
        open={confirmSaveOpen}
        title="Confirm high-risk runtime change"
        message={`You are applying sensitive runtime flag change(s): ${pendingHighRiskNotes.join('; ')}. These take effect immediately and are recorded in the SHA-256 ledger.`}
        confirmLabel="Apply Live Change"
        destructive
        onCancel={() => setConfirmSaveOpen(false)}
        onConfirm={() => {
          setConfirmSaveOpen(false)
          void performSave(buildUpdates())
        }}
      />
    </div>
  )
}
