import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, DetectionRule, DetectionScanResult, downloadFile, formatError } from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const SIGMA_TEMPLATE = `title: Custom SOC Rule
status: experimental
level: high
logsource:
  category: process_creation
detection:
  selection:
    title|contains:
      - suspicious
  condition: selection
`

function sevTone(sev: string): string {
  const s = sev.toLowerCase()
  if (s === 'critical' || s === 'high') return 'poor'
  if (s === 'medium') return 'fair'
  return 'good'
}

export default function DetectionStudio({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [rules, setRules] = useState<DetectionRule[]>([])
  const [scanResult, setScanResult] = useState<DetectionScanResult | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const [form, setForm] = useState({
    name: '',
    rule_type: 'sigma' as 'sigma' | 'yara',
    severity: 'high',
    description: '',
    mitre: '',
    rule_content: SIGMA_TEMPLATE
  })
  const [aiPrompt, setAiPrompt] = useState('')
  const [aiType, setAiType] = useState<'sigma' | 'yara'>('sigma')

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<DetectionRule[]>('/api/v1/detections/rules')
      .then(setRules)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const announce = (note: string) => {
    setMsg(note)
    onNotify?.(note)
  }

  const saveRule = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy('save')
    try {
      const created = await apiFetch<DetectionRule>('/api/v1/detections/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: form.name,
          rule_type: form.rule_type,
          severity: form.severity,
          description: form.description,
          mitre_techniques: form.mitre.split(',').map((s) => s.trim()).filter(Boolean),
          rule_content: form.rule_content
        })
      })
      setForm({ name: '', rule_type: 'sigma', severity: 'high', description: '', mitre: '', rule_content: SIGMA_TEMPLATE })
      announce(`Saved detection rule "${created.name}".`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const generateAiRule = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!aiPrompt.trim()) return
    setError('')
    setBusy('ai')
    try {
      const res = await apiFetch<{ rule_type: 'sigma' | 'yara'; draft_content: string; model: string; latency_ms: number }>(
        '/api/v1/detections/rules/ai-generate',
        { method: 'POST', body: JSON.stringify({ rule_type: aiType, prompt_context: aiPrompt }) }
      )
      setForm((prev) => ({
        ...prev,
        name: prev.name || `AI Draft (${res.rule_type.toUpperCase()})`,
        rule_type: res.rule_type,
        rule_content: res.draft_content
      }))
      announce(`Drafted ${res.rule_type.toUpperCase()} rule via ${res.model} (${res.latency_ms} ms). Review before saving.`)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const scanRule = async (rule: DetectionRule) => {
    setError('')
    setBusy(`scan-${rule.id}`)
    try {
      const res = await apiFetch<DetectionScanResult>(`/api/v1/detections/rules/${encodeURIComponent(rule.id)}/scan`, {
        method: 'POST'
      })
      setScanResult(res)
      announce(`Scanned ${res.scanned_findings} live findings for "${rule.name}": ${res.match_count} match(es).`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const deleteRule = async (rule: DetectionRule) => {
    setError('')
    try {
      await apiFetch(`/api/v1/detections/rules/${encodeURIComponent(rule.id)}`, { method: 'DELETE' })
      announce(`Deleted rule "${rule.name}".`)
      if (scanResult?.rule_id === rule.id) setScanResult(null)
      load()
    } catch (err) {
      setError(formatError(err))
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <h1 className="vg-page-title">Detection Engineering Studio</h1>
          <span className="vg-pill">Sigma &amp; YARA · Bifrost AI</span>
        </div>
        <p className="vg-page-sub">
          Author, AI-draft, export, and live-scan Sigma YAML &amp; YARA rules directly against real findings in PostgreSQL.
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">AI Rule Generator (Live Bifrost)</h2>
        <form onSubmit={generateAiRule} style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div style={{ width: '110px' }}>
            <label htmlFor="ai-rule-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Format</label>
            <select id="ai-rule-type" className="vg-select" value={aiType} onChange={(e) => setAiType(e.target.value as 'sigma' | 'yara')}>
              <option value="sigma">Sigma YAML</option>
              <option value="yara">YARA</option>
            </select>
          </div>
          <div style={{ flex: 1, minWidth: '240px' }}>
            <label htmlFor="ai-rule-prompt" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Threat Behavior / Indicator Context</label>
            <input id="ai-rule-prompt" required className="vg-input" placeholder="e.g. Detect encoded PowerShell spawned from WINWORD.EXE" value={aiPrompt} onChange={(e) => setAiPrompt(e.target.value)} />
          </div>
          <button type="submit" className="vg-btn vg-btn-primary" disabled={busy === 'ai'} style={{ minHeight: '36px' }}>
            {busy === 'ai' ? 'Generating…' : 'Draft Rule with AI'}
          </button>
        </form>
      </section>

      <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">Rule Editor</h2>
        <form onSubmit={saveRule} style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '8px' }}>
            <div>
              <label htmlFor="det-name" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Rule Name</label>
              <input id="det-name" required className="vg-input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Encoded PowerShell" />
            </div>
            <div>
              <label htmlFor="det-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Type</label>
              <select id="det-type" className="vg-select" value={form.rule_type} onChange={(e) => setForm({ ...form, rule_type: e.target.value as 'sigma' | 'yara' })}>
                <option value="sigma">sigma</option>
                <option value="yara">yara</option>
              </select>
            </div>
            <div>
              <label htmlFor="det-sev" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Severity</label>
              <select id="det-sev" className="vg-select" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </div>
            <div>
              <label htmlFor="det-mitre" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>MITRE (comma-sep)</label>
              <input id="det-mitre" className="vg-input" value={form.mitre} onChange={(e) => setForm({ ...form, mitre: e.target.value })} placeholder="T1059.001" />
            </div>
          </div>
          <div>
            <label htmlFor="det-content" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Rule Content (YAML / YARA)</label>
            <textarea
              id="det-content"
              rows={8}
              required
              className="vg-input"
              style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', resize: 'vertical' }}
              value={form.rule_content}
              onChange={(e) => setForm({ ...form, rule_content: e.target.value })}
            />
          </div>
          <div>
            <button type="submit" className="vg-btn vg-btn-primary" disabled={busy === 'save'}>
              {busy === 'save' ? 'Saving…' : 'Save Detection Rule'}
            </button>
          </div>
        </form>
      </section>

      {scanResult && (
        <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
            <h2 className="vg-section-title">Live Scan Results: {scanResult.rule_name}</h2>
            <span className={`vg-pill ${scanResult.match_count > 0 ? 'fair' : 'good'}`}>
              {scanResult.match_count} match(es) / {scanResult.scanned_findings} findings
            </span>
          </div>
          {scanResult.matches.length === 0 ? (
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>No live findings matched this rule.</p>
          ) : (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {scanResult.matches.map((m) => (
                <li key={m.finding_id} className="vg-panel" style={{ padding: '8px 10px', fontSize: '0.75rem', display: 'flex', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                  <span><strong className="font-mono" style={{ color: 'var(--ac)' }}>{m.finding_id}</strong> · {m.title}</span>
                  <span style={{ color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>{m.entity_host || m.entity_ip || '—'} · {m.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {loading && rules.length === 0 ? (
        <LoadingSkeleton label="Loading detection rules…" cards={1} rows={3} />
      ) : rules.length === 0 ? (
        <EmptyState title="No detection rules" description="Save a Sigma or YARA rule above to scan live findings." />
      ) : (
        <section className="vg-card" style={{ padding: '16px 18px', overflowX: 'auto' }}>
          <table style={{ width: '100%', fontSize: '0.8125rem', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Rule</th>
                <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Type</th>
                <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Severity</th>
                <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Matches</th>
                <th style={{ textAlign: 'right', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontWeight: 600, color: 'var(--tx0)' }}>
                    {r.name}
                    {r.mitre_techniques.length > 0 && (
                      <div style={{ fontSize: '0.6875rem', color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>{r.mitre_techniques.join(', ')}</div>
                    )}
                  </td>
                  <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}><span className="vg-pill">{r.rule_type}</span></td>
                  <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}><span className={`vg-pill ${sevTone(r.severity)}`}>{r.severity}</span></td>
                  <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx1)' }}>{r.match_count}</td>
                  <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <button type="button" className="vg-btn vg-btn-primary" disabled={busy === `scan-${r.id}`} onClick={() => scanRule(r)} style={{ marginRight: '6px' }}>
                      {busy === `scan-${r.id}` ? 'Scanning…' : 'Scan Live'}
                    </button>
                    <button
                      type="button"
                      className="vg-btn"
                      onClick={() => downloadFile(`/api/v1/detections/rules/${encodeURIComponent(r.id)}/export`, `${r.id}.${r.rule_type === 'sigma' ? 'yml' : 'yar'}`)}
                      style={{ marginRight: '6px' }}
                    >
                      Export
                    </button>
                    <button type="button" className="vg-btn" onClick={() => deleteRule(r)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  )
}
