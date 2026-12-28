import { useEffect, useMemo, useRef, useState } from 'react'
import { apiFetch, IntegrationItem, IntegrationTestResult } from '../api'
import { fieldsWithProxy, IntegrationField, IntegrationMetadata } from '../config/integrationCatalog'
import { Icon } from './Icons'

interface IntegrationWizardProps {
  meta: IntegrationMetadata | null
  existing?: IntegrationItem | null
  onClose: () => void
  onSaved: (msg: string) => void
}

const STEPS = ['1. Add connection', '2. Verify a read', '3. Collect & Autonomy']

export default function IntegrationWizard({ meta, existing, onClose, onSaved }: IntegrationWizardProps) {
  const ref = useRef<HTMLDialogElement>(null)
  const [step, setStep] = useState(0)
  const [config, setConfig] = useState<Record<string, unknown>>({})
  const [instanceLabel, setInstanceLabel] = useState('')
  const [proxyOpen, setProxyOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState('')
  const [probe, setProbe] = useState<IntegrationTestResult | null>(null)
  const [showSecrets, setShowSecrets] = useState<Record<string, boolean>>({})

  useEffect(() => {
    const el = ref.current
    if (!el) return
    if (meta && !el.open) {
      setStep(0)
      setError('')
      setProbe(null)
      setInstanceLabel('')
      setProxyOpen(false)
      setConfig(existing ? { ...existing.config } : {})
      el.showModal()
    } else if (!meta && el.open) {
      el.close()
    }
  }, [meta, existing])

  const fields = useMemo(() => (meta ? fieldsWithProxy(meta) : []), [meta])
  const mainFields = fields.filter((f) => !f.section)
  const proxyFields = fields.filter((f) => f.section === 'proxy')

  if (!meta) return null

  const targetId = existing
    ? existing.id
    : instanceLabel.trim()
      ? `${meta.id}-${instanceLabel.trim().toLowerCase().replace(/[^a-z0-9]/g, '')}`
      : meta.id

  const secretsSet = existing?.secrets_set || {}

  const setVal = (name: string, val: unknown) => setConfig((c) => ({ ...c, [name]: val }))

  const runProbe = async (id: string) => {
    setTesting(true)
    try {
      const res = await apiFetch<IntegrationTestResult>(`/api/v1/integrations/${id}/test`, { method: 'POST' })
      setProbe(res)
    } catch (err) {
      setError(String(err))
    } finally {
      setTesting(false)
    }
  }

  const handleSave = async () => {
    setError('')
    setSaving(true)
    try {
      const saved = await apiFetch<IntegrationItem>(`/api/v1/integrations/${targetId}`, {
        method: 'PUT',
        body: JSON.stringify({
          base_id: meta.id,
          name: instanceLabel.trim() ? `${meta.name} · ${instanceLabel.trim()}` : meta.name,
          category: meta.category,
          transport: meta.transport,
          enabled: existing ? existing.enabled : true,
          config
        })
      })
      setStep(1)
      await runProbe(saved.id)
      onSaved(`Saved integration '${saved.name}'.`)
    } catch (err) {
      setError(String(err))
    } finally {
      setSaving(false)
    }
  }

  const renderField = (f: IntegrationField) => {
    const val = config[f.name] ?? f.default ?? ''
    const isSavedSecret = secretsSet[f.name] === true
    const id = `wiz-${f.name}`

    if (f.type === 'boolean') {
      return (
        <label key={f.name} htmlFor={id} style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', color: 'var(--tx1)' }}>
          <input id={id} type="checkbox" checked={Boolean(val)} onChange={(e) => setVal(f.name, e.target.checked)} />
          {f.label}
        </label>
      )
    }
    if (f.type === 'select') {
      return (
        <div key={f.name}>
          <label htmlFor={id} style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '4px' }}>{f.label}</label>
          <select id={id} className="vg-select" value={String(val)} onChange={(e) => setVal(f.name, e.target.value)}>
            {(f.options || []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        </div>
      )
    }
    if (f.type === 'password') {
      const visible = Boolean(showSecrets[f.name])
      return (
        <div key={f.name}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
            <label htmlFor={id} style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--tx1)' }}>
              {f.label} {f.required && !isSavedSecret && <span aria-hidden="true">*</span>}
            </label>
            <button
              type="button"
              aria-pressed={visible}
              onClick={() => setShowSecrets((s) => ({ ...s, [f.name]: !visible }))}
              style={{ background: 'none', border: 'none', padding: 0, fontSize: '11px', color: 'var(--ac)', cursor: 'pointer' }}
            >
              {visible ? 'Hide' : 'Show'}
            </button>
          </div>
          <input
            id={id}
            type={visible ? 'text' : 'password'}
            className="vg-input"
            value={String(val)}
            placeholder={isSavedSecret ? '•••••••• saved — leave blank to keep' : f.placeholder}
            onChange={(e) => setVal(f.name, e.target.value)}
          />
        </div>
      )
    }
    return (
      <div key={f.name}>
        <label htmlFor={id} style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '4px' }}>
          {f.label} {f.required && <span aria-hidden="true">*</span>}
        </label>
        <input
          id={id}
          type={f.type === 'number' ? 'number' : f.type === 'url' ? 'url' : 'text'}
          className="vg-input"
          value={String(val)}
          placeholder={f.placeholder}
          onChange={(e) => setVal(f.name, f.type === 'number' ? Number(e.target.value) : e.target.value)}
        />
      </div>
    )
  }

  return (
    <dialog
      ref={ref}
      aria-labelledby="wiz-title"
      onClose={onClose}
      style={{
        margin: '0 0 0 auto',
        height: '100dvh',
        maxHeight: '100dvh',
        maxInlineSize: 'min(96dvw, 31rem)',
        borderRadius: '14px 0 0 14px'
      }}
    >
      <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
        {/* Header */}
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--ln1)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0 }}>
            <div style={{ width: '36px', height: '36px', borderRadius: '9px', background: 'var(--bg2)', border: '1px solid var(--ln1)', display: 'grid', placeItems: 'center', flexShrink: 0 }}>
              {meta.logo ? <img src={meta.logo} alt="" style={{ width: '22px', height: '22px', objectFit: 'contain' }} /> : <Icon name="sources" size={18} />}
            </div>
            <div style={{ minWidth: 0 }}>
              <h1 id="wiz-title" style={{ margin: 0, fontSize: '15.5px', fontWeight: 700, color: 'var(--tx0)' }}>
                {existing ? existing.name : meta.name}
              </h1>
              <div style={{ fontSize: '11px', color: 'var(--tx2)' }}>
                {meta.category} · {meta.transport} {meta.license ? `· ${meta.license}` : ''}
              </div>
            </div>
          </div>
          <button type="button" className="vg-btn" style={{ width: '30px', minHeight: '30px', padding: 0 }} onClick={onClose} aria-label="Close wizard">
            <Icon name="close" size={15} />
          </button>
        </div>

        {/* Stepper */}
        <div role="tablist" aria-label="Setup steps" style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '4px', padding: '10px 20px', borderBottom: '1px solid var(--ln0)', background: 'var(--bg2)' }}>
          {STEPS.map((label, i) => (
            <button
              key={label}
              type="button"
              role="tab"
              aria-selected={step === i}
              onClick={() => setStep(i)}
              style={{
                padding: '6px 4px',
                borderRadius: '6px',
                border: `1px solid ${step === i ? 'var(--ac-ln)' : 'transparent'}`,
                background: step === i ? 'var(--ac-bg)' : 'transparent',
                color: step === i ? 'var(--ac)' : 'var(--tx2)',
                fontSize: '10.5px',
                fontWeight: 600,
                cursor: 'pointer'
              }}
            >
              {label}
            </button>
          ))}
        </div>

        {/* Body */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {error && (
            <div role="alert" style={{ padding: '10px 12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12px' }}>
              {error}
            </div>
          )}

          {step === 0 && (
            <>
              <p style={{ margin: 0, fontSize: '12.5px', color: 'var(--tx2)' }}>{meta.description}</p>
              {!existing && (
                <div>
                  <label htmlFor="wiz-instance" style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '4px' }}>
                    Instance label (optional — for multiple tenants/accounts)
                  </label>
                  <input id="wiz-instance" className="vg-input" value={instanceLabel} onChange={(e) => setInstanceLabel(e.target.value)} placeholder="e.g. prod, jakarta" />
                </div>
              )}

              {mainFields.map(renderField)}

              {proxyFields.length > 0 && (
                <div className="vg-panel" style={{ overflow: 'hidden' }}>
                  <button
                    type="button"
                    aria-expanded={proxyOpen}
                    onClick={() => setProxyOpen((o) => !o)}
                    style={{ width: '100%', padding: '10px 12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: 'transparent', border: 'none', color: 'var(--tx1)', fontSize: '12px', fontWeight: 600, cursor: 'pointer' }}
                  >
                    <span>Network / Proxy (optional)</span>
                    <span>{proxyOpen ? '−' : '+'}</span>
                  </button>
                  {proxyOpen && (
                    <div style={{ padding: '0 12px 12px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      {proxyFields.map(renderField)}
                    </div>
                  )}
                </div>
              )}

              <div className="vg-panel" style={{ padding: '10px 12px', fontSize: '11.5px', color: 'var(--tx2)' }}>
                <strong style={{ color: 'var(--good)' }}>Security note:</strong> Secrets are split from config, never returned in API responses (booleans only), and egress probes obey the anti-SSRF allowlist.
              </div>
            </>
          )}

          {step === 1 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <p style={{ margin: 0, fontSize: '13px', color: 'var(--tx1)' }}>
                Runs an SSRF-safe connectivity &amp; policy check against <code style={{ color: 'var(--ac)' }}>{targetId}</code>.
              </p>
              {testing && <div className="vg-panel" style={{ padding: '12px', color: 'var(--ac)' }}>Testing connection…</div>}
              {probe && (
                <div
                  role="status"
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--r-md)',
                    border: `1px solid ${probe.success ? 'var(--good-ln)' : 'var(--poor-ln)'}`,
                    background: probe.success ? 'var(--good-bg)' : 'var(--poor-bg)',
                    color: probe.success ? 'var(--good)' : 'var(--poor)',
                    fontSize: '12.5px'
                  }}
                >
                  <div style={{ fontWeight: 700 }}>{probe.success ? '✓ Verification Passed' : '✗ Verification Failed'}</div>
                  <div style={{ marginTop: '4px', color: 'var(--tx0)' }}>{probe.message}</div>
                  <div style={{ marginTop: '6px', fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--tx2)' }}>
                    health={probe.health_state} · {probe.tested_at_wib}
                  </div>
                </div>
              )}
              <button type="button" className="vg-btn" disabled={testing} onClick={() => runProbe(targetId)} style={{ alignSelf: 'flex-start' }}>
                Re-run verification
              </button>
            </div>
          )}

          {step === 2 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '13px', color: 'var(--tx1)' }}>
              <p style={{ margin: 0 }}>
                SIEM / Data Lake integrations (including <strong>RastroSOC</strong>) are mirrored into Federation sources automatically.
              </p>
              <div className="vg-panel" style={{ padding: '12px', fontSize: '12px', color: 'var(--tx2)' }}>
                Default autonomy tier stays conservative (<code style={{ color: 'var(--ac)' }}>enrich_triage</code>). Destructive containment always waits for <strong>4-Eyes</strong> human approval.
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div style={{ padding: '12px 20px', borderTop: '1px solid var(--ln1)', display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
          <button type="button" className="vg-btn" onClick={onClose} disabled={saving}>
            {step === 0 ? 'Cancel' : 'Close'}
          </button>
          {step === 0 && (
            <button type="button" className="vg-btn vg-btn-primary" onClick={handleSave} disabled={saving}>
              {saving ? 'Saving…' : 'Save and verify'}
            </button>
          )}
        </div>
      </div>
    </dialog>
  )
}
