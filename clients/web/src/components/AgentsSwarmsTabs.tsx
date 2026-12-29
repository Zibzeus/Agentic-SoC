import React, { useCallback, useEffect, useState } from 'react'
import {
  AgentSkillItem,
  AgentSwarmItem,
  apiFetch,
  CaseItem,
  CuratedSkillItem,
  CustomAgentItem,
  Finding,
  formatError,
  SkillAuditResult,
  SkillPreviewResponse,
  SwarmRunItem
} from '../api'
import { Icon } from './Icons'
import { EmptyState } from './UiStates'

interface SharedProps {
  agents: CustomAgentItem[]
  skills: AgentSkillItem[]
  onReload: () => void
  onNotify: (msg: string) => void
  onError: (msg: string) => void
}

export function CustomAgentsPanel({ agents, skills, onReload, onNotify, onError }: SharedProps) {
  const [name, setName] = useState('')
  const [tier, setTier] = useState<'L1' | 'L2' | 'L3'>('L2')
  const [autonomyCap, setAutonomyCap] = useState('enrich_triage')
  const [modelOverride, setModelOverride] = useState('')
  const [description, setDescription] = useState('')
  const [systemPrompt, setSystemPrompt] = useState('')
  const [toolsCsv, setToolsCsv] = useState('list_findings,recall_verdicts')
  const [selectedSkills, setSelectedSkills] = useState<string[]>([])
  const [editingSkillsFor, setEditingSkillsFor] = useState<CustomAgentItem | null>(null)
  const [attachDraft, setAttachDraft] = useState<string[]>([])
  const [busy, setBusy] = useState(false)

  const createAgent = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setBusy(true)
    onError('')
    try {
      const created = await apiFetch<CustomAgentItem>('/api/v1/agents/custom', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          tier,
          autonomy_cap: autonomyCap,
          model_override: modelOverride.trim(),
          description: description.trim(),
          system_prompt: systemPrompt.trim(),
          tools: toolsCsv.split(',').map((t) => t.trim()).filter(Boolean),
          skill_ids: selectedSkills
        })
      })
      setName('')
      setDescription('')
      setSystemPrompt('')
      setModelOverride('')
      setSelectedSkills([])
      onNotify(`Created custom agent '${created.name}' (${created.id}).`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const removeAgent = async (a: CustomAgentItem) => {
    setBusy(true)
    onError('')
    try {
      await apiFetch(`/api/v1/agents/custom/${encodeURIComponent(a.id)}`, { method: 'DELETE' })
      onNotify(`Deleted custom agent '${a.name}'.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const saveAttachedSkills = async () => {
    if (!editingSkillsFor) return
    setBusy(true)
    onError('')
    try {
      await apiFetch(`/api/v1/agents/custom/${encodeURIComponent(editingSkillsFor.id)}/skills`, {
        method: 'PUT',
        body: JSON.stringify({ skill_ids: attachDraft })
      })
      onNotify(`Updated skills attached to '${editingSkillsFor.name}'.`)
      setEditingSkillsFor(null)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const toggleIn = (list: string[], id: string, setter: (v: string[]) => void) => {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id])
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <form onSubmit={createAgent} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">Create Custom Agent</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '8px' }}>
          <input className="vg-input" required placeholder="Agent name (e.g. Cloud IAM Hunter)" value={name} onChange={(e) => setName(e.target.value)} />
          <select className="vg-select" aria-label="Agent tier" value={tier} onChange={(e) => setTier(e.target.value as 'L1' | 'L2' | 'L3')}>
            <option value="L1">L1 (Fast Triage)</option>
            <option value="L2">L2 (Investigator / Hunter)</option>
            <option value="L3">L3 (Responder / Coordinator)</option>
          </select>
          <select className="vg-select" aria-label="Autonomy cap" value={autonomyCap} onChange={(e) => setAutonomyCap(e.target.value)}>
            <option value="observe">observe</option>
            <option value="enrich_triage">enrich_triage</option>
            <option value="propose_response">propose_response</option>
          </select>
          <input className="vg-input font-mono" placeholder="Model override (optional)" value={modelOverride} onChange={(e) => setModelOverride(e.target.value)} />
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '8px' }}>
          <input className="vg-input" placeholder="Short description" value={description} onChange={(e) => setDescription(e.target.value)} />
          <input className="vg-input font-mono" placeholder="Tools (comma-separated)" value={toolsCsv} onChange={(e) => setToolsCsv(e.target.value)} />
        </div>
        <textarea className="vg-input" rows={2} placeholder="System prompt & epistemic rules…" value={systemPrompt} onChange={(e) => setSystemPrompt(e.target.value)} />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--tx2)', fontWeight: 600 }}>Attach Skills:</span>
          {skills.filter((s) => s.enabled).map((s) => (
            <label key={s.id} className="vg-pill" style={{ cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
              <input type="checkbox" checked={selectedSkills.includes(s.id)} onChange={() => toggleIn(selectedSkills, s.id, setSelectedSkills)} />
              {s.name}
            </label>
          ))}
        </div>
        <div>
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
            {busy ? 'Creating…' : '+ Add Custom Agent'}
          </button>
        </div>
      </form>

      {editingSkillsFor && (
        <div className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px', borderColor: 'var(--ac-ln)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 className="vg-section-title">Manage Skills for {editingSkillsFor.name}</h3>
            <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => setEditingSkillsFor(null)}>Cancel</button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            {skills.map((s) => (
              <label key={s.id} className="vg-panel" style={{ padding: '6px 10px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem' }}>
                <input type="checkbox" checked={attachDraft.includes(s.id)} onChange={() => toggleIn(attachDraft, s.id, setAttachDraft)} />
                <span><strong>{s.name}</strong> ({s.category})</span>
              </label>
            ))}
          </div>
          <div>
            <button type="button" disabled={busy} className="vg-btn vg-btn-primary" onClick={saveAttachedSkills}>
              Save Attached Skills
            </button>
          </div>
        </div>
      )}

      <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {agents.map((a) => (
          <article key={a.id} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
              <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>
                <span style={{ color: 'var(--ac)', display: 'inline-flex' }}><Icon name="bot" size={14} /></span>
                {a.name}
              </h3>
              <span className="vg-pill good">{a.tier}</span>
            </div>
            <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)' }}>{a.description || 'No description provided.'}</p>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
              {a.skills.length === 0 ? (
                <span style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>No skills attached</span>
              ) : (
                a.skills.map((s) => <span key={s.id} className="vg-pill ac" style={{ fontSize: '0.6875rem' }}>{s.name}</span>)
              )}
            </div>
            <div style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
              {a.is_builtin ? 'built-in' : 'custom'} · cap: {a.autonomy_cap} · {a.tools.length} tools
            </div>
            <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: 'auto' }}>
              <button
                type="button"
                className="vg-btn"
                style={{ minHeight: '26px', fontSize: '0.72rem' }}
                onClick={() => { setEditingSkillsFor(a); setAttachDraft(a.skill_ids) }}
              >
                Manage Skills
              </button>
              {!a.is_builtin && (
                <button type="button" disabled={busy} className="vg-btn vg-btn-danger" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => removeAgent(a)}>
                  Delete
                </button>
              )}
            </div>
          </article>
        ))}
      </div>
    </div>
  )
}

export function SkillsLibraryPanel({
  skills,
  onReload,
  onNotify,
  onError
}: {
  skills: AgentSkillItem[]
  onReload: () => void
  onNotify: (msg: string) => void
  onError: (msg: string) => void
}) {
  const [name, setName] = useState('')
  const [category, setCategory] = useState('investigation')
  const [description, setDescription] = useState('')
  const [instructions, setInstructions] = useState('')
  const [toolsCsv, setToolsCsv] = useState('')
  const [catalog, setCatalog] = useState<CuratedSkillItem[]>([])
  const [importUrl, setImportUrl] = useState('')
  const [importMd, setImportMd] = useState('')
  const [preview, setPreview] = useState<SkillPreviewResponse | null>(null)
  const [auditMap, setAuditMap] = useState<Record<string, SkillAuditResult>>({})
  const [busy, setBusy] = useState(false)

  const loadCatalog = useCallback(() => {
    apiFetch<CuratedSkillItem[]>('/api/v1/skills/catalog')
      .then(setCatalog)
      .catch((err) => onError(formatError(err)))
  }, [onError])

  useEffect(() => {
    loadCatalog()
  }, [loadCatalog, skills.length])

  const createSkill = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setBusy(true)
    onError('')
    try {
      const created = await apiFetch<AgentSkillItem>('/api/v1/skills', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          category,
          description: description.trim(),
          instructions: instructions.trim(),
          required_tools: toolsCsv.split(',').map((t) => t.trim()).filter(Boolean)
        })
      })
      setName('')
      setDescription('')
      setInstructions('')
      setToolsCsv('')
      onNotify(`Created skill '${created.name}'.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const installCatalogSkill = async (slug: string, label: string) => {
    setBusy(true)
    onError('')
    try {
      const res = await apiFetch<{ skill: AgentSkillItem; already_installed: boolean }>('/api/v1/skills/import', {
        method: 'POST',
        body: JSON.stringify({ catalog_slug: slug })
      })
      onNotify(res.already_installed ? `Skill '${label}' is already installed.` : `Installed curated skill '${label}'.`)
      onReload()
      loadCatalog()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const runPreview = async () => {
    setBusy(true)
    onError('')
    setPreview(null)
    try {
      const body = importUrl.trim() ? { github_url: importUrl.trim() } : { raw_markdown: importMd }
      const res = await apiFetch<SkillPreviewResponse>('/api/v1/skills/preview', {
        method: 'POST',
        body: JSON.stringify(body)
      })
      setPreview(res)
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const confirmImport = async () => {
    if (!preview || !preview.audit.passed) return
    setBusy(true)
    onError('')
    try {
      const body = importUrl.trim() ? { github_url: importUrl.trim() } : { raw_markdown: importMd }
      const res = await apiFetch<{ skill: AgentSkillItem }>('/api/v1/skills/import', {
        method: 'POST',
        body: JSON.stringify(body)
      })
      setPreview(null)
      setImportUrl('')
      setImportMd('')
      onNotify(`Imported skill '${res.skill.name}' after security audit.`)
      onReload()
      loadCatalog()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const auditSkill = async (s: AgentSkillItem) => {
    setBusy(true)
    onError('')
    try {
      const res = await apiFetch<SkillAuditResult>(`/api/v1/skills/${encodeURIComponent(s.id)}/audit`, { method: 'POST' })
      setAuditMap((prev) => ({ ...prev, [s.id]: res }))
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const toggleSkill = async (s: AgentSkillItem) => {
    setBusy(true)
    onError('')
    try {
      await apiFetch(`/api/v1/skills/${encodeURIComponent(s.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !s.enabled })
      })
      onNotify(`Skill '${s.name}' ${!s.enabled ? 'enabled' : 'disabled'}.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const removeSkill = async (s: AgentSkillItem) => {
    setBusy(true)
    onError('')
    try {
      await apiFetch(`/api/v1/skills/${encodeURIComponent(s.id)}`, { method: 'DELETE' })
      onNotify(`Deleted skill '${s.name}'.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const verdictTone = (v: string) => (v === 'pass' ? 'good' : v === 'warn' ? 'fair' : 'poor')

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <section className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
          <h2 className="vg-section-title">Curated SOC Skills Catalog</h2>
          <span className="vg-pill ac">AAS + lauren-poteto-rules · MIT</span>
        </div>
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          {catalog.map((c) => (
            <article key={c.slug} className="vg-panel" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '6px', alignItems: 'flex-start' }}>
                <strong style={{ fontSize: '0.8rem', color: 'var(--tx0)' }}>{c.name}</strong>
                <span className="vg-pill" style={{ fontSize: '0.65rem' }}>{c.category}</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.72rem', color: 'var(--tx2)' }}>{c.description}</p>
              <div style={{ fontSize: '0.65rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>{c.origin}</div>
              <div style={{ marginTop: 'auto' }}>
                {c.installed ? (
                  <span className="vg-pill good">Installed</span>
                ) : (
                  <button type="button" disabled={busy} className="vg-btn vg-btn-primary" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => installCatalogSkill(c.slug, c.name)}>
                    1-Click Install
                  </button>
                )}
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
          <h2 className="vg-section-title">Import SKILL.md (Security Audit &amp; Plan Preview)</h2>
          <span className="vg-pill fair">GitHub HTTPS Only · 128 KB Cap</span>
        </div>
        <input
          className="vg-input font-mono"
          type="url"
          placeholder="https://github.com/unicodef1wn/lauren-poteto-rules/blob/main/SKILL.md"
          value={importUrl}
          onChange={(e) => setImportUrl(e.target.value)}
        />
        <textarea
          className="vg-input font-mono"
          rows={3}
          placeholder="Or paste raw SKILL.md (YAML frontmatter + Markdown body)…"
          value={importMd}
          onChange={(e) => setImportMd(e.target.value)}
        />
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" disabled={busy || (!importUrl.trim() && !importMd.trim())} className="vg-btn" onClick={runPreview}>
            Audit &amp; Preview Plan
          </button>
          {preview && (
            <button type="button" disabled={busy || !preview.audit.passed} className="vg-btn vg-btn-primary" onClick={confirmImport}>
              Confirm Import
            </button>
          )}
        </div>
        {preview && (
          <div className="vg-panel" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '0.75rem' }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
              <span className={`vg-pill ${verdictTone(preview.audit.verdict)}`}>
                Audit: {preview.audit.verdict} (risk {preview.audit.risk_score}/100)
              </span>
              <strong>{preview.parsed.name}</strong>
              <span className="font-mono" style={{ color: 'var(--tx3)' }}>{preview.parsed.category} · {preview.source_ref}</span>
            </div>
            {preview.audit.findings.map((f, idx) => (
              <div key={idx} style={{ color: f.severity === 'critical' ? 'var(--poor)' : 'var(--fair)' }}>
                [{f.severity}] {f.category}: {f.message} {f.evidence && <code className="font-mono">({f.evidence})</code>}
              </div>
            ))}
          </div>
        )}
      </section>

      <form onSubmit={createSkill} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">Add Reusable SOC Skill (Manual)</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
          <input className="vg-input" required placeholder="Skill name (e.g. CloudTrail Pivot)" value={name} onChange={(e) => setName(e.target.value)} />
          <select className="vg-select" aria-label="Skill category" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="triage">triage</option>
            <option value="investigation">investigation</option>
            <option value="hunting">hunting</option>
            <option value="intel">intel</option>
            <option value="reporting">reporting</option>
            <option value="general">general</option>
          </select>
          <input className="vg-input font-mono" placeholder="Required tools (comma-separated)" value={toolsCsv} onChange={(e) => setToolsCsv(e.target.value)} />
        </div>
        <input className="vg-input" placeholder="Short description" value={description} onChange={(e) => setDescription(e.target.value)} />
        <textarea className="vg-input" rows={2} placeholder="Reusable skill instructions injected into attached agents…" value={instructions} onChange={(e) => setInstructions(e.target.value)} />
        <div>
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
            {busy ? 'Adding…' : '+ Add Skill'}
          </button>
        </div>
      </form>

      <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {skills.map((s) => {
          const aud = auditMap[s.id]
          return (
            <article key={s.id} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                <h3 style={{ margin: 0, fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>{s.name}</h3>
                <span className={`vg-pill ${s.enabled ? 'good' : ''}`}>{s.enabled ? s.category : 'disabled'}</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)' }}>{s.description}</p>
              <div className="vg-panel" style={{ padding: '7px 9px', fontSize: '0.72rem', color: 'var(--tx1)' }}>
                {s.instructions || 'No instructions.'}
              </div>
              {aud && (
                <div className={`vg-pill ${verdictTone(aud.verdict)}`} style={{ alignSelf: 'flex-start', fontFamily: 'var(--font-mono)' }}>
                  audit: {aud.verdict} (risk {aud.risk_score})
                </div>
              )}
              <div style={{ display: 'flex', gap: '6px', marginTop: 'auto', flexWrap: 'wrap' }}>
                <button type="button" disabled={busy} className="vg-btn" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => auditSkill(s)}>
                  Audit
                </button>
                <button type="button" disabled={busy} className="vg-btn" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => toggleSkill(s)}>
                  {s.enabled ? 'Disable' : 'Enable'}
                </button>
                {!s.is_builtin && (
                  <button type="button" disabled={busy} className="vg-btn vg-btn-danger" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => removeSkill(s)}>
                    Delete
                  </button>
                )}
              </div>
            </article>
          )
        })}
      </div>
    </div>
  )
}

export function AgentSwarmsPanel({
  agents,
  swarms,
  runs,
  cases,
  findings,
  onReload,
  onNotify,
  onError
}: {
  agents: CustomAgentItem[]
  swarms: AgentSwarmItem[]
  runs: SwarmRunItem[]
  cases: CaseItem[]
  findings: Finding[]
  onReload: () => void
  onNotify: (msg: string) => void
  onError: (msg: string) => void
}) {
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [coordinatorId, setCoordinatorId] = useState('')
  const [memberIds, setMemberIds] = useState<string[]>([])
  const [budgetUsd, setBudgetUsd] = useState(1.0)
  const [targetType, setTargetType] = useState<'case' | 'finding'>('case')
  const [targetId, setTargetId] = useState('')
  const [objective, setObjective] = useState('')
  const [busy, setBusy] = useState(false)

  const effectiveCoord = coordinatorId || agents[0]?.id || ''
  const effectiveTarget = targetId || (targetType === 'case' ? cases[0]?.id : findings[0]?.id) || ''

  const createSwarm = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !effectiveCoord) return
    setBusy(true)
    onError('')
    try {
      const created = await apiFetch<AgentSwarmItem>('/api/v1/swarms', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim(),
          coordinator_agent_id: effectiveCoord,
          member_agent_ids: memberIds,
          max_rounds: 2,
          budget_usd: budgetUsd
        })
      })
      setName('')
      setDescription('')
      setMemberIds([])
      onNotify(`Created Agent Swarm '${created.name}'.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const launchSwarm = async (sw: AgentSwarmItem) => {
    if (!effectiveTarget) {
      onError('Select a target Case or Finding first.')
      return
    }
    setBusy(true)
    onError('')
    try {
      const run = await apiFetch<SwarmRunItem>(`/api/v1/swarms/${encodeURIComponent(sw.id)}/run`, {
        method: 'POST',
        body: JSON.stringify({
          target_type: targetType,
          target_id: effectiveTarget,
          objective: objective.trim() || sw.description || 'Parallel epistemic triage'
        })
      })
      onNotify(`Swarm '${sw.name}' completed run ${run.id} (${run.member_outputs.length} agents).`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const removeSwarm = async (sw: AgentSwarmItem) => {
    setBusy(true)
    onError('')
    try {
      await apiFetch(`/api/v1/swarms/${encodeURIComponent(sw.id)}`, { method: 'DELETE' })
      onNotify(`Deleted swarm '${sw.name}'.`)
      onReload()
    } catch (err) {
      onError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <form onSubmit={createSwarm} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <h2 className="vg-section-title">Create Agent Swarm</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
          <input className="vg-input" required placeholder="Swarm name (e.g. Incident Strike Team)" value={name} onChange={(e) => setName(e.target.value)} />
          <select className="vg-select" aria-label="Coordinator agent" value={effectiveCoord} onChange={(e) => setCoordinatorId(e.target.value)}>
            {agents.map((a) => <option key={a.id} value={a.id}>Coord: {a.name} ({a.tier})</option>)}
          </select>
          <input className="vg-input" type="number" step="0.5" min="0.1" max="50" aria-label="Swarm budget USD" value={budgetUsd} onChange={(e) => setBudgetUsd(Number(e.target.value))} />
        </div>
        <input className="vg-input" placeholder="Swarm objective / description" value={description} onChange={(e) => setDescription(e.target.value)} />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--tx2)', fontWeight: 600 }}>Member Agents:</span>
          {agents.map((a) => (
            <label key={a.id} className="vg-pill" style={{ cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
              <input
                type="checkbox"
                checked={memberIds.includes(a.id)}
                onChange={() => setMemberIds((prev) => prev.includes(a.id) ? prev.filter((x) => x !== a.id) : [...prev, a.id])}
              />
              {a.name} ({a.tier})
            </label>
          ))}
        </div>
        <div>
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
            {busy ? 'Creating…' : '+ Create Swarm'}
          </button>
        </div>
      </form>

      <div className="vg-card" style={{ padding: '12px 16px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px', alignItems: 'end' }}>
        <div>
          <label htmlFor="sw-ttype" style={{ display: 'block', fontSize: '0.72rem', color: 'var(--tx2)', marginBottom: '2px' }}>Launch Target Type</label>
          <select id="sw-ttype" className="vg-select" value={targetType} onChange={(e) => { setTargetType(e.target.value as 'case' | 'finding'); setTargetId('') }}>
            <option value="case">Case ({cases.length})</option>
            <option value="finding">Finding ({findings.length})</option>
          </select>
        </div>
        <div>
          <label htmlFor="sw-tid" style={{ display: 'block', fontSize: '0.72rem', color: 'var(--tx2)', marginBottom: '2px' }}>Target ID</label>
          <input id="sw-tid" className="vg-input font-mono" value={effectiveTarget} onChange={(e) => setTargetId(e.target.value)} placeholder="case-... or finding-..." />
        </div>
        <div>
          <label htmlFor="sw-obj" style={{ display: 'block', fontSize: '0.72rem', color: 'var(--tx2)', marginBottom: '2px' }}>Objective (optional)</label>
          <input id="sw-obj" className="vg-input" value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Determine root cause & IOC overlap" />
        </div>
      </div>

      {swarms.length === 0 ? (
        <EmptyState title="No Agent Swarms configured" description="Create a swarm above with 1 Coordinator and multiple specialist agents." />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {swarms.map((sw) => (
            <article key={sw.id} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                <h3 style={{ margin: 0, fontSize: '0.9rem', fontWeight: 700, color: 'var(--tx0)' }}>{sw.name}</h3>
                <span className="vg-pill ac font-mono">{sw.member_agent_ids.length} agents · ${sw.budget_usd}</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)' }}>{sw.description || 'Parallel specialist coordination.'}</p>
              <div className="font-mono" style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>
                coord: {sw.coordinator_agent_id} · members: {sw.member_agent_ids.join(', ')}
              </div>
              <div style={{ display: 'flex', gap: '6px' }}>
                <button type="button" disabled={busy} className="vg-btn vg-btn-primary" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => launchSwarm(sw)}>
                  Launch Swarm
                </button>
                <button type="button" disabled={busy} className="vg-btn vg-btn-danger" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => removeSwarm(sw)}>
                  Delete
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {runs.length > 0 && (
        <section className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <h3 className="vg-section-title">Swarm Run History ({runs.length})</h3>
          {runs.map((r) => (
            <div key={r.id} className="vg-panel" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '6px' }}>
                <strong style={{ fontSize: '0.8125rem', color: 'var(--tx0)' }}>{r.swarm_name} <span className="font-mono" style={{ color: 'var(--tx3)', fontWeight: 400 }}>({r.id})</span></strong>
                <span className="vg-pill good">{r.status} · {r.completed_at_wib}</span>
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--ac)' }}>{r.synthesis}</div>
              <div className="grid gap-2 md:grid-cols-2">
                {r.member_outputs.map((mo) => (
                  <div key={mo.agent_id} style={{ padding: '7px 9px', borderRadius: '6px', border: '1px solid var(--ln1)', background: 'var(--bg1)', fontSize: '0.72rem' }}>
                    <div style={{ fontWeight: 700, color: 'var(--tx0)' }}>{mo.agent_name} ({mo.tier})</div>
                    <div style={{ color: 'var(--tx2)', marginTop: '2px' }}>{mo.summary}</div>
                    {mo.skills_applied.length > 0 && (
                      <div className="font-mono" style={{ color: 'var(--tx3)', marginTop: '3px', fontSize: '0.68rem' }}>
                        skills: {mo.skills_applied.join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  )
}
