import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, CaseItem, Finding, formatError, WorkflowRunItem } from '../api'
import { Icon } from '../components/Icons'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

interface WorkflowDef {
  name: string
  description: string
  run_kind: string
  phases: Array<{ id: string; agent: string; approval_required: boolean }>
}

interface AgentDef {
  id: string
  name: string
  tier: string
  description: string
  autonomy_cap: string
  needs: string[]
}

function runStatusTone(status: string): string {
  if (status === 'completed') return 'good'
  if (status === 'awaiting_approval') return 'fair'
  if (status === 'failed') return 'poor'
  return 'ac'
}

export default function WorkflowsAndAgents({
  refreshKey = 0,
  onNotify
}: {
  refreshKey?: number
  onNotify?: (msg: string) => void
}) {
  const [workflows, setWorkflows] = useState<WorkflowDef[]>([])
  const [agents, setAgents] = useState<AgentDef[]>([])
  const [runs, setRuns] = useState<WorkflowRunItem[]>([])
  const [cases, setCases] = useState<CaseItem[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null)
  const [launchWf, setLaunchWf] = useState<string>('')
  const [targetType, setTargetType] = useState<'case' | 'finding'>('case')
  const [targetId, setTargetId] = useState<string>('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<WorkflowDef[]>('/api/v1/workflows'),
      apiFetch<AgentDef[]>('/api/v1/agents'),
      apiFetch<WorkflowRunItem[]>('/api/v1/runs'),
      apiFetch<CaseItem[]>('/api/v1/cases').catch(() => []),
      apiFetch<Finding[]>('/api/v1/findings?limit=50').catch(() => [])
    ])
      .then(([w, a, r, c, f]) => {
        setWorkflows(w)
        setAgents(a)
        setRuns(r)
        setCases(c)
        setFindings(f)
        setSelectedRunId((cur) => cur || r[0]?.id || null)
        if (!targetId) {
          if (c[0]?.id) {
            setTargetType('case')
            setTargetId(c[0].id)
          } else if (f[0]?.id) {
            setTargetType('finding')
            setTargetId(f[0].id)
          }
        }
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [targetId])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  const launchWorkflow = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!launchWf || !targetId.trim()) return
    setBusy(true)
    setError('')
    setMsg('')
    try {
      const res = await apiFetch<WorkflowRunItem>(`/api/v1/workflows/${encodeURIComponent(launchWf)}/run`, {
        method: 'POST',
        body: JSON.stringify({
          target_type: targetType,
          target_id: targetId.trim(),
          execute_inline: true
        })
      })
      const note = `Workflow '${launchWf}' (${res.id}) finished with status: ${res.status}.`
      setMsg(note)
      onNotify?.(note)
      setSelectedRunId(res.id)
      setLaunchWf('')
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const resumeRun = async (runId: string) => {
    setBusy(true)
    setError('')
    setMsg('')
    try {
      const res = await apiFetch<WorkflowRunItem>(`/api/v1/runs/${encodeURIComponent(runId)}/resume`, {
        method: 'POST'
      })
      const note = `Resumed workflow run ${res.id} -> ${res.status}.`
      setMsg(note)
      onNotify?.(note)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const selectedRun = runs.find((r) => r.id === selectedRunId) || null

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      <div>
        <h1 className="vg-page-title">Declarative Workflows &amp; Agent Manifests</h1>
        <p className="vg-page-sub">
          Execute WORKFLOW.md playbooks step-by-step with automatic 4-Eyes HITL pause/resume and inspect live phase traces.
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {launchWf && (
        <form onSubmit={launchWorkflow} className="vg-card" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h2 className="vg-section-title">Run Workflow: <code style={{ color: 'var(--ac)' }}>{launchWf}</code></h2>
            <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '0.75rem' }} onClick={() => setLaunchWf('')}>Cancel</button>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '10px' }}>
            <div>
              <label htmlFor="wf-target-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Target Type</label>
              <select
                id="wf-target-type"
                className="vg-select"
                value={targetType}
                onChange={(e) => {
                  const next = e.target.value as 'case' | 'finding'
                  setTargetType(next)
                  setTargetId(next === 'case' ? (cases[0]?.id || '') : (findings[0]?.id || ''))
                }}
              >
                <option value="case">Case ({cases.length})</option>
                <option value="finding">Finding ({findings.length})</option>
              </select>
            </div>
            <div>
              <label htmlFor="wf-target-id" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Target ID</label>
              <input
                id="wf-target-id"
                list="wf-target-list"
                className="vg-input font-mono"
                required
                placeholder="case-... or finding-..."
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
              />
              <datalist id="wf-target-list">
                {targetType === 'case'
                  ? cases.map((c) => <option key={c.id} value={c.id}>{c.title}</option>)
                  : findings.map((f) => <option key={f.id} value={f.id}>{f.title}</option>)}
              </datalist>
            </div>
            <div style={{ display: 'flex', alignItems: 'end' }}>
              <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
                {busy ? 'Executing…' : 'Execute Playbook'}
              </button>
            </div>
          </div>
        </form>
      )}

      {loading && workflows.length === 0 && agents.length === 0 ? (
        <LoadingSkeleton label="Loading workflows and agent manifests…" cards={2} rows={3} />
      ) : (
        <>
          <section>
            <h2 className="vg-eyebrow">WORKFLOW.md Definitions ({workflows.length})</h2>
            {workflows.length === 0 ? (
              <EmptyState
                title="No workflows loaded"
                description="Add a WORKFLOW.md definition under workflows/ to register an autonomous playbook."
              />
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                {workflows.map((w) => (
                  <article key={w.name} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                      <h3 style={{ margin: 0, fontFamily: 'var(--font-mono)', fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>
                        {w.name}
                      </h3>
                      <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                        <span className="vg-pill" style={{ fontFamily: 'var(--font-mono)' }}>{w.run_kind}</span>
                        <button type="button" className="vg-btn vg-btn-primary" style={{ minHeight: '26px', fontSize: '0.72rem' }} onClick={() => setLaunchWf(w.name)}>
                          Run Workflow
                        </button>
                      </div>
                    </div>
                    <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx1)' }}>{w.description}</p>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {w.phases.map((p) => (
                        <span key={p.id} className={`vg-pill ${p.approval_required ? 'poor' : 'teal'}`}>
                          {p.agent} {p.approval_required ? '· HITL GATE' : ''}
                        </span>
                      ))}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section>
            <h2 className="vg-eyebrow">Live Run Timeline ({runs.length})</h2>
            {runs.length === 0 ? (
              <EmptyState
                title="No workflow runs yet"
                description="Click 'Run Workflow' on any WORKFLOW.md definition above to execute and inspect step-by-step phase traces."
              />
            ) : (
              <div className="grid gap-3 lg:grid-cols-12">
                <div className="vg-card lg:col-span-5" style={{ padding: '12px', maxHeight: '380px', overflowY: 'auto' }}>
                  <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {runs.map((r) => {
                      const active = r.id === selectedRunId
                      return (
                        <li key={r.id}>
                          <button
                            type="button"
                            onClick={() => setSelectedRunId(r.id)}
                            style={{
                              width: '100%',
                              textAlign: 'start',
                              padding: '9px 11px',
                              borderRadius: 'var(--r-md)',
                              border: `1px solid ${active ? 'var(--ac-ln)' : 'var(--ln0)'}`,
                              background: active ? 'var(--ac-bg)' : 'var(--bg2)',
                              cursor: 'pointer'
                            }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                              <span className="font-mono" style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--tx0)' }}>{r.workflow_name}</span>
                              <span className={`vg-pill ${runStatusTone(r.status)}`}>{r.status}</span>
                            </div>
                            <div className="font-mono" style={{ fontSize: '0.6875rem', color: 'var(--tx3)', marginTop: '3px' }}>
                              {r.id} · {r.target_type}:{r.target_id}
                            </div>
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                </div>

                <div className="vg-card lg:col-span-7" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {!selectedRun ? (
                    <div style={{ fontSize: '0.8125rem', color: 'var(--tx3)' }}>Select a workflow run to inspect phase traces.</div>
                  ) : (
                    <>
                      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                        <div>
                          <div style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--tx0)' }}>
                            {selectedRun.workflow_name} <span className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx3)' }}>({selectedRun.id})</span>
                          </div>
                          <div className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--tx3)' }}>
                            Started {selectedRun.started_at_wib} · Completed {selectedRun.completed_at_wib}
                          </div>
                        </div>
                        {selectedRun.status === 'awaiting_approval' && (
                          <button type="button" disabled={busy} className="vg-btn vg-btn-primary" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => resumeRun(selectedRun.id)}>
                            Resume Run
                          </button>
                        )}
                      </div>

                      {selectedRun.pending_approval_id && (
                        <div className="vg-panel" style={{ padding: '8px 10px', fontSize: '0.75rem', color: 'var(--fair)' }}>
                          Paused at 4-Eyes HITL Gate · Approval ID: <code className="font-mono">{selectedRun.pending_approval_id}</code>. Approve quorum in Approvals (4-Eyes), then click <strong>Resume Run</strong>.
                        </div>
                      )}

                      <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                        {selectedRun.phases.map((p) => (
                          <li key={p.phase_id} className="vg-panel" style={{ padding: '9px 11px' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                              <span style={{ fontWeight: 600, fontSize: '0.8125rem', color: 'var(--tx0)' }}>
                                {p.name} <span className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--tx3)' }}>({p.agent})</span>
                              </span>
                              <span className={`vg-pill ${runStatusTone(p.status)}`}>{p.status}</span>
                            </div>
                            <p style={{ margin: '4px 0', fontSize: '0.75rem', color: 'var(--tx1)' }}>{p.summary}</p>
                            <div className="font-mono" style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>
                              tools: {p.tools_invoked.join(', ') || 'none'} · {p.started_at_wib}
                            </div>
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </div>
              </div>
            )}
          </section>

          <section>
            <h2 className="vg-eyebrow">YAML Agent Manifests ({agents.length})</h2>
            {agents.length === 0 ? (
              <EmptyState
                title="No agent manifests found"
                description="Add YAML manifests under agents/manifests/ to define specialist agents."
              />
            ) : (
              <div className="grid gap-3 md:grid-cols-3">
                {agents.map((a) => (
                  <article key={a.id} className="vg-card" style={{ padding: '15px 16px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                      <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>
                        <span style={{ color: 'var(--ac)', display: 'inline-flex' }}><Icon name="bot" size={14} /></span>
                        {a.id}
                      </h3>
                      <span className="vg-pill good">{a.tier}</span>
                    </div>
                    <p style={{ margin: '6px 0 8px', fontSize: '0.75rem', color: 'var(--tx2)' }}>{a.description}</p>
                    <div style={{ fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                      cap: {a.autonomy_cap} · {a.needs.length} tools
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
