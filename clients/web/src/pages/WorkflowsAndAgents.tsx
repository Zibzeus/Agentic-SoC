import React, { useCallback, useEffect, useState } from 'react'
import {
  AgentSkillItem,
  AgentSwarmItem,
  apiFetch,
  CaseItem,
  CustomAgentItem,
  Finding,
  formatError,
  SwarmRunItem,
  WorkflowRunItem
} from '../api'
import { AgentSwarmsPanel, CustomAgentsPanel, SkillsLibraryPanel } from '../components/AgentsSwarmsTabs'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

interface WorkflowDef {
  name: string
  description: string
  run_kind: string
  phases: Array<{ id: string; agent: string; approval_required: boolean }>
}

type PageTab = 'workflows' | 'agents' | 'skills' | 'swarms'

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
  const [tab, setTab] = useState<PageTab>('workflows')
  const [workflows, setWorkflows] = useState<WorkflowDef[]>([])
  const [agents, setAgents] = useState<CustomAgentItem[]>([])
  const [skills, setSkills] = useState<AgentSkillItem[]>([])
  const [swarms, setSwarms] = useState<AgentSwarmItem[]>([])
  const [swarmRuns, setSwarmRuns] = useState<SwarmRunItem[]>([])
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

  const notify = (text: string) => {
    setMsg(text)
    setError('')
    onNotify?.(text)
  }

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<WorkflowDef[]>('/api/v1/workflows'),
      apiFetch<CustomAgentItem[]>('/api/v1/agents/custom'),
      apiFetch<AgentSkillItem[]>('/api/v1/skills'),
      apiFetch<AgentSwarmItem[]>('/api/v1/swarms'),
      apiFetch<SwarmRunItem[]>('/api/v1/swarms/runs'),
      apiFetch<WorkflowRunItem[]>('/api/v1/runs'),
      apiFetch<CaseItem[]>('/api/v1/cases').catch(() => []),
      apiFetch<Finding[]>('/api/v1/findings?limit=50').catch(() => [])
    ])
      .then(([w, a, sk, sw, swr, r, c, f]) => {
        setWorkflows(w)
        setAgents(a)
        setSkills(sk)
        setSwarms(sw)
        setSwarmRuns(swr)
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
        body: JSON.stringify({ target_type: targetType, target_id: targetId.trim(), execute_inline: true })
      })
      notify(`Workflow '${launchWf}' (${res.id}) finished with status: ${res.status}.`)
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
      const res = await apiFetch<WorkflowRunItem>(`/api/v1/runs/${encodeURIComponent(runId)}/resume`, { method: 'POST' })
      notify(`Resumed workflow run ${res.id} -> ${res.status}.`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const selectedRun = runs.find((r) => r.id === selectedRunId) || null
  const tabs: Array<[PageTab, string, number]> = [
    ['workflows', 'Workflows & Runs', workflows.length],
    ['agents', 'Custom Agents', agents.length],
    ['skills', 'Skills Library', skills.length],
    ['swarms', 'Agent Swarms', swarms.length]
  ]

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 className="vg-page-title">Agents &amp; Swarms</h1>
        <p className="vg-page-sub">
          Manage declarative WORKFLOW.md playbooks, create Custom Agents, attach reusable SOC Skills, and launch parallel Agent Swarms.
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      <div role="tablist" aria-label="Agents and Swarms sections" style={{ display: 'flex', gap: '4px', borderBottom: '1px solid var(--ln1)', overflowX: 'auto' }}>
        {tabs.map(([k, label, count]) => {
          const active = tab === k
          return (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(k)}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '9px 14px',
                background: 'transparent',
                border: 'none',
                borderBottom: `2px solid ${active ? 'var(--ac)' : 'transparent'}`,
                color: active ? 'var(--tx0)' : 'var(--tx2)',
                fontWeight: active ? 600 : 500,
                fontSize: '0.8125rem',
                cursor: 'pointer',
                whiteSpace: 'nowrap'
              }}
            >
              {label}
              <span className="vg-pill" style={{ padding: '0 6px' }}>{count}</span>
            </button>
          )
        })}
      </div>

      {loading && workflows.length === 0 && agents.length === 0 ? (
        <LoadingSkeleton label="Loading agents, skills, and swarms…" cards={2} rows={3} />
      ) : (
        <>
          {tab === 'workflows' && (
            <>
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
                      <input id="wf-target-id" className="vg-input font-mono" required value={targetId} onChange={(e) => setTargetId(e.target.value)} />
                    </div>
                    <div style={{ display: 'flex', alignItems: 'end' }}>
                      <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">{busy ? 'Executing…' : 'Execute Playbook'}</button>
                    </div>
                  </div>
                </form>
              )}

              <section>
                <h2 className="vg-eyebrow">WORKFLOW.md Definitions ({workflows.length})</h2>
                <div className="grid gap-3 md:grid-cols-2">
                  {workflows.map((w) => (
                    <article key={w.name} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                        <h3 style={{ margin: 0, fontFamily: 'var(--font-mono)', fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>{w.name}</h3>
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
              </section>

              <section>
                <h2 className="vg-eyebrow">Live Run Timeline ({runs.length})</h2>
                {runs.length === 0 ? (
                  <EmptyState title="No workflow runs yet" description="Click 'Run Workflow' above to execute and inspect step-by-step phase traces." />
                ) : (
                  <div className="grid gap-3 lg:grid-cols-12">
                    <div className="vg-card lg:col-span-5" style={{ padding: '12px', maxHeight: '360px', overflowY: 'auto' }}>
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
                      {selectedRun && (
                        <>
                          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                            <div>
                              <div style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--tx0)' }}>{selectedRun.workflow_name}</div>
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
                          <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                            {selectedRun.phases.map((p) => (
                              <li key={p.phase_id} className="vg-panel" style={{ padding: '9px 11px' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                                  <span style={{ fontWeight: 600, fontSize: '0.8125rem', color: 'var(--tx0)' }}>{p.name} ({p.agent})</span>
                                  <span className={`vg-pill ${runStatusTone(p.status)}`}>{p.status}</span>
                                </div>
                                <p style={{ margin: '4px 0', fontSize: '0.75rem', color: 'var(--tx1)' }}>{p.summary}</p>
                              </li>
                            ))}
                          </ul>
                        </>
                      )}
                    </div>
                  </div>
                )}
              </section>
            </>
          )}

          {tab === 'agents' && <CustomAgentsPanel agents={agents} skills={skills} onReload={load} onNotify={notify} onError={setError} />}
          {tab === 'skills' && <SkillsLibraryPanel skills={skills} onReload={load} onNotify={notify} onError={setError} />}
          {tab === 'swarms' && (
            <AgentSwarmsPanel agents={agents} swarms={swarms} runs={swarmRuns} cases={cases} findings={findings} onReload={load} onNotify={notify} onError={setError} />
          )}
        </>
      )}
    </div>
  )
}
