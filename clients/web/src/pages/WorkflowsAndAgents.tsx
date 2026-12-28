import { useCallback, useEffect, useState } from 'react'
import { apiFetch, formatError } from '../api'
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

export default function WorkflowsAndAgents() {
  const [workflows, setWorkflows] = useState<WorkflowDef[]>([])
  const [agents, setAgents] = useState<AgentDef[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<WorkflowDef[]>('/api/v1/workflows'),
      apiFetch<AgentDef[]>('/api/v1/agents')
    ])
      .then(([w, a]) => {
        setWorkflows(w)
        setAgents(a)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      <div>
        <h1 className="vg-page-title">Declarative Workflows &amp; Agent Manifests</h1>
        <p className="vg-page-sub">
          Loaded directly from workflows/*/WORKFLOW.md and agents/manifests/*.yaml (Vigil pattern).
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}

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
                  <article key={w.name} className="vg-card" style={{ padding: '16px 18px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                      <h3 style={{ margin: 0, fontFamily: 'var(--font-mono)', fontSize: '0.875rem', fontWeight: 700, color: 'var(--tx0)' }}>
                        {w.name}
                      </h3>
                      <span className="vg-pill" style={{ fontFamily: 'var(--font-mono)' }}>{w.run_kind}</span>
                    </div>
                    <p style={{ margin: '6px 0 10px', fontSize: '0.8125rem', color: 'var(--tx1)' }}>{w.description}</p>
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
