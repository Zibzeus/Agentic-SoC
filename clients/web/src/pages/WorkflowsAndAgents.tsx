import { useEffect, useState } from 'react'
import { apiFetch } from '../api'
import { Icon } from '../components/Icons'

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

  useEffect(() => {
    apiFetch<WorkflowDef[]>('/api/v1/workflows').then(setWorkflows).catch(() => {})
    apiFetch<AgentDef[]>('/api/v1/agents').then(setAgents).catch(() => {})
  }, [])

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      <div>
        <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
          Declarative Workflows &amp; Agent Manifests
        </h1>
        <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
          Loaded directly from workflows/*/WORKFLOW.md and agents/manifests/*.yaml (Vigil pattern).
        </p>
      </div>

      <section>
        <h2 style={{ margin: '0 0 10px', fontSize: '11.5px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.07em', color: 'var(--tx2)' }}>
          WORKFLOW.md Definitions ({workflows.length})
        </h2>
        <div className="grid gap-3 md:grid-cols-2">
          {workflows.map((w) => (
            <article key={w.name} className="vg-card" style={{ padding: '16px 18px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                <h3 style={{ margin: 0, fontFamily: 'var(--font-mono)', fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>
                  {w.name}
                </h3>
                <span className="vg-pill ac" style={{ fontSize: '10px', fontFamily: 'var(--font-mono)' }}>{w.run_kind}</span>
              </div>
              <p style={{ margin: '6px 0 10px', fontSize: '12.5px', color: 'var(--tx1)' }}>{w.description}</p>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                {w.phases.map((p) => (
                  <span key={p.id} className={`vg-pill ${p.approval_required ? 'poor' : 'teal'}`} style={{ fontSize: '10.5px' }}>
                    {p.agent} {p.approval_required ? '· HITL GATE' : ''}
                  </span>
                ))}
              </div>
            </article>
          ))}
        </div>
      </section>

      <section>
        <h2 style={{ margin: '0 0 10px', fontSize: '11.5px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.07em', color: 'var(--tx2)' }}>
          YAML Agent Manifests ({agents.length})
        </h2>
        <div className="grid gap-3 md:grid-cols-3">
          {agents.map((a) => (
            <article key={a.id} className="vg-card" style={{ padding: '15px 16px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)' }}>
                  <span style={{ color: 'var(--ac)', display: 'inline-flex' }}><Icon name="bot" size={14} /></span>
                  {a.id}
                </h3>
                <span className="vg-pill good" style={{ fontSize: '10px' }}>{a.tier}</span>
              </div>
              <p style={{ margin: '6px 0 8px', fontSize: '12px', color: 'var(--tx2)' }}>{a.description}</p>
              <div style={{ fontSize: '10.5px', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                cap: {a.autonomy_cap} · {a.needs.length} tools
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  )
}
