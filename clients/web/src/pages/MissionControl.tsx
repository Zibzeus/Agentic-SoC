import { useEffect, useState } from 'react'
import {
  apiFetch,
  ApprovalItem,
  CaseItem,
  Finding,
  FinOpsSummary,
  InstallReadiness,
  LedgerVerification,
  ResweepMatch,
  SourceHealth
} from '../api'
import AlertRail from '../components/AlertRail'
import FlowDiagram from '../components/FlowDiagram'
import { Icon } from '../components/Icons'
import type { Tab } from '../App'

interface AgentDef {
  id: string
  name: string
  tier: string
  description: string
  autonomy_cap: string
}

export default function MissionControl({ onNavigate }: { onNavigate?: (tab: Tab) => void }) {
  const [readiness, setReadiness] = useState<InstallReadiness | null>(null)
  const [sources, setSources] = useState<SourceHealth[]>([])
  const [approvals, setApprovals] = useState<ApprovalItem[]>([])
  const [cases, setCases] = useState<CaseItem[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [agents, setAgents] = useState<AgentDef[]>([])
  const [ledger, setLedger] = useState<LedgerVerification | null>(null)
  const [resweepHits, setResweepHits] = useState<ResweepMatch[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    Promise.all([
      apiFetch<InstallReadiness>('/api/v1/install-readiness'),
      apiFetch<SourceHealth[]>('/api/v1/sources'),
      apiFetch<ApprovalItem[]>('/api/v1/approvals?status=pending'),
      apiFetch<CaseItem[]>('/api/v1/cases'),
      apiFetch<Finding[]>('/api/v1/findings?limit=50'),
      apiFetch<FinOpsSummary>('/api/v1/finops/summary'),
      apiFetch<AgentDef[]>('/api/v1/agents'),
      apiFetch<LedgerVerification>('/api/v1/ledger/verify'),
      apiFetch<ResweepMatch[]>('/api/v1/threat-intel/resweep/matches')
    ])
      .then(([r, s, a, c, f, fo, ag, lv, hits]) => {
        setReadiness(r)
        setSources(s)
        setApprovals(a)
        setCases(c)
        setFindings(f)
        setFinops(fo)
        setAgents(ag)
        setLedger(lv)
        setResweepHits(hits)
      })
      .catch((e) => setError(String(e)))
  }, [])

  const recommendedCount = findings.filter((f) => f.risk_score >= 80 && !f.case_id).length
  const spendLabel =
    finops && typeof finops.total_spent_usd === 'number'
      ? `$${finops.total_spent_usd.toFixed(4)}`
      : 'Not recorded'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
            Mission Control
          </h1>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
            Live autonomous pipeline overview · WIB (Asia/Jakarta) · Unmeasured metrics report Not recorded.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          {ledger && (
            <span className={`vg-pill ${ledger.valid ? 'good' : 'poor'}`} style={{ fontFamily: 'var(--font-mono)' }}>
              <Icon name="lock" size={11} />
              Ledger {ledger.valid ? `INTACT (${ledger.checked_entries})` : 'TAMPERED'}
            </span>
          )}
          <span className={`vg-pill ${readiness?.ready ? 'good' : 'fair'}`}>
            {readiness?.ready ? 'Stack READY' : 'Setup Incomplete'}
          </span>
        </div>
      </div>

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}

      {/* Vigil Animated SVG Pipeline Flow */}
      <FlowDiagram
        sources={sources.map((s) => ({
          id: s.id,
          label: s.name,
          kind: s.kind,
          count: findings.filter((f) => f.source_id === s.id).length,
          healthy: s.health_state !== 'unhealthy' && s.enabled
        }))}
        outcomes={[
          {
            key: 'recommended',
            label: 'Recommended Triage',
            count: recommendedCount,
            color: 'var(--sev-high)',
            sub: 'High-risk waiting human review',
            onClick: () => onNavigate?.('triage')
          },
          {
            key: 'cases',
            label: 'Investigating Cases',
            count: cases.length,
            color: 'var(--ac)',
            sub: 'Epistemic brief workspaces',
            onClick: () => onNavigate?.('cases')
          },
          {
            key: 'approvals',
            label: 'Needs You (4-Eyes)',
            count: approvals.length,
            color: 'var(--poor)',
            sub: 'Waiting HITL sign-off',
            onClick: () => onNavigate?.('approvals')
          },
          {
            key: 'resweep',
            label: 'TI Re-Sweep Hits',
            count: resweepHits.length,
            color: 'var(--vio)',
            sub: 'Retrospective IOC matches',
            onClick: () => onNavigate?.('learning')
          }
        ]}
        onConnectClick={() => onNavigate?.('sources')}
      />

      {/* Metric KPI Strip */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '12px' }}>
        <KpiCard label="Pending Approvals" value={approvals.length} sub="4-Eyes HITL Queue" color="var(--poor)" />
        <KpiCard label="Active Cases" value={cases.length} sub="Epistemic Briefs" color="var(--ac)" />
        <KpiCard label="Ingested Findings" value={findings.length} sub="Multi-stage correlated" color="var(--sev-high)" />
        <KpiCard label="LLM Spend (Measured)" value={spendLabel} sub={finops ? `${finops.total_tokens} tokens` : 'FinOps Ledger'} color="var(--good)" />
      </div>

      {/* Main Split: Agent Cards + Readiness | Live Alert Rail */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <section className="vg-card" style={{ padding: '16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
              <h2 style={{ margin: 0, fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)' }}>
                Specialist Agent Fleet ({agents.length})
              </h2>
              <button type="button" className="vg-btn" style={{ minHeight: '26px', fontSize: '11px' }} onClick={() => onNavigate?.('workflows')}>
                View WORKFLOW.md
              </button>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' }}>
              {agents.map((ag) => (
                <article key={ag.id} className="vg-panel" style={{ padding: '11px 12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, fontSize: '12.5px', color: 'var(--tx0)' }}>
                      <span style={{ color: 'var(--ac)', display: 'inline-flex' }}><Icon name="bot" size={14} /></span>
                      {ag.id}
                    </span>
                    <span className="vg-pill teal" style={{ fontSize: '10px' }}>{ag.tier}</span>
                  </div>
                  <p style={{ margin: 0, fontSize: '11.5px', color: 'var(--tx2)', lineHeight: 1.4 }}>{ag.description}</p>
                  <div style={{ marginTop: '7px', fontSize: '10px', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                    cap: {ag.autonomy_cap}
                  </div>
                </article>
              ))}
            </div>
          </section>

          {readiness && (
            <section className="vg-card" style={{ padding: '16px' }}>
              <h2 style={{ margin: '0 0 10px', fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)' }}>
                System Health &amp; Install Readiness
              </h2>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px' }}>
                {Object.entries(readiness.checks).map(([k, v]) => (
                  <div key={k} className="vg-panel" style={{ padding: '9px 10px', fontSize: '11.5px' }}>
                    <div style={{ fontFamily: 'var(--font-mono)', color: 'var(--tx3)', fontSize: '10.5px' }}>{k}</div>
                    <div style={{ marginTop: '3px', fontWeight: 600, color: v.ok ? 'var(--good)' : 'var(--fair)' }}>
                      {v.ok ? '● ' : '▲ '}
                      {v.detail}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>

        <AlertRail findings={findings} onOpenTriage={() => onNavigate?.('triage')} />
      </div>
    </div>
  )
}

function KpiCard({ label, value, sub, color }: { label: string; value: string | number; sub: string; color: string }) {
  return (
    <div className="vg-card" style={{ padding: '14px 16px', borderTop: `2px solid ${color}` }}>
      <div style={{ fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--tx2)' }}>
        {label}
      </div>
      <div style={{ marginTop: '4px', fontSize: '24px', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
        {value}
      </div>
      <div style={{ marginTop: '2px', fontSize: '11px', color: 'var(--tx3)' }}>{sub}</div>
    </div>
  )
}
