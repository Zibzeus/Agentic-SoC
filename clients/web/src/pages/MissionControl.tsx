import { useCallback, useEffect, useState } from 'react'
import {
  apiFetch,
  ApprovalItem,
  CaseItem,
  Finding,
  FinOpsSummary,
  formatError,
  InstallReadiness,
  LedgerVerification,
  OnboardingChecklist,
  ResweepMatch,
  SlaSummary,
  SourceHealth
} from '../api'
import AlertRail from '../components/AlertRail'
import FlowDiagram from '../components/FlowDiagram'
import { Icon } from '../components/Icons'
import { LoadingSkeleton, StatusBanner } from '../components/UiStates'
import type { Tab } from '../App'

interface AgentDef {
  id: string
  name: string
  tier: string
  description: string
  autonomy_cap: string
}

export default function MissionControl({
  onNavigate,
  refreshKey = 0
}: {
  onNavigate?: (tab: Tab) => void
  refreshKey?: number
}) {
  const [readiness, setReadiness] = useState<InstallReadiness | null>(null)
  const [sources, setSources] = useState<SourceHealth[]>([])
  const [approvals, setApprovals] = useState<ApprovalItem[]>([])
  const [cases, setCases] = useState<CaseItem[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [finops, setFinops] = useState<FinOpsSummary | null>(null)
  const [agents, setAgents] = useState<AgentDef[]>([])
  const [ledger, setLedger] = useState<LedgerVerification | null>(null)
  const [resweepHits, setResweepHits] = useState<ResweepMatch[]>([])
  const [sla, setSla] = useState<SlaSummary | null>(null)
  const [checklist, setChecklist] = useState<OnboardingChecklist | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<InstallReadiness>('/api/v1/install-readiness'),
      apiFetch<SourceHealth[]>('/api/v1/sources'),
      apiFetch<ApprovalItem[]>('/api/v1/approvals?status=pending'),
      apiFetch<CaseItem[]>('/api/v1/cases'),
      apiFetch<Finding[]>('/api/v1/findings?limit=50'),
      apiFetch<FinOpsSummary>('/api/v1/finops/summary'),
      apiFetch<AgentDef[]>('/api/v1/agents'),
      apiFetch<LedgerVerification>('/api/v1/ledger/verify'),
      apiFetch<ResweepMatch[]>('/api/v1/threat-intel/resweep/matches'),
      apiFetch<SlaSummary>('/api/v1/sla/summary').catch(() => null),
      apiFetch<OnboardingChecklist>('/api/v1/onboarding/checklist').catch(() => null)
    ])
      .then(([r, s, a, c, f, fo, ag, lv, hits, slaRes, chk]) => {
        setReadiness(r)
        setSources(s)
        setApprovals(a)
        setCases(c)
        setFindings(f)
        setFinops(fo)
        setAgents(ag)
        setLedger(lv)
        setResweepHits(hits)
        setSla(slaRes)
        setChecklist(chk)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  const recommendedCount = findings.filter((f) => f.risk_score >= 80 && !f.case_id).length
  const spendLabel =
    finops && typeof finops.total_spent_usd === 'number'
      ? `$${finops.total_spent_usd.toFixed(4)}`
      : 'Not recorded'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Mission Control</h1>
          <p className="vg-page-sub">
            Live autonomous pipeline overview · WIB (Asia/Jakarta) · Unmeasured metrics report Not recorded.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          {sla && (
            <span className={`vg-pill ${sla.breached_cases > 0 ? 'poor' : sla.at_risk_cases > 0 ? 'fair' : 'good'}`} style={{ fontFamily: 'var(--font-mono)' }}>
              SLA {sla.on_track_cases} ok · {sla.at_risk_cases} risk · {sla.breached_cases} breach
            </span>
          )}
          <span className="vg-pill" style={{ fontFamily: 'var(--font-mono)' }}>Passive :5514 + Webhook · Active Crawl</span>
          {ledger && (
            <span className={`vg-pill ${ledger.valid ? 'good' : 'poor'}`} style={{ fontFamily: 'var(--font-mono)' }}>
              <Icon name="lock" size={11} />
              Ledger {ledger.valid ? `INTACT (${ledger.checked_entries})` : 'TAMPERED'}
            </span>
          )}
          <span className={`vg-pill ${readiness?.ready ? 'good' : 'fair'}`}>
            {readiness?.ready ? '● Stack READY' : '▲ Setup Incomplete'}
          </span>
        </div>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}

      {!loading && findings.length === 0 && (
        <section className="vg-card" style={{ padding: '14px 18px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <div>
            <h2 className="vg-section-title" style={{ fontSize: '0.875rem' }}>Waiting for passive detections</h2>
            <p style={{ margin: '2px 0 0', fontSize: '0.75rem', color: 'var(--tx2)' }}>
              Zero periodic polling is active. Forward CEF/Syslog to port 5514 or JSON Webhooks — High &amp; Critical alerts automatically trigger the 3-stage Active Evidence Crawler.
            </p>
          </div>
          <button type="button" className="vg-btn vg-btn-primary" onClick={() => onNavigate?.('sources')}>
            Open Passive Datafeed
          </button>
        </section>
      )}

      {loading && !readiness ? (
        <LoadingSkeleton label="Loading Mission Control telemetry…" cards={3} rows={3} />
      ) : (
        <>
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
                sub: 'High-risk waiting review',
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

          <div className="vg-stat-strip">
            <StatCell label="Pending Approvals" value={approvals.length} sub="4-Eyes HITL Queue" tone={approvals.length > 0 ? 'var(--poor)' : 'var(--good)'} />
            <StatCell label="Active Cases" value={cases.length} sub="Epistemic Briefs" tone="var(--ac)" />
            <StatCell label="Ingested Findings" value={findings.length} sub="Multi-stage correlated" tone="var(--sev-high)" />
            <StatCell label="LLM Spend (Measured)" value={spendLabel} sub={finops ? `${finops.total_tokens} tokens` : 'FinOps Ledger'} tone="var(--good)" />
          </div>

          {checklist && (
            <section className="vg-card" style={{ padding: '14px 16px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '10px' }}>
                <h2 className="vg-section-title">Go-Live Onboarding Checklist</h2>
                <span className={`vg-pill ${checklist.pct === 100 ? 'good' : 'fair'}`} style={{ fontFamily: 'var(--font-mono)' }}>
                  {checklist.ready_count}/{checklist.total_count} ready ({checklist.pct}%)
                </span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '8px' }}>
                {checklist.items.map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    className="vg-panel"
                    onClick={() => onNavigate?.(item.tab as Tab)}
                    style={{ textAlign: 'left', padding: '10px 12px', cursor: 'pointer', border: '1px solid var(--ln1)' }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                      <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--tx0)' }}>{item.title}</span>
                      <span className={`vg-pill ${item.ok ? 'good' : 'fair'}`}>{item.ok ? 'READY' : 'SETUP'}</span>
                    </div>
                    <div style={{ marginTop: '4px', fontSize: '0.6875rem', color: 'var(--tx2)' }}>{item.detail}</div>
                  </button>
                ))}
              </div>
            </section>
          )}

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <section className="vg-card" style={{ padding: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                  <h2 className="vg-section-title">Specialist Agent Fleet ({agents.length})</h2>
                  <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => onNavigate?.('workflows')}>
                    View WORKFLOW.md
                  </button>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' }}>
                  {agents.map((ag) => (
                    <article key={ag.id} className="vg-panel" style={{ padding: '12px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, fontSize: '0.8125rem', color: 'var(--tx0)' }}>
                          <span style={{ color: 'var(--ac)', display: 'inline-flex' }}><Icon name="bot" size={14} /></span>
                          {ag.id}
                        </span>
                        <span className="vg-pill teal">{ag.tier}</span>
                      </div>
                      <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--tx2)', lineHeight: 1.45 }}>{ag.description}</p>
                      <div style={{ marginTop: '7px', fontSize: '0.6875rem', fontFamily: 'var(--font-mono)', color: 'var(--tx3)' }}>
                        cap: {ag.autonomy_cap}
                      </div>
                    </article>
                  ))}
                </div>
              </section>

              {readiness && (
                <section className="vg-card" style={{ padding: '16px' }}>
                  <h2 className="vg-section-title" style={{ marginBottom: '10px' }}>
                    System Health &amp; Install Readiness
                  </h2>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '8px' }}>
                    {Object.entries(readiness.checks).map(([k, v]) => (
                      <div key={k} className="vg-panel" style={{ padding: '10px 11px', fontSize: '0.75rem' }}>
                        <div style={{ fontFamily: 'var(--font-mono)', color: 'var(--tx3)', fontSize: '0.6875rem' }}>{k}</div>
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
        </>
      )}
    </div>
  )
}

function StatCell({ label, value, sub, tone }: { label: string; value: string | number; sub: string; tone: string }) {
  return (
    <div className="vg-stat-cell">
      <div className="vg-stat-label" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
        <span aria-hidden="true" style={{ width: '6px', height: '6px', borderRadius: '999px', background: tone }} />
        {label}
      </div>
      <div className="vg-stat-value">{value}</div>
      <div className="vg-stat-sub">{sub}</div>
    </div>
  )
}
