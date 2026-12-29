import { useCallback, useEffect, useState } from 'react'
import { apiFetch, EvalRunItem, EvalScenario, formatError } from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

export default function EvalsAndMock({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [scenarios, setScenarios] = useState<EvalScenario[]>([])
  const [runs, setRuns] = useState<EvalRunItem[]>([])
  const [mockEnabled, setMockEnabled] = useState(false)
  const [loading, setLoading] = useState(true)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)

  const reload = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<EvalScenario[]>('/api/v1/evals/scenarios'),
      apiFetch<EvalRunItem[]>('/api/v1/evals/runs'),
      apiFetch<{ settings: Array<{ key: string; effective_value: unknown }> }>('/api/v1/settings').catch(() => null)
    ])
      .then(([sc, rn, cfg]) => {
        setScenarios(sc)
        setRuns(rn)
        const flag = cfg?.settings?.find((s) => s.key === 'enable_mock_siem_tools')?.effective_value
        setMockEnabled(Boolean(flag))
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reload()
  }, [reload])

  const runScenario = async (scenarioId: string) => {
    setError('')
    setBusyId(scenarioId)
    try {
      const res = await apiFetch<EvalRunItem>('/api/v1/evals/run', {
        method: 'POST',
        body: JSON.stringify({
          scenario_id: scenarioId,
          airgapped_ollama: scenarioId === 'mock-ollama-airgapped-triage'
        })
      })
      const note = `Eval '${scenarioId}': ${res.status.toUpperCase()} (${res.summary})`
      setMsg(note)
      onNotify?.(note)
      reload()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyId(null)
    }
  }

  const seedMockFleet = async () => {
    setError('')
    setBusyId('seed')
    try {
      const res = await apiFetch<{ findings_created: number; resweep_matches: number }>(
        '/api/v1/evals/mock-siem/seed',
        { method: 'POST' }
      )
      const note = `Seeded Mock SIEM Fleet: ${res.findings_created} findings created, ${res.resweep_matches} retrospective TI hit(s).`
      setMsg(note)
      onNotify?.(note)
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusyId(null)
    }
  }

  const passedCount = runs.filter((r) => r.passed).length
  const failedCount = runs.length - passedCount

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Agent Evals &amp; Ledger Replay</h1>
          <p className="vg-page-sub">
            Replay the live SHA-256 ledger and audit real findings, SLA posture, and guardrails with zero mock data seeded by default.
          </p>
        </div>
        {mockEnabled && (
          <button type="button" disabled={busyId === 'seed'} onClick={seedMockFleet} className="vg-btn vg-btn-primary">
            {busyId === 'seed' ? 'Seeding…' : 'Seed Mock SIEM Fleet'}
          </button>
        )}
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={reload} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {loading && scenarios.length === 0 && runs.length === 0 ? (
        <LoadingSkeleton label="Loading evaluation scenarios…" cards={2} rows={3} />
      ) : (
        <>
          <div className="vg-stat-strip" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))' }}>
            <div className="vg-stat-cell">
              <div className="vg-stat-label">Scenarios</div>
              <div className="vg-stat-value">{scenarios.length}</div>
            </div>
            <div className="vg-stat-cell">
              <div className="vg-stat-label">Recorded Runs</div>
              <div className="vg-stat-value">{runs.length}</div>
            </div>
            <div className="vg-stat-cell">
              <div className="vg-stat-label">Passed</div>
              <div className="vg-stat-value" style={{ color: 'var(--good)' }}>{passedCount}</div>
            </div>
            <div className="vg-stat-cell">
              <div className="vg-stat-label">Failed</div>
              <div className="vg-stat-value" style={{ color: failedCount > 0 ? 'var(--poor)' : 'var(--tx0)' }}>{failedCount}</div>
            </div>
          </div>

          <section className="grid gap-3 md:grid-cols-2">
            {scenarios.map((s) => (
              <article key={s.id} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '12px' }}>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <h2 className="vg-section-title">{s.name}</h2>
                    {s.airgapped_compatible && <span className="vg-pill good">✓ Air-gap OK</span>}
                  </div>
                  <p style={{ margin: '6px 0 0', fontSize: '0.8125rem', color: 'var(--tx2)' }}>{s.description}</p>
                </div>
                <button type="button" disabled={busyId === s.id} onClick={() => runScenario(s.id)} className="vg-btn" style={{ alignSelf: 'flex-start' }}>
                  {busyId === s.id ? 'Running…' : `Run ${s.id}`}
                </button>
              </article>
            ))}
          </section>

          {runs.length === 0 ? (
            <EmptyState
              title="No eval runs recorded yet"
              description="Run one of the guardrail scenarios above to verify autonomy, 4-Eyes, or ledger replay."
            />
          ) : (
            <div tabIndex={0} role="region" aria-labelledby="eval-runs-caption" className="table-wrapper">
              <table className="soc-table">
                <caption id="eval-runs-caption">Recent Agent Eval &amp; Ledger Replay runs (WIB)</caption>
                <thead>
                  <tr>
                    <th scope="col">Scenario</th>
                    <th scope="col">Status</th>
                    <th scope="col">Model</th>
                    <th scope="col">Summary</th>
                    <th scope="col">Time (WIB)</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr key={r.id}>
                      <th scope="row" className="font-mono" style={{ fontSize: '0.75rem' }}>{r.scenario_id}</th>
                      <td data-label="Status"><span className={`vg-pill ${r.passed ? 'good' : 'poor'}`}>{r.status}</span></td>
                      <td data-label="Model" className="font-mono" style={{ fontSize: '0.75rem' }}>{r.model}</td>
                      <td data-label="Summary" style={{ fontSize: '0.8125rem' }}>{r.summary}</td>
                      <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{r.created_at_wib}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}
