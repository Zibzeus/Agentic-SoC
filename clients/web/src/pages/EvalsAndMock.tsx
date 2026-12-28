import { useEffect, useState } from 'react'
import { apiFetch, EvalRunItem, EvalScenario } from '../api'

export default function EvalsAndMock({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [scenarios, setScenarios] = useState<EvalScenario[]>([])
  const [runs, setRuns] = useState<EvalRunItem[]>([])
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)

  const reload = () => {
    apiFetch<EvalScenario[]>('/api/v1/evals/scenarios').then(setScenarios).catch(() => {})
    apiFetch<EvalRunItem[]>('/api/v1/evals/runs').then(setRuns).catch(() => {})
  }

  useEffect(() => {
    reload()
  }, [])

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
      setError(String(err))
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
      setError(String(err))
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--tx0)', letterSpacing: '-0.02em' }}>
            Agent Evals &amp; Mock SIEM Mode
          </h1>
          <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>
            Replay the live SHA-256 ledger and test guardrails using deterministic &amp; air-gapped Ollama scenarios.
          </p>
        </div>
        <button type="button" disabled={busyId === 'seed'} onClick={seedMockFleet} className="vg-btn vg-btn-primary">
          {busyId === 'seed' ? 'Seeding...' : 'Seed Mock SIEM Fleet'}
        </button>
      </div>

      {error && (
        <div role="alert" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12.5px' }}>
          Error: {error}
        </div>
      )}
      {msg && (
        <div role="status" style={{ padding: '10px 14px', borderRadius: 'var(--r-md)', border: '1px solid var(--good-ln)', background: 'var(--good-bg)', color: 'var(--good)', fontSize: '12.5px' }}>
          {msg}
        </div>
      )}

      <section className="grid gap-3 md:grid-cols-2">
        {scenarios.map((s) => (
          <article key={s.id} className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '12px' }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                <h2 style={{ margin: 0, fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>{s.name}</h2>
                {s.airgapped_compatible && <span className="vg-pill good" style={{ fontSize: '10px' }}>Air-gap OK</span>}
              </div>
              <p style={{ margin: '6px 0 0', fontSize: '12.5px', color: 'var(--tx2)' }}>{s.description}</p>
            </div>
            <button type="button" disabled={busyId === s.id} onClick={() => runScenario(s.id)} className="vg-btn" style={{ alignSelf: 'flex-start' }}>
              {busyId === s.id ? 'Running...' : `Run ${s.id}`}
            </button>
          </article>
        ))}
      </section>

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
            {runs.length === 0 ? (
              <tr><td colSpan={5} style={{ color: 'var(--tx3)' }}>No eval runs recorded yet.</td></tr>
            ) : (
              runs.map((r) => (
                <tr key={r.id}>
                  <th scope="row" className="font-mono" style={{ fontSize: '11.5px' }}>{r.scenario_id}</th>
                  <td data-label="Status"><span className={`vg-pill ${r.passed ? 'good' : 'poor'}`}>{r.status}</span></td>
                  <td data-label="Model" className="font-mono" style={{ fontSize: '11.5px' }}>{r.model}</td>
                  <td data-label="Summary" style={{ fontSize: '12px' }}>{r.summary}</td>
                  <td data-label="Time (WIB)" className="font-mono" style={{ fontSize: '11.5px', color: 'var(--tx2)' }}>{r.created_at_wib}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
