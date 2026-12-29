import React, { useCallback, useEffect, useState } from 'react'
import {
  apiFetch,
  formatError,
  NotificationChannel,
  NotificationDelivery,
  ScheduledJob,
  SlaSummary
} from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

const EVENT_OPTIONS = [
  'critical_finding',
  'approval_pending',
  'ti_resweep',
  'finops_warning',
  'sla_breach'
]

export default function AlertsAndSchedules({ onNotify }: { onNotify?: (msg: string) => void }) {
  const [jobs, setJobs] = useState<ScheduledJob[]>([])
  const [channels, setChannels] = useState<NotificationChannel[]>([])
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([])
  const [sla, setSla] = useState<SlaSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const [chForm, setChForm] = useState({
    name: '',
    channel_type: 'webhook' as NotificationChannel['channel_type'],
    target_url: '',
    secret: '',
    chat_id: '',
    events: ['critical_finding', 'sla_breach', 'approval_pending']
  })

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      apiFetch<ScheduledJob[]>('/api/v1/scheduler/jobs'),
      apiFetch<NotificationChannel[]>('/api/v1/alerting/channels'),
      apiFetch<NotificationDelivery[]>('/api/v1/alerting/deliveries?limit=25'),
      apiFetch<SlaSummary>('/api/v1/sla/summary')
    ])
      .then(([j, c, d, s]) => {
        setJobs(j)
        setChannels(c)
        setDeliveries(d)
        setSla(s)
      })
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const announce = (note: string) => {
    setMsg(note)
    onNotify?.(note)
  }

  const toggleJob = async (job: ScheduledJob) => {
    setError('')
    try {
      await apiFetch(`/api/v1/scheduler/jobs/${encodeURIComponent(job.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !job.enabled })
      })
      announce(`Job "${job.name}" ${!job.enabled ? 'enabled' : 'paused'}.`)
      load()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const runJob = async (job: ScheduledJob) => {
    setError('')
    setBusy(`job-${job.id}`)
    try {
      const updated = await apiFetch<ScheduledJob>(`/api/v1/scheduler/jobs/${encodeURIComponent(job.id)}/run`, {
        method: 'POST'
      })
      announce(`Ran "${updated.name}" (${updated.last_status}): ${updated.last_summary}`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const addChannel = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy('add-ch')
    try {
      const created = await apiFetch<NotificationChannel>('/api/v1/alerting/channels', {
        method: 'POST',
        body: JSON.stringify(chForm)
      })
      setChForm({ name: '', channel_type: 'webhook', target_url: '', secret: '', chat_id: '', events: ['critical_finding', 'sla_breach', 'approval_pending'] })
      announce(`Added alerting channel "${created.name}" (${created.channel_type}).`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const testChannel = async (ch: NotificationChannel) => {
    setError('')
    setBusy(`test-${ch.id}`)
    try {
      const res = await apiFetch<NotificationDelivery>(`/api/v1/alerting/channels/${encodeURIComponent(ch.id)}/test`, {
        method: 'POST'
      })
      announce(`Test alert "${ch.name}": ${res.status} (${res.detail})`)
      load()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy('')
    }
  }

  const deleteChannel = async (ch: NotificationChannel) => {
    setError('')
    try {
      await apiFetch(`/api/v1/alerting/channels/${encodeURIComponent(ch.id)}`, { method: 'DELETE' })
      announce(`Deleted channel "${ch.name}".`)
      load()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const toggleEvent = (ev: string) => {
    setChForm((prev) => ({
      ...prev,
      events: prev.events.includes(ev) ? prev.events.filter((x) => x !== ev) : [...prev.events, ev]
    }))
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <h1 className="vg-page-title">Alerts &amp; Schedules</h1>
          <span className="vg-pill">24/7 Automation · enc:v2-pq</span>
        </div>
        <p className="vg-page-sub">
          Manage always-on background jobs (CISA KEV, SLA watchdog, TAXII 2.1, SIEM poll) and encrypted outbound alert channels.
        </p>
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={load} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {sla && (
        <div className="vg-stat-strip">
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Open Cases</div>
            <div className="vg-stat-value">{sla.open_cases}</div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">On Track</div>
            <div className="vg-stat-value" style={{ color: 'var(--good)' }}>{sla.on_track_cases}</div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">At Risk / Breached</div>
            <div className="vg-stat-value" style={{ color: sla.breached_cases > 0 ? 'var(--poor)' : 'var(--fair)' }}>
              {sla.at_risk_cases} / {sla.breached_cases}
            </div>
          </div>
          <div className="vg-stat-cell">
            <div className="vg-stat-label">Avg MTTA / MTTR (min)</div>
            <div className="vg-stat-value" style={{ fontSize: '0.95rem' }}>{sla.avg_mtta_min} / {sla.avg_mttr_min}</div>
          </div>
        </div>
      )}

      {loading && jobs.length === 0 ? (
        <LoadingSkeleton label="Loading scheduler jobs & alerting channels…" cards={2} rows={3} />
      ) : (
        <>
          <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '10px', overflowX: 'auto' }}>
            <h2 className="vg-section-title">Background Scheduler Jobs</h2>
            <table style={{ width: '100%', fontSize: '0.8125rem', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Job</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Interval</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Last Run (WIB)</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Status</th>
                  <th style={{ textAlign: 'right', padding: '6px 8px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((j) => (
                  <tr key={j.id}>
                    <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontWeight: 600, color: 'var(--tx0)' }}>
                      {j.name}
                      {j.last_summary && <div style={{ fontSize: '0.6875rem', fontWeight: 400, color: 'var(--tx2)' }}>{j.last_summary}</div>}
                    </td>
                    <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{j.interval_minutes}m</td>
                    <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx2)' }}>{j.last_run_at_wib}</td>
                    <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)' }}>
                      <span className={`vg-pill ${j.enabled ? (j.last_status === 'error' ? 'poor' : 'good') : ''}`}>
                        {j.enabled ? j.last_status : 'paused'}
                      </span>
                    </td>
                    <td style={{ padding: '8px', borderBottom: '1px solid var(--ln0)', textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button type="button" className="vg-btn" onClick={() => toggleJob(j)} style={{ marginRight: '6px' }}>
                        {j.enabled ? 'Pause' : 'Enable'}
                      </button>
                      <button type="button" className="vg-btn vg-btn-primary" disabled={busy === `job-${j.id}`} onClick={() => runJob(j)}>
                        {busy === `job-${j.id}` ? 'Running…' : 'Run Now'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <h2 className="vg-section-title">Outbound Alerting Channels (Anti-SSRF &amp; Encrypted)</h2>
            <form onSubmit={addChannel} style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '8px', alignItems: 'end' }}>
                <div>
                  <label htmlFor="ch-name" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Name</label>
                  <input id="ch-name" required className="vg-input" placeholder="SOC War Room" value={chForm.name} onChange={(e) => setChForm({ ...chForm, name: e.target.value })} />
                </div>
                <div>
                  <label htmlFor="ch-type" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Type</label>
                  <select id="ch-type" className="vg-select" value={chForm.channel_type} onChange={(e) => setChForm({ ...chForm, channel_type: e.target.value as NotificationChannel['channel_type'] })}>
                    <option value="webhook">webhook</option>
                    <option value="telegram">telegram</option>
                    <option value="slack">slack</option>
                    <option value="discord">discord</option>
                    <option value="teams">teams</option>
                  </select>
                </div>
                {chForm.channel_type === 'telegram' ? (
                  <div>
                    <label htmlFor="ch-chat" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Telegram Chat ID</label>
                    <input id="ch-chat" required className="vg-input" placeholder="-100123456789" value={chForm.chat_id} onChange={(e) => setChForm({ ...chForm, chat_id: e.target.value })} />
                  </div>
                ) : (
                  <div>
                    <label htmlFor="ch-url" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>Target HTTPS URL</label>
                    <input id="ch-url" type="url" required className="vg-input" placeholder="https://hooks.slack.com/..." value={chForm.target_url} onChange={(e) => setChForm({ ...chForm, target_url: e.target.value })} />
                  </div>
                )}
                <div>
                  <label htmlFor="ch-secret" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '3px' }}>
                    {chForm.channel_type === 'telegram' ? 'Bot Token' : 'Bearer Secret (optional)'}
                  </label>
                  <input id="ch-secret" type="password" className="vg-input" value={chForm.secret} onChange={(e) => setChForm({ ...chForm, secret: e.target.value })} />
                </div>
                <button type="submit" className="vg-btn vg-btn-primary" disabled={busy === 'add-ch'} style={{ minHeight: '36px' }}>
                  {busy === 'add-ch' ? 'Adding…' : 'Add Channel'}
                </button>
              </div>
              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', fontSize: '0.75rem', color: 'var(--tx1)' }}>
                {EVENT_OPTIONS.map((ev) => (
                  <label key={ev} style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                    <input type="checkbox" checked={chForm.events.includes(ev)} onChange={() => toggleEvent(ev)} />
                    {ev}
                  </label>
                ))}
              </div>
            </form>

            {channels.length === 0 ? (
              <EmptyState title="No outbound channels configured" description="Add Telegram, Slack, Discord, Teams, or HTTPS Webhook above." />
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {channels.map((ch) => (
                  <li key={ch.id} className="vg-panel" style={{ padding: '10px 12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
                    <div>
                      <strong style={{ color: 'var(--tx0)' }}>{ch.name}</strong>{' '}
                      <span className="vg-pill">{ch.channel_type}</span>{' '}
                      <span className={`vg-pill ${ch.last_status === 'sent' ? 'good' : ch.last_status === 'failed' ? 'poor' : ''}`}>{ch.last_status}</span>
                      <div style={{ fontSize: '0.6875rem', color: 'var(--tx2)', marginTop: '3px', fontFamily: 'var(--font-mono)' }}>
                        events={ch.events.join(', ')} · last={ch.last_sent_at_wib}
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: '6px' }}>
                      <button type="button" className="vg-btn" disabled={busy === `test-${ch.id}`} onClick={() => testChannel(ch)}>
                        {busy === `test-${ch.id}` ? 'Sending…' : 'Test Alert'}
                      </button>
                      <button type="button" className="vg-btn" onClick={() => deleteChannel(ch)}>Delete</button>
                    </div>
                  </li>
                ))}
              </ul>
            )}

            {deliveries.length > 0 && (
              <div style={{ marginTop: '6px' }}>
                <h3 style={{ margin: '0 0 6px', fontSize: '0.75rem', color: 'var(--tx2)', textTransform: 'uppercase' }}>Recent Delivery Log</h3>
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>
                  {deliveries.slice(0, 8).map((d) => (
                    <li key={d.id} style={{ color: 'var(--tx1)' }}>
                      <span className={d.status === 'sent' ? 'good' : 'poor'} style={{ fontWeight: 600 }}>[{d.status}]</span>{' '}
                      {d.channel_name} · {d.event_type} · {d.detail} · <span style={{ color: 'var(--tx3)' }}>{d.created_at_wib}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
