import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, ApprovalItem, formatError } from '../api'
import ConfirmDialog from '../components/ConfirmDialog'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

export default function Approvals({
  onNotify,
  refreshKey = 0
}: {
  onNotify?: (msg: string) => void
  refreshKey?: number
}) {
  const [items, setItems] = useState<ApprovalItem[]>([])
  const [loading, setLoading] = useState(true)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [actionType, setActionType] = useState('isolate_host')
  const [reason, setReason] = useState('')
  const [pendingDecision, setPendingDecision] = useState<{
    id: string
    action: string
    decision: 'approve' | 'reject'
    destructive: boolean
  } | null>(null)
  const [pendingDispatch, setPendingDispatch] = useState<{
    id: string
    action: string
    retry: boolean
  } | null>(null)

  const reload = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<ApprovalItem[]>('/api/v1/approvals')
      .then(setItems)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    reload()
  }, [reload, refreshKey])

  const submitProposal = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      const created = await apiFetch<ApprovalItem>('/api/v1/approvals', {
        method: 'POST',
        body: JSON.stringify({
          action_type: actionType,
          target_connector: 'generic_siem',
          parameters: { agent_id: 'mock-win-fin-01' },
          reason
        })
      })
      const note = `Queued ${created.action_type} (${created.id}) requiring ${created.required_approvals} approval(s).`
      setMsg(note)
      setReason('')
      onNotify?.(note)
      reload()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const executeDecision = async (id: string, decision: 'approve' | 'reject') => {
    setError('')
    try {
      const updated = await apiFetch<ApprovalItem>(`/api/v1/approvals/${id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, comment: `${decision}d via console` })
      })
      const note = `Approval ${updated.id}: status=${updated.status} (${updated.approvers.length}/${updated.required_approvals})`
      setMsg(note)
      onNotify?.(note)
      reload()
    } catch (err) {
      setError(formatError(err))
    }
  }

  const executeDispatch = async (id: string) => {
    setError('')
    try {
      const updated = await apiFetch<ApprovalItem>(`/api/v1/approvals/${id}/dispatch`, {
        method: 'POST'
      })
      const mode = updated.execution_result?.mode ? `${updated.execution_result.mode}` : 'done'
      const note = `Dispatch ${updated.id}: status=${updated.status} (mode=${mode})`
      setMsg(note)
      onNotify?.(note)
      reload()
    } catch (err) {
      setError(formatError(err))
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <h1 className="vg-page-title">HITL &amp; 4-Eyes Approval Gate</h1>
        <p className="vg-page-sub">
          Destructive actions (isolate_host, block_ip, disable_user, rtr_exec) require 2 distinct approvers.
        </p>
      </div>

      <form onSubmit={submitProposal} className="vg-card grid gap-3 md:grid-cols-4" style={{ padding: '16px 18px' }}>
        <div>
          <label htmlFor="apr-action" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Action Type</label>
          <select id="apr-action" name="action_type" value={actionType} onChange={(e) => setActionType(e.target.value)} className="vg-select">
            <option value="isolate_host">isolate_host (4-Eyes)</option>
            <option value="block_ip">block_ip (4-Eyes)</option>
            <option value="disable_user">disable_user (4-Eyes)</option>
            <option value="rtr_exec">rtr_exec (4-Eyes)</option>
            <option value="create_ticket">create_ticket (1-Eye)</option>
          </select>
        </div>
        <div className="md:col-span-2">
          <label htmlFor="apr-reason" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>
            Justification <span aria-hidden="true">*</span>
          </label>
          <input id="apr-reason" name="reason" type="text" required value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Evidence summary for containment request" className="vg-input" />
        </div>
        <div style={{ display: 'flex', alignItems: 'flex-end' }}>
          <button type="submit" className="vg-btn vg-btn-primary" style={{ width: '100%', minHeight: '36px' }}>
            Queue Proposal
          </button>
        </div>
      </form>

      {error && <StatusBanner tone="error" message={error} onRetry={reload} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      {loading && items.length === 0 ? (
        <LoadingSkeleton label="Loading approval queue…" cards={2} rows={2} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No approval requests queued"
          description="Queue a containment proposal above or let an agent propose a gated action."
        />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {items.map((a) => (
            <article key={a.id} className="vg-card" style={{ padding: '16px 18px' }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
                  <h2 style={{ margin: 0, fontSize: '0.9375rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
                    {a.action_type}
                  </h2>
                  {a.destructive && <span className="vg-pill poor">DESTRUCTIVE · 4-EYES</span>}
                  <span className={`vg-pill ${a.status === 'approved' || a.status === 'executed' ? 'good' : a.status === 'rejected' || a.status === 'failed' ? 'poor' : 'fair'}`}>
                    {a.status}
                  </span>
                </div>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--tx2)' }}>
                  {a.approvers.length}/{a.required_approvals} approvers
                </span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: `repeat(${a.required_approvals}, minmax(0, 1fr))`, gap: '8px', margin: '12px 0' }}>
                {Array.from({ length: a.required_approvals }).map((_, idx) => {
                  const approver = a.approvers[idx]
                  return (
                    <div
                      key={idx}
                      style={{
                        padding: '9px 12px',
                        borderRadius: 'var(--r-sm)',
                        border: `1px solid ${approver ? 'var(--good-ln)' : 'var(--ln1)'}`,
                        background: approver ? 'var(--good-bg)' : 'var(--bg2)',
                        fontSize: '0.75rem',
                        color: approver ? 'var(--good)' : 'var(--tx3)'
                      }}
                    >
                      <span aria-hidden="true">{approver ? '✓ ' : '○ '}</span>
                      <strong>Approver {idx + 1}: </strong>
                      {approver ? `${approver} (signed)` : 'Waiting distinct reviewer'}
                    </div>
                  )
                })}
              </div>

              <p style={{ margin: '0 0 4px', fontSize: '0.8125rem', color: 'var(--tx1)' }}>{a.reason || 'Not recorded'}</p>
              <div style={{ fontSize: '0.75rem', color: 'var(--tx3)', fontFamily: 'var(--font-mono)' }}>
                Requested by {a.requested_by} · connector: {a.target_connector} · {a.created_at_wib}
              </div>

              {a.execution_result && (
                <div className="vg-panel" style={{ marginTop: '10px', padding: '9px 12px', fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--tx1)' }}>
                  mode={String(a.execution_result.mode ?? 'pending')} · key={String(a.execution_result.idempotency_key ?? a.id)}
                  {a.execution_result.note ? ` · ${String(a.execution_result.note)}` : ''}
                  {a.execution_result.error ? ` · error=${String(a.execution_result.error)}` : ''}
                </div>
              )}

              {a.status === 'pending' && (
                <div style={{ display: 'flex', gap: '8px', marginTop: '12px' }}>
                  <button
                    type="button"
                    className="vg-btn vg-btn-primary"
                    onClick={() => setPendingDecision({ id: a.id, action: a.action_type, decision: 'approve', destructive: a.destructive })}
                  >
                    Approve {a.action_type}
                  </button>
                  <button
                    type="button"
                    className="vg-btn vg-btn-danger"
                    onClick={() => setPendingDecision({ id: a.id, action: a.action_type, decision: 'reject', destructive: a.destructive })}
                  >
                    Reject
                  </button>
                </div>
              )}

              {(a.status === 'approved' || a.status === 'failed') && (
                <div style={{ display: 'flex', gap: '8px', marginTop: '12px' }}>
                  <button
                    type="button"
                    className="vg-btn vg-btn-primary"
                    onClick={() => setPendingDispatch({ id: a.id, action: a.action_type, retry: a.status === 'failed' })}
                  >
                    {a.status === 'failed' ? 'Retry Dispatch' : 'Dispatch Now'}
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      )}

      <ConfirmDialog
        open={pendingDecision !== null}
        title={pendingDecision?.decision === 'approve' ? `Confirm approval for ${pendingDecision.action}?` : `Reject ${pendingDecision?.action ?? 'proposal'}?`}
        message={
          pendingDecision?.destructive
            ? 'This is a destructive action governed by 4-Eyes policy. Your decision is recorded permanently in the SHA-256 ledger.'
            : 'Your decision will be recorded in the SHA-256 decision ledger.'
        }
        confirmLabel={pendingDecision?.decision === 'approve' ? 'Confirm Approve' : 'Confirm Reject'}
        destructive={pendingDecision?.decision === 'reject' || Boolean(pendingDecision?.destructive)}
        onCancel={() => setPendingDecision(null)}
        onConfirm={() => {
          if (pendingDecision) void executeDecision(pendingDecision.id, pendingDecision.decision)
          setPendingDecision(null)
        }}
      />

      <ConfirmDialog
        open={pendingDispatch !== null}
        title={`${pendingDispatch?.retry ? 'Retry dispatch' : 'Dispatch'} ${pendingDispatch?.action ?? 'action'}?`}
        message="Uses idempotency key equal to the approval ID so the action runs at most once. Dry-run mode is enforced while CONTAINMENT_DRY_RUN=true."
        confirmLabel={pendingDispatch?.retry ? 'Retry Dispatch' : 'Confirm Dispatch'}
        destructive={!pendingDispatch?.retry}
        onCancel={() => setPendingDispatch(null)}
        onConfirm={() => {
          if (pendingDispatch) void executeDispatch(pendingDispatch.id)
          setPendingDispatch(null)
        }}
      />
    </div>
  )
}
