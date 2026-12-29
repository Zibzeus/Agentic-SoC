import React, { useCallback, useEffect, useState } from 'react'
import {
  apiFetch,
  AuthUser,
  formatError,
  PqcPosture,
  SecretsRotateResult,
  TenantUser,
  TotpSetupResult
} from '../api'
import ConfirmDialog from '../components/ConfirmDialog'
import { EmptyState, LoadingSkeleton, StatusBanner } from '../components/UiStates'

type SecTab = 'pqc' | 'users' | 'totp'

const ROLES = ['admin', 'containment_approver', 'tier2_analyst', 'tier1_analyst', 'readonly'] as const

function cbomTone(status: string): string {
  if (status === 'pqc_ready') return 'good'
  if (status === 'profile_ready' || status === 'classical_safe') return 'teal'
  if (status === 'transition') return 'fair'
  return 'poor'
}

export default function SecurityAndIdentity({
  user,
  onNotify,
  onUserUpdated
}: {
  user: AuthUser
  onNotify?: (msg: string) => void
  onUserUpdated?: (u: AuthUser) => void
}) {
  const isAdmin = user.role === 'admin'
  const [tab, setTab] = useState<SecTab>('pqc')
  const [posture, setPosture] = useState<PqcPosture | null>(null)
  const [users, setUsers] = useState<TenantUser[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [copiedKey, setCopiedKey] = useState(false)

  // Create user form
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState<(typeof ROLES)[number]>('containment_approver')
  const [deletingUser, setDeletingUser] = useState<TenantUser | null>(null)

  // TOTP 2FA state
  const [totpEnabled, setTotpEnabled] = useState(Boolean(user.totp_enabled))
  const [totpSetup, setTotpSetup] = useState<TotpSetupResult | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [disableSecretInput, setDisableSecretInput] = useState('')

  const loadPosture = useCallback(() => {
    setLoading(true)
    setError('')
    apiFetch<PqcPosture>('/api/v1/security/pqc-posture')
      .then(setPosture)
      .catch((err) => setError(formatError(err)))
      .finally(() => setLoading(false))
  }, [])

  const loadUsers = useCallback(() => {
    if (!isAdmin) return
    apiFetch<TenantUser[]>('/api/v1/auth/users')
      .then(setUsers)
      .catch((err) => setError(formatError(err)))
  }, [isAdmin])

  useEffect(() => {
    loadPosture()
    loadUsers()
  }, [loadPosture, loadUsers])

  const notify = (text: string) => {
    setMsg(text)
    setError('')
    onNotify?.(text)
  }

  const rotateToPqc = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await apiFetch<SecretsRotateResult>('/api/v1/admin/secrets/rotate', { method: 'POST' })
      notify(
        `Rotated to key '${res.active_key_id}': ${res.rotated_integration_fields} integration, ` +
          `${res.rotated_ai_provider_keys} AI key(s), ${res.rotated_totp_secrets ?? 0} TOTP seed(s).`
      )
      loadPosture()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const exportCbom = () => {
    if (!posture) return
    const blob = new Blob([JSON.stringify(posture, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `cbom-${posture.tenant_id}.json`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
    notify(`Exported cbom-${posture.tenant_id}.json.`)
  }

  const copyPubKey = async () => {
    if (!posture) return
    try {
      await navigator.clipboard.writeText(posture.ml_dsa_65_public_key_pem)
      setCopiedKey(true)
      setTimeout(() => setCopiedKey(false), 1800)
    } catch (err) {
      setError(`Copy failed: ${formatError(err)}`)
    }
  }

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const created = await apiFetch<TenantUser>('/api/v1/auth/users', {
        method: 'POST',
        body: JSON.stringify({ username: newUsername, password: newPassword, role: newRole })
      })
      setNewUsername('')
      setNewPassword('')
      notify(`Created user '${created.username}' with role '${created.role}'.`)
      loadUsers()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleRoleChange = async (u: TenantUser, role: string) => {
    setBusy(true)
    setError('')
    try {
      const updated = await apiFetch<TenantUser>(`/api/v1/auth/users/${u.id}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role })
      })
      notify(`Updated role for '${updated.username}' to '${updated.role}'.`)
      loadUsers()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleDeleteUser = async (u: TenantUser) => {
    setBusy(true)
    setError('')
    try {
      await apiFetch(`/api/v1/auth/users/${u.id}`, { method: 'DELETE' })
      notify(`Deleted user '${u.username}'.`)
      loadUsers()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const startTotp = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await apiFetch<TotpSetupResult>('/api/v1/auth/totp/setup', { method: 'POST' })
      setTotpSetup(res)
      notify('TOTP seed generated and encrypted at rest (enc:v2-pq). Verify with 6-digit code to enable.')
      loadPosture()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const verifyTotp = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await apiFetch('/api/v1/auth/totp/verify', {
        method: 'POST',
        body: JSON.stringify({ code: totpCode })
      })
      setTotpEnabled(true)
      setTotpSetup(null)
      setTotpCode('')
      onUserUpdated?.({ ...user, totp_enabled: true })
      notify('Two-factor authentication (TOTP) enabled.')
      loadUsers()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  const disableTotp = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    const isSixDigits = /^\d{6}$/.test(disableSecretInput.trim())
    try {
      await apiFetch('/api/v1/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify(isSixDigits ? { code: disableSecretInput.trim() } : { password: disableSecretInput })
      })
      setTotpEnabled(false)
      setDisableSecretInput('')
      onUserUpdated?.({ ...user, totp_enabled: false })
      notify('Two-factor authentication (TOTP) disabled.')
      loadUsers()
      loadPosture()
    } catch (err) {
      setError(formatError(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: '10px' }}>
        <div>
          <h1 className="vg-page-title">Security &amp; Identity</h1>
          <p className="vg-page-sub">
            Post-Quantum CBOM posture (NIST FIPS 203/204), 4-Eyes team RBAC, and encrypted TOTP 2FA.
          </p>
        </div>
        {tab === 'pqc' && (
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            {isAdmin && (
              <button type="button" className="vg-btn" disabled={busy} onClick={rotateToPqc}>
                Rotate Secrets to PQC
              </button>
            )}
            <button type="button" className="vg-btn vg-btn-primary" disabled={!posture} onClick={exportCbom}>
              Export CBOM JSON
            </button>
          </div>
        )}
      </div>

      {error && <StatusBanner tone="error" message={error} onRetry={loadPosture} />}
      {msg && <StatusBanner tone="success" message={msg} />}

      <div role="tablist" aria-label="Security & Identity sections" style={{ display: 'flex', gap: '4px', borderBottom: '1px solid var(--ln1)', overflowX: 'auto' }}>
        {(
          [
            ['pqc', 'PQC & CBOM Posture'],
            ['users', 'Users & RBAC'],
            ['totp', 'My 2FA (TOTP)']
          ] as Array<[SecTab, string]>
        ).map(([id, label]) => {
          const active = tab === id
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(id)}
              style={{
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
            </button>
          )
        })}
      </div>

      {tab === 'pqc' && (
        loading && !posture ? (
          <LoadingSkeleton label="Loading PQC posture…" cards={2} rows={3} />
        ) : posture ? (
          <>
            <div className="vg-stat-strip">
              <div className="vg-stat-cell">
                <div className="vg-stat-label">OpenSSL Engine</div>
                <div className="vg-stat-value" style={{ fontSize: '1.125rem' }}>{posture.openssl_version.split(' ')[1] || posture.openssl_version}</div>
                <div className="vg-stat-sub">{posture.capabilities.ml_kem_768 && posture.capabilities.ml_dsa_65 ? 'FIPS 203/204 Native' : 'Classical Fallback'}</div>
              </div>
              <div className="vg-stat-cell">
                <div className="vg-stat-label">PQC v2 Secrets</div>
                <div className="vg-stat-value" style={{ color: posture.secrets_inventory.legacy_plaintext > 0 ? 'var(--fair)' : 'var(--good)' }}>
                  {posture.secrets_inventory.pqc_v2_encrypted}/{posture.secrets_inventory.total_secrets}
                </div>
                <div className="vg-stat-sub">v1={posture.secrets_inventory.aes_v1_encrypted} · plain={posture.secrets_inventory.legacy_plaintext}</div>
              </div>
              <div className="vg-stat-cell">
                <div className="vg-stat-label">Bundle Signing</div>
                <div className="vg-stat-value" style={{ fontSize: '1.125rem' }}>{posture.capabilities.ml_dsa_65 ? 'ML-DSA-65' : 'Unavailable'}</div>
                <div className="vg-stat-sub">key_id: {posture.active_pqc_key_id}</div>
              </div>
              <div className="vg-stat-cell">
                <div className="vg-stat-label">JWT Signing</div>
                <div className="vg-stat-value" style={{ fontSize: '1.125rem' }}>{posture.jwt_algorithm}</div>
                <div className="vg-stat-sub">accepted: {posture.accepted_jwt_algorithms.join(', ')}</div>
              </div>
            </div>

            <div tabIndex={0} role="region" aria-labelledby="cbom-caption" className="table-wrapper">
              <table className="soc-table">
                <caption id="cbom-caption">Cryptographic Bill of Materials (CBOM) — {posture.tenant_id}</caption>
                <thead>
                  <tr>
                    <th scope="col">Component</th>
                    <th scope="col">Algorithm</th>
                    <th scope="col">Standard</th>
                    <th scope="col">Quantum Strength</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {posture.cbom.map((item) => (
                    <tr key={item.component}>
                      <th scope="row">{item.component}</th>
                      <td data-label="Algorithm" className="font-mono" style={{ fontSize: '0.75rem' }}>{item.algorithm}</td>
                      <td data-label="Standard" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{item.standard}</td>
                      <td data-label="Quantum Strength" style={{ fontSize: '0.75rem', color: 'var(--tx1)' }}>{item.quantum_level}</td>
                      <td data-label="Status"><span className={`vg-pill ${cbomTone(item.status)}`}>{item.status}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <section className="vg-card" style={{ padding: '16px 18px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px', flexWrap: 'wrap', gap: '8px' }}>
                <h2 className="vg-section-title">Active ML-DSA-65 Public Key (Offline Verification)</h2>
                <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={copyPubKey}>
                  {copiedKey ? 'Copied!' : 'Copy PEM'}
                </button>
              </div>
              <pre style={{ margin: 0, padding: '12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--ln1)', background: 'var(--bg0)', color: 'var(--tx0)', fontSize: '0.6875rem', maxHeight: '160px', overflow: 'auto' }}>
                {posture.ml_dsa_65_public_key_pem}
              </pre>
            </section>
          </>
        ) : null
      )}

      {tab === 'users' && (
        !isAdmin ? (
          <EmptyState
            title="Admin role required"
            description="Only tenant admins can manage team accounts and 4-Eyes approver roles."
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <form onSubmit={handleCreateUser} className="vg-card grid gap-3 md:grid-cols-4" style={{ padding: '16px 18px' }}>
              <div>
                <label htmlFor="usr-name" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Username *</label>
                <input id="usr-name" required minLength={2} className="vg-input" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="reviewer-b" />
              </div>
              <div>
                <label htmlFor="usr-pass" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Password * (min 8)</label>
                <input id="usr-pass" type="password" required minLength={8} className="vg-input" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
              </div>
              <div>
                <label htmlFor="usr-role" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>Role</label>
                <select id="usr-role" className="vg-select" value={newRole} onChange={(e) => setNewRole(e.target.value as (typeof ROLES)[number])}>
                  {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </div>
              <div style={{ display: 'flex', alignItems: 'flex-end' }}>
                <button type="submit" disabled={busy} className="vg-btn vg-btn-primary" style={{ width: '100%', minHeight: '36px' }}>
                  Add Team User
                </button>
              </div>
            </form>

            <div tabIndex={0} role="region" aria-labelledby="users-caption" className="table-wrapper">
              <table className="soc-table">
                <caption id="users-caption">Tenant users &amp; 4-Eyes approvers ({users.length})</caption>
                <thead>
                  <tr>
                    <th scope="col">Username</th>
                    <th scope="col">Role</th>
                    <th scope="col">2FA (TOTP)</th>
                    <th scope="col">Created (WIB)</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <th scope="row" className="font-mono" style={{ fontSize: '0.8125rem' }}>{u.username}</th>
                      <td data-label="Role">
                        <select
                          className="vg-select"
                          aria-label={`Role for ${u.username}`}
                          value={u.role}
                          disabled={busy}
                          style={{ maxWidth: '200px', minHeight: '30px', fontSize: '0.75rem' }}
                          onChange={(e) => handleRoleChange(u, e.target.value)}
                        >
                          {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      </td>
                      <td data-label="2FA">
                        <span className={`vg-pill ${u.totp_enabled ? 'good' : ''}`}>
                          {u.totp_enabled ? '✓ Enabled' : '○ Off'}
                        </span>
                      </td>
                      <td data-label="Created (WIB)" className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{u.created_at_wib}</td>
                      <td data-label="Actions">
                        <button
                          type="button"
                          className="vg-btn vg-btn-danger"
                          disabled={busy || u.username === user.username}
                          style={{ minHeight: '28px', fontSize: '0.75rem' }}
                          onClick={() => setDeletingUser(u)}
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      )}

      {tab === 'totp' && (
        <section className="vg-card" style={{ padding: '18px 20px', maxWidth: '580px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
            <h2 className="vg-section-title">Two-Factor Authentication (TOTP)</h2>
            <span className={`vg-pill ${totpEnabled ? 'good' : 'fair'}`}>
              {totpEnabled ? '✓ Enabled' : '○ Not Enabled'}
            </span>
          </div>
          <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx2)' }}>
            Your TOTP seed is encrypted at rest using the hybrid ML-KEM-768 + AES-256-GCM envelope bound to your tenant and user ID.
          </p>

          {!totpEnabled && !totpSetup && (
            <button type="button" className="vg-btn vg-btn-primary" style={{ alignSelf: 'flex-start' }} disabled={busy} onClick={startTotp}>
              Start TOTP Setup
            </button>
          )}

          {totpSetup && (
            <form onSubmit={verifyTotp} style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div className="vg-panel" style={{ padding: '10px 12px', fontSize: '0.75rem', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                <div><strong>Secret:</strong> {totpSetup.secret}</div>
                <div style={{ marginTop: '4px', color: 'var(--tx2)' }}><strong>URI:</strong> {totpSetup.otpauth_uri}</div>
              </div>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'flex-end' }}>
                <div style={{ flex: 1 }}>
                  <label htmlFor="totp-verify" style={{ display: 'block', fontSize: '0.75rem', color: 'var(--tx2)', marginBottom: '4px' }}>6-digit Authenticator Code</label>
                  <input id="totp-verify" required inputMode="numeric" className="vg-input" value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="123456" />
                </div>
                <button type="submit" disabled={busy} className="vg-btn vg-btn-primary" style={{ minHeight: '36px' }}>Verify &amp; Enable</button>
              </div>
            </form>
          )}

          {totpEnabled && (
            <form onSubmit={disableTotp} style={{ display: 'flex', flexDirection: 'column', gap: '8px', borderTop: '1px solid var(--ln0)', paddingTop: '12px' }}>
              <label htmlFor="totp-disable" style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>
                Enter current 6-digit TOTP code or account password to disable 2FA
              </label>
              <div style={{ display: 'flex', gap: '8px' }}>
                <input id="totp-disable" required type="password" className="vg-input" value={disableSecretInput} onChange={(e) => setDisableSecretInput(e.target.value)} />
                <button type="submit" disabled={busy} className="vg-btn vg-btn-danger">Disable 2FA</button>
              </div>
            </form>
          )}
        </section>
      )}

      <ConfirmDialog
        open={deletingUser !== null}
        title={`Remove user '${deletingUser?.username ?? ''}'?`}
        message="This permanently removes the user from this tenant and logs the deletion in the SHA-256 ledger."
        confirmLabel="Remove User"
        destructive
        onCancel={() => setDeletingUser(null)}
        onConfirm={() => {
          if (deletingUser) void handleDeleteUser(deletingUser)
          setDeletingUser(null)
        }}
      />
    </div>
  )
}
