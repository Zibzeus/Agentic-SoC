import React, { useEffect, useState } from 'react'
import { apiFetch, AuthUser, setToken } from '../api'
import { BrandMark } from './Icons'

interface AuthGateProps {
  onAuthenticated: (user: AuthUser) => void
}

export default function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [bootstrapped, setBootstrapped] = useState<boolean | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [setupCode, setSetupCode] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    apiFetch<{ bootstrapped: boolean }>('/api/v1/auth/status')
      .then((res) => setBootstrapped(res.bootstrapped))
      .catch(() => setBootstrapped(true))
  }, [])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const path = bootstrapped ? '/api/v1/auth/login' : '/api/v1/auth/bootstrap'
      const body = bootstrapped
        ? { username, password, totp_code: totpCode || undefined }
        : { setup_code: setupCode, username, password }
      const res = await apiFetch<{ access_token: string; user: AuthUser }>(path, {
        method: 'POST',
        body: JSON.stringify(body)
      })
      setToken(res.access_token)
      onAuthenticated(res.user)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <main
      id="main-content"
      style={{
        minHeight: '100vh',
        display: 'grid',
        placeItems: 'center',
        padding: '24px',
        background:
          'radial-gradient(ellipse 60% 45% at 50% 10%, rgba(58,168,255,0.14), transparent 70%), radial-gradient(ellipse 50% 40% at 85% 90%, rgba(20,184,166,0.09), transparent 70%), var(--bg0)'
      }}
    >
      <div className="vg-card vg-rise" style={{ width: '100%', maxWidth: '420px', padding: '28px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '20px' }}>
          <BrandMark size={38} />
          <div>
            <h1 style={{ fontSize: '18px', fontWeight: 700, margin: 0, color: 'var(--tx0)' }}>
              {bootstrapped === false ? 'Bootstrap Agentic-Soc' : 'Agentic-Soc Console'}
            </h1>
            <p style={{ margin: '2px 0 0', fontSize: '12px', color: 'var(--tx2)' }}>
              Human-on-the-loop AI SOC · Multi-Tenant · WIB
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginBottom: '18px' }}>
          <span className="vg-pill good">PostgreSQL RLS</span>
          <span className="vg-pill ac">4-Eyes HITL</span>
          <span className="vg-pill teal">SHA-256 Ledger</span>
          <span className="vg-pill">AGPL-3.0</span>
        </div>

        {error && (
          <div
            role="alert"
            style={{
              marginBottom: '16px',
              padding: '10px 12px',
              borderRadius: 'var(--r-sm)',
              border: '1px solid var(--poor-ln)',
              background: 'var(--poor-bg)',
              color: 'var(--poor)',
              fontSize: '12.5px'
            }}
          >
            Error: {error}
          </div>
        )}

        <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {bootstrapped === false && (
            <div>
              <label htmlFor="auth-setup-code" style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '5px' }}>
                Bootstrap Setup Code <span aria-hidden="true">*</span>
              </label>
              <input
                id="auth-setup-code"
                name="setup_code"
                type="text"
                required
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={setupCode}
                onChange={(e) => setSetupCode(e.target.value)}
                className="vg-input"
              />
            </div>
          )}

          <div>
            <label htmlFor="auth-username" style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '5px' }}>
              Username <span aria-hidden="true">*</span>
            </label>
            <input
              id="auth-username"
              name="username"
              type="text"
              required
              autoComplete="username"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              enterKeyHint="next"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="vg-input"
            />
          </div>

          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '5px' }}>
              <label htmlFor="auth-password" style={{ fontSize: '12px', fontWeight: 600, color: 'var(--tx1)' }}>
                Password <span aria-hidden="true">*</span>
              </label>
              <button
                type="button"
                aria-pressed={showPassword}
                onClick={() => setShowPassword((s) => !s)}
                style={{ background: 'none', border: 'none', padding: 0, fontSize: '11.5px', color: 'var(--ac)', cursor: 'pointer' }}
              >
                {showPassword ? 'Hide password' : 'Show password'}
              </button>
            </div>
            <input
              id="auth-password"
              name="password"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={8}
              autoComplete={bootstrapped === false ? 'new-password' : 'current-password'}
              enterKeyHint={bootstrapped ? 'done' : 'next'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="vg-input"
            />
          </div>

          {bootstrapped !== false && (
            <div>
              <label htmlFor="auth-totp" style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--tx1)', marginBottom: '5px' }}>
                Authenticator Code (optional if 2FA enabled)
              </label>
              <input
                id="auth-totp"
                name="totp_code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                enterKeyHint="done"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                className="vg-input"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="vg-btn vg-btn-primary"
            style={{ minHeight: '40px', marginTop: '4px', fontSize: '13.5px' }}
          >
            {busy ? 'Authenticating...' : bootstrapped === false ? 'Create Admin & Sign In' : 'Sign In'}
          </button>
        </form>
      </div>
    </main>
  )
}
