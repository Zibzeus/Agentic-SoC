import { useCallback, useEffect, useState } from 'react'
import { apiFetch, ApprovalItem, AuthUser, CaseItem, Finding, getToken, setToken } from './api'
import AuthGate from './components/AuthGate'
import CommandPalette, { CommandItem } from './components/CommandPalette'
import CopilotDrawer from './components/CopilotDrawer'
import { BrandMark, Icon, IconName } from './components/Icons'
import { StreamEvent, useEventStream } from './hooks/useEventStream'
import MissionControl from './pages/MissionControl'
import Triage from './pages/Triage'
import Investigations from './pages/Investigations'
import DeepHunt from './pages/DeepHunt'
import Approvals from './pages/Approvals'
import SourcesAndMcp from './pages/SourcesAndMcp'
import LearningAndIntel from './pages/LearningAndIntel'
import WorkflowsAndAgents from './pages/WorkflowsAndAgents'
import EvalsAndMock from './pages/EvalsAndMock'
import AiModels from './pages/AiModels'
import SecurityAndIdentity from './pages/SecurityAndIdentity'
import PlatformConfig from './pages/PlatformConfig'
import DocsAndApi from './pages/DocsAndApi'
import DetectionStudio from './pages/DetectionStudio'
import AlertsAndSchedules from './pages/AlertsAndSchedules'

export type Tab =
  | 'mission'
  | 'triage'
  | 'cases'
  | 'hunt'
  | 'approvals'
  | 'sources'
  | 'ai'
  | 'security'
  | 'settings'
  | 'learning'
  | 'workflows'
  | 'evals'
  | 'detections'
  | 'alerts'
  | 'docs'

interface NavItemDef {
  id: Tab
  label: string
  group: 'Operations' | 'Hunt & Intel' | 'Autonomy & Platform'
  icon: IconName
}

const NAV_ITEMS: NavItemDef[] = [
  { id: 'mission', label: 'Mission Control', group: 'Operations', icon: 'overview' },
  { id: 'triage', label: 'Triage', group: 'Operations', icon: 'triage' },
  { id: 'cases', label: 'Investigations', group: 'Operations', icon: 'cases' },
  { id: 'approvals', label: 'Approvals (4-Eyes)', group: 'Operations', icon: 'approvals' },
  { id: 'hunt', label: 'Deep Hunt & FinOps', group: 'Hunt & Intel', icon: 'hunt' },
  { id: 'detections', label: 'Detection Studio', group: 'Hunt & Intel', icon: 'bolt' },
  { id: 'learning', label: 'Learning & TI', group: 'Hunt & Intel', icon: 'learning' },
  { id: 'sources', label: 'Integrations & MCP', group: 'Autonomy & Platform', icon: 'sources' },
  { id: 'ai', label: 'AI Models (Bifrost)', group: 'Autonomy & Platform', icon: 'sparkle' },
  { id: 'security', label: 'Security & Identity', group: 'Autonomy & Platform', icon: 'lock' },
  { id: 'workflows', label: 'Agents & Swarms', group: 'Autonomy & Platform', icon: 'workflows' },
  { id: 'alerts', label: 'Alerts & Schedules', group: 'Autonomy & Platform', icon: 'alert' },
  { id: 'settings', label: 'Platform Config', group: 'Autonomy & Platform', icon: 'shield' },
  { id: 'evals', label: 'Agent Evals', group: 'Autonomy & Platform', icon: 'evals' },
  { id: 'docs', label: 'Docs & API', group: 'Autonomy & Platform', icon: 'book' }
]

const GROUPS: NavItemDef['group'][] = ['Operations', 'Hunt & Intel', 'Autonomy & Platform']

function readScheme(): 'dark' | 'light' {
  const meta = document.querySelector('meta[name="color-scheme"]')?.getAttribute('content')
  return meta === 'light' ? 'light' : 'dark'
}

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [checkingAuth, setCheckingAuth] = useState(true)
  const [tab, setTab] = useState<Tab>('mission')
  const [collapsed, setCollapsed] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [copilotOpen, setCopilotOpen] = useState(false)
  const [scheme, setScheme] = useState<'dark' | 'light'>(() => readScheme())
  const [liveMsg, setLiveMsg] = useState('')
  const [counts, setCounts] = useState({ triage: 0, cases: 0, approvals: 0 })
  const [refreshKey, setRefreshKey] = useState(0)

  const signOut = useCallback(() => {
    setToken(null)
    setUser(null)
  }, [])

  const notify = useCallback((msg: string) => {
    setLiveMsg('')
    setTimeout(() => setLiveMsg(msg), 20)
  }, [])

  const handleStreamEvent = useCallback((ev: StreamEvent) => {
    setRefreshKey((k) => k + 1)
    if (ev.event_type === 'finding.ingested') notify('New finding ingested.')
    else if (ev.event_type === 'approval.updated') notify('Approval queue updated.')
    else if (ev.event_type === 'case.updated') notify('Case updated.')
    else if (ev.event_type === 'hunt.completed') notify('Deep hunt completed.')
    else if (ev.event_type === 'workflow.updated') notify('Workflow run updated.')
    else if (ev.event_type === 'swarm.updated') notify('Agent Swarm updated.')
    else if (ev.event_type === 'agent.updated') notify('Custom agents or skills updated.')
    else if (ev.event_type === 'settings.updated') notify('Platform runtime config updated.')
    else if (ev.event_type === 'finops.budget_warning') notify('FinOps budget threshold warning triggered.')
    else if (ev.event_type === 'ti.resweep') notify('Threat intel re-sweep updated.')
  }, [notify])

  const streamStatus = useEventStream({
    enabled: Boolean(user),
    onEvent: handleStreamEvent,
    onAuthError: signOut
  })

  useEffect(() => {
    if (!getToken()) {
      setCheckingAuth(false)
      return
    }
    apiFetch<AuthUser>('/api/v1/auth/me')
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setCheckingAuth(false))
  }, [])

  useEffect(() => {
    if (!user) return
    Promise.all([
      apiFetch<Finding[]>('/api/v1/findings?limit=200').catch(() => []),
      apiFetch<CaseItem[]>('/api/v1/cases').catch(() => []),
      apiFetch<ApprovalItem[]>('/api/v1/approvals?status=pending').catch(() => [])
    ]).then(([f, c, a]) =>
      setCounts({ triage: f.length, cases: c.length, approvals: a.length })
    )
  }, [user, tab, refreshKey])

  useEffect(() => {
    const active = NAV_ITEMS.find((i) => i.id === tab)
    document.title = `${active?.label ?? 'Console'} | Agentic-Soc`
  }, [tab])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((o) => !o)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const toggleScheme = () => {
    const next = scheme === 'dark' ? 'light' : 'dark'
    setScheme(next)
    document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', next)
    try {
      localStorage.setItem('color-scheme', next)
    } catch (err) {
      console.warn('Could not persist color-scheme:', err)
    }
  }

  const go = (next: Tab) => {
    setTab(next)
    setMobileNavOpen(false)
  }

  const cmdItems: CommandItem[] = [
    ...NAV_ITEMS.map((item) => ({
      id: `nav-${item.id}`,
      label: item.label,
      group: item.group,
      icon: item.icon,
      onSelect: () => go(item.id)
    })),
    {
      id: 'act-copilot',
      label: copilotOpen ? 'Close Copilot Dock' : 'Open Ask Agentic-Soc Copilot',
      group: 'Actions',
      icon: 'sparkle',
      onSelect: () => setCopilotOpen((o) => !o)
    },
    {
      id: 'act-theme',
      label: `Switch to ${scheme === 'dark' ? 'Light' : 'Dark'} Theme`,
      group: 'Actions',
      icon: scheme === 'dark' ? 'sun' : 'moon',
      onSelect: toggleScheme
    }
  ]

  if (checkingAuth) {
    return (
      <main id="main-content" style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', color: 'var(--tx2)' }}>
        Loading Agentic-Soc...
      </main>
    )
  }

  if (!user) {
    return <AuthGate onAuthenticated={setUser} />
  }

  const activeNav = NAV_ITEMS.find((i) => i.id === tab) ?? NAV_ITEMS[0]

  const badgeFor = (id: Tab): number | null => {
    if (id === 'triage' && counts.triage > 0) return counts.triage
    if (id === 'cases' && counts.cases > 0) return counts.cases
    if (id === 'approvals' && counts.approvals > 0) return counts.approvals
    return null
  }

  return (
    <div className="vg-shell">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>
      <div aria-live="polite" className="visually-hidden">
        {liveMsg}
      </div>

      {/* Collapsible Left Navigation Sidebar */}
      <aside className={`vg-sidebar${collapsed ? ' collapsed' : ''}${mobileNavOpen ? ' mobile-open' : ''}`} aria-label="Sidebar">
        <div className="vg-brand">
          <div style={{ display: 'flex', alignItems: 'center', gap: '9px', minWidth: 0 }}>
            <BrandMark size={28} />
            <div className="vg-brand-meta" style={{ minWidth: 0 }}>
              <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--tx0)', lineHeight: 1.15 }}>
                Agentic-Soc
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.6875rem', fontWeight: 600, color: 'var(--tx3)', letterSpacing: '0.04em', textTransform: 'uppercase', marginTop: '2px' }}>
                <span className="vg-pulse-dot" /> AI SOC · WIB
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="vg-btn"
            style={{ minHeight: '26px', width: '26px', padding: 0, borderColor: 'transparent', background: 'transparent' }}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            <Icon name="sidebar" size={15} />
          </button>
        </div>

        <nav aria-label="Primary" style={{ flex: 1, overflowY: 'auto', paddingBottom: '12px' }}>
          {GROUPS.map((group) => (
            <div key={group}>
              <div className="vg-nav-group-label">{group}</div>
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                const active = tab === item.id
                const badge = badgeFor(item.id)
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    title={collapsed ? item.label : undefined}
                    onClick={() => go(item.id)}
                    className="vg-nav-item"
                  >
                    <span style={{ display: 'flex', alignItems: 'center', gap: '9px', minWidth: 0 }}>
                      <Icon name={item.icon} size={15} />
                      <span className="vg-nav-text" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {item.label}
                      </span>
                    </span>
                    {badge !== null && (
                      <span
                        className={`vg-nav-badge vg-pill ${item.id === 'approvals' ? 'poor' : item.id === 'triage' ? 'fair' : 'ac'}`}
                        style={{ padding: '0 6px', fontSize: '0.6875rem' }}
                      >
                        {badge}
                      </span>
                    )}
                  </button>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="vg-brand-meta" style={{ padding: '10px 12px', borderTop: '1px solid var(--ln0)', fontSize: '0.6875rem', color: 'var(--tx3)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
            <span>RLS Policies</span>
            <span style={{ color: 'var(--good)', fontFamily: 'var(--font-mono)' }}>29/29</span>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>License</span>
            <span style={{ color: 'var(--tx2)', fontFamily: 'var(--font-mono)' }}>AGPL-3.0</span>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="vg-main-col">
        <header className="vg-topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0 }}>
            <button
              type="button"
              className="vg-btn md:hidden"
              style={{ minHeight: '30px', width: '30px', padding: 0 }}
              onClick={() => setMobileNavOpen((o) => !o)}
              aria-label="Toggle navigation menu"
            >
              <Icon name="menu" size={16} />
            </button>
            <span className="vg-pulse-dot" />
            <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--tx0)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
              <span style={{ color: 'var(--tx3)', fontWeight: 500 }}>{activeNav.group} / </span>
              {activeNav.label}
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
            <span
              className={`vg-pill ${streamStatus === 'live' ? 'good' : streamStatus === 'reconnecting' ? 'fair' : ''}`}
              role="status"
              aria-live="polite"
              title="Real-time telemetry event stream status"
            >
              <span aria-hidden="true">
                {streamStatus === 'live' ? '●' : streamStatus === 'reconnecting' ? '↻' : '○'}
              </span>
              <span className="hidden sm:inline">
                {streamStatus === 'live' ? 'Live' : streamStatus === 'reconnecting' ? 'Reconnecting' : 'Offline'}
              </span>
            </span>

            <button type="button" className="vg-btn" onClick={() => setCmdOpen(true)} title="Command Palette">
              <Icon name="search" size={13} />
              <span className="hidden sm:inline">Quick Jump</span>
              <kbd className="hidden sm:inline" style={{ fontSize: '0.6875rem', padding: '1px 5px', borderRadius: '4px', border: '1px solid var(--ln2)', color: 'var(--tx2)' }}>
                ⌘K
              </kbd>
            </button>

            <button
              type="button"
              className={`vg-btn${copilotOpen ? ' vg-btn-primary' : ''}`}
              aria-pressed={copilotOpen}
              onClick={() => setCopilotOpen((o) => !o)}
            >
              <Icon name="sparkle" size={13} />
              <span className="hidden sm:inline">Copilot</span>
            </button>

            <button
              type="button"
              className="vg-btn"
              style={{ width: '32px', padding: 0 }}
              onClick={toggleScheme}
              aria-label={`Switch to ${scheme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${scheme === 'dark' ? 'light' : 'dark'} theme`}
            >
              <Icon name={scheme === 'dark' ? 'sun' : 'moon'} size={14} />
            </button>

            <div className="hidden md:flex" style={{ alignItems: 'center', gap: '6px', padding: '0 8px', borderLeft: '1px solid var(--ln1)', fontSize: '12px' }}>
              <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--ac)' }}>{user.username}</span>
              <span className="vg-pill" style={{ fontSize: '0.6875rem' }}>{user.role}</span>
            </div>

            <button type="button" className="vg-btn" onClick={signOut} aria-label="Sign out" title="Sign out">
              <Icon name="logout" size={13} />
            </button>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="vg-workspace">
          <div className="vg-rise" style={{ maxWidth: '1320px', margin: '0 auto' }}>
            {tab === 'mission' && <MissionControl onNavigate={go} refreshKey={refreshKey} />}
            {tab === 'triage' && <Triage onNotify={notify} onNavigate={go} refreshKey={refreshKey} />}
            {tab === 'cases' && <Investigations userRole={user.role} onNotify={notify} refreshKey={refreshKey} />}
            {tab === 'hunt' && <DeepHunt onNotify={notify} />}
            {tab === 'approvals' && <Approvals onNotify={notify} refreshKey={refreshKey} />}
            {tab === 'sources' && <SourcesAndMcp onNotify={notify} />}
            {tab === 'ai' && <AiModels onNotify={notify} />}
            {tab === 'security' && <SecurityAndIdentity user={user} onNotify={notify} onUserUpdated={setUser} />}
            {tab === 'learning' && <LearningAndIntel onNotify={notify} />}
            {tab === 'workflows' && <WorkflowsAndAgents refreshKey={refreshKey} onNotify={notify} />}
            {tab === 'settings' && <PlatformConfig onNotify={notify} />}
            {tab === 'detections' && <DetectionStudio onNotify={notify} />}
            {tab === 'alerts' && <AlertsAndSchedules onNotify={notify} />}
            {tab === 'evals' && <EvalsAndMock onNotify={notify} />}
            {tab === 'docs' && <DocsAndApi />}
          </div>
        </main>
      </div>

      {/* Right-Hand Copilot Dock (Vigil Chat) */}
      <CopilotDrawer open={copilotOpen} onClose={() => setCopilotOpen(false)} onNavigate={(t) => go(t as Tab)} />

      {/* Native <dialog> Command Palette */}
      <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} items={cmdItems} />
    </div>
  )
}
