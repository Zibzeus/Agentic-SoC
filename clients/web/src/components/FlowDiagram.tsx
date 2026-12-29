import { BrandMark, Icon, IconName } from './Icons'

export interface FlowSourceNode {
  id: string
  label: string
  kind: string
  count: number
  healthy: boolean
}

export interface FlowOutcomeNode {
  key: string
  label: string
  count: number
  color: string
  sub: string
  onClick: () => void
}

interface FlowDiagramProps {
  sources: FlowSourceNode[]
  outcomes: FlowOutcomeNode[]
  onConnectClick: () => void
}

function bezier(x1: number, y1: number, x2: number, y2: number): string {
  const dx = x2 - x1
  return `M ${x1} ${y1} C ${x1 + dx * 0.52} ${y1}, ${x2 - dx * 0.48} ${y2}, ${x2} ${y2}`
}

function yPos(i: number, n: number, h: number, pad: number): number {
  if (n <= 1) return h / 2
  return pad + (i * (h - 2 * pad)) / (n - 1)
}

function iconForKind(kind: string): IconName {
  if (kind === 'generic_siem') return 'shield'
  if (kind === 'wazuh') return 'bolt'
  if (kind === 'elastic') return 'search'
  return 'database'
}

export default function FlowDiagram({ sources, outcomes, onConnectClick }: FlowDiagramProps) {
  const W = 900
  const H = 290
  const CX = W / 2
  const CY = H / 2
  const SRC_X = 212
  const OUT_X = 688
  const PAD = 42

  const srcNodes =
    sources.length > 0
      ? sources.slice(0, 5)
      : [
          { id: 'slot-1', label: 'Connect SIEM / Webhook', kind: 'generic_siem', count: 0, healthy: false },
          { id: 'slot-2', label: 'Connect Webhook / SIEM', kind: 'webhook', count: 0, healthy: false },
          { id: 'slot-3', label: 'Threat Intel / KEV', kind: 'ti', count: 0, healthy: false }
        ]

  const isEmpty = sources.length === 0

  return (
    <div className="vg-card" style={{ padding: '16px 18px', overflowX: 'auto' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '8px', marginBottom: '10px' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '14px', fontWeight: 700, color: 'var(--tx0)' }}>
            Live Telemetry &amp; Autonomy Flow
          </h2>
          <p style={{ margin: '2px 0 0', fontSize: '11.5px', color: 'var(--tx2)' }}>
            Federation sources route through NATS JetStream &amp; PostgreSQL RLS into human-gated outcomes.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          <span className="vg-pill good">
            <span className="vg-pulse-dot" /> Engine Active
          </span>
          <span className="vg-pill ac">Human-on-the-loop</span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label="SOC pipeline flow from sources through Agentic-Soc engine to triage, cases, approvals, and TI re-sweep outcomes"
        style={{ width: '100%', minWidth: '640px', height: 'auto', display: 'block' }}
      >
        <defs>
          <radialGradient id="vg-engine-glow">
            <stop offset="0%" stopColor="var(--ac)" stopOpacity={isEmpty ? 0.14 : 0.34} />
            <stop offset="55%" stopColor="var(--teal)" stopOpacity={isEmpty ? 0.05 : 0.12} />
            <stop offset="100%" stopColor="var(--ac)" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Source -> Engine Strands + Particles */}
        {srcNodes.map((s, i) => {
          const sy = yPos(i, srcNodes.length, H, PAD)
          const d = bezier(SRC_X, sy, CX - 56, CY)
          return (
            <g key={`ls-${s.id}`}>
              <path d={d} fill="none" stroke={isEmpty ? 'var(--ln1)' : 'var(--ac)'} strokeOpacity={isEmpty ? 0.7 : 0.32} strokeWidth={isEmpty ? 1.5 : 2} strokeDasharray={isEmpty ? '4 4' : undefined} />
              {!isEmpty && (
                <circle r="3" fill="var(--ac)">
                  <animateMotion dur={`${3.2 + i * 0.45}s`} repeatCount="indefinite" path={d} />
                </circle>
              )}
            </g>
          )
        })}

        {/* Engine -> Outcome Strands + Particles */}
        {outcomes.map((o, i) => {
          const oy = yPos(i, outcomes.length, H, PAD)
          const d = bezier(CX + 56, CY, OUT_X, oy)
          const active = o.count > 0
          return (
            <g key={`ro-${o.key}`}>
              <path d={d} fill="none" stroke={active ? o.color : 'var(--ln1)'} strokeOpacity={active ? 0.45 : 0.6} strokeWidth={active ? 2.2 : 1.4} />
              {active && (
                <circle r="3" fill={o.color}>
                  <animateMotion dur={`${2.8 + i * 0.4}s`} repeatCount="indefinite" path={d} />
                </circle>
              )}
            </g>
          )
        })}

        {/* Center Glowing Engine Core */}
        <g transform={`translate(${CX}, ${CY})`}>
          <circle r="92" fill="url(#vg-engine-glow)" />
          <circle r="58" fill="none" stroke="var(--ac)" strokeOpacity="0.22" strokeWidth="1" strokeDasharray="3 5" />
          <circle r="48" fill="var(--bg2)" stroke="var(--ac-ln)" strokeWidth="1.6" />
          <foreignObject x="-20" y="-30" width="40" height="40">
            <div style={{ display: 'grid', placeItems: 'center', width: '40px', height: '40px' }}>
              <BrandMark size={32} />
            </div>
          </foreignObject>
          <text y="22" textAnchor="middle" fill="var(--tx0)" fontSize="11" fontWeight="700" fontFamily="var(--font-ui)">
            Agentic-Soc
          </text>
          <text y="35" textAnchor="middle" fill="var(--tx2)" fontSize="9.5" fontFamily="var(--font-mono)">
            NATS · RLS · MCP
          </text>
        </g>

        {/* Left Source Cards */}
        {srcNodes.map((s, i) => {
          const sy = yPos(i, srcNodes.length, H, PAD)
          return (
            <g
              key={s.id}
              transform={`translate(12, ${sy - 23})`}
              role="button"
              tabIndex={0}
              aria-label={`Connect or inspect ${s.label}`}
              style={{ cursor: 'pointer' }}
              onClick={onConnectClick}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onConnectClick()
                }
              }}
            >
              <rect width="198" height="46" rx="10" fill="var(--bg2)" stroke={s.healthy ? 'var(--ln2)' : 'var(--ln1)'} />
              <circle cx="198" cy="23" r="4" fill={s.healthy ? 'var(--good)' : 'var(--tx3)'} />
              <foreignObject x="10" y="13" width="20" height="20">
                <div style={{ color: s.healthy ? 'var(--ac)' : 'var(--tx3)', display: 'grid', placeItems: 'center' }}>
                  <Icon name={iconForKind(s.kind)} size={15} />
                </div>
              </foreignObject>
              <text x="36" y="20" fill="var(--tx0)" fontSize="11.5" fontWeight="600" fontFamily="var(--font-ui)">
                {s.label.slice(0, 21)}
              </text>
              <text x="36" y="34" fill="var(--tx2)" fontSize="11" fontFamily="var(--font-mono)">
                {isEmpty ? 'Click to connect' : `${s.kind} · ${s.count} ingested`}
              </text>
            </g>
          )
        })}

        {/* Right Outcome Cards */}
        {outcomes.map((o, i) => {
          const oy = yPos(i, outcomes.length, H, PAD)
          return (
            <g
              key={o.key}
              transform={`translate(${OUT_X}, ${oy - 23})`}
              role="button"
              tabIndex={0}
              aria-label={`${o.label}: ${o.count}`}
              style={{ cursor: 'pointer' }}
              onClick={o.onClick}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  o.onClick()
                }
              }}
            >
              <rect width="200" height="46" rx="10" fill="var(--bg2)" stroke={o.count > 0 ? o.color : 'var(--ln1)'} strokeOpacity={o.count > 0 ? 0.55 : 1} />
              <circle cx="0" cy="23" r="4" fill={o.count > 0 ? o.color : 'var(--tx3)'} />
              <text x="14" y="20" fill="var(--tx0)" fontSize="11.5" fontWeight="600" fontFamily="var(--font-ui)">
                {o.label}
              </text>
              <text x="14" y="34" fill="var(--tx2)" fontSize="11" fontFamily="var(--font-mono)">
                {o.sub}
              </text>
              <text x="186" y="28" textAnchor="end" fill={o.count > 0 ? o.color : 'var(--tx3)'} fontSize="17" fontWeight="700" fontFamily="var(--font-mono)">
                {o.count}
              </text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}
