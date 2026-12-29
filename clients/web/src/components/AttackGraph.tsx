import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { apiFetch, AttackGraphNode, AttackGraphResponse, formatError } from '../api'
import { EmptyState, LoadingSkeleton, StatusBanner } from './UiStates'

const KIND_COLOR: Record<AttackGraphNode['kind'], string> = {
  case: 'var(--ac)',
  finding: 'var(--fair)',
  host: 'var(--teal)',
  ip: 'var(--sev-high)',
  user: 'var(--vio)',
  mitre: 'var(--poor)',
  ioc: 'var(--sev-crit)',
  related_case: 'var(--good)'
}

const COLUMN_X: Record<AttackGraphNode['kind'], number> = {
  case: 90,
  finding: 290,
  host: 510,
  ip: 510,
  user: 510,
  mitre: 740,
  ioc: 740,
  related_case: 740
}

const ALL_KINDS: AttackGraphNode['kind'][] = ['case', 'finding', 'host', 'ip', 'user', 'mitre', 'ioc', 'related_case']

export default function AttackGraph({ caseId }: { caseId: string }) {
  const [graph, setGraph] = useState<AttackGraphResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 0, y: 0 })
  const [dragging, setDragging] = useState(false)
  const dragStart = useRef({ x: 0, y: 0, px: 0, py: 0 })
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(new Set())
  const [selectedNode, setSelectedNode] = useState<AttackGraphNode | null>(null)
  const [fromNode, setFromNode] = useState('')
  const [toNode, setToNode] = useState('')

  const load = useCallback(
    (f?: string, t?: string) => {
      setLoading(true)
      setError('')
      const qs = new URLSearchParams()
      if (f && t) {
        qs.set('from_node', f)
        qs.set('to_node', t)
      }
      const query = qs.toString() ? `?${qs.toString()}` : ''
      apiFetch<AttackGraphResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/graph${query}`)
        .then((res) => {
          setGraph(res)
          setFromNode((cur) => cur || `case:${res.case_id}`)
        })
        .catch((err) => setError(formatError(err)))
        .finally(() => setLoading(false))
    },
    [caseId]
  )

  useEffect(() => {
    setSelectedNode(null)
    setPan({ x: 0, y: 0 })
    setZoom(1)
    setFromNode(`case:${caseId}`)
    setToNode('')
    load()
  }, [caseId, load])

  const layout = useMemo(() => {
    if (!graph) return { nodes: [] as Array<AttackGraphNode & { x: number; y: number }>, edges: [] as AttackGraphResponse['edges'] }
    const visible = graph.nodes.filter((n) => !hiddenKinds.has(n.kind))
    const visibleIds = new Set(visible.map((n) => n.id))
    const buckets: Record<number, AttackGraphNode[]> = {}
    for (const n of visible) {
      const col = COLUMN_X[n.kind]
      buckets[col] = buckets[col] || []
      buckets[col].push(n)
    }
    const placed: Array<AttackGraphNode & { x: number; y: number }> = []
    for (const [colStr, arr] of Object.entries(buckets)) {
      const colX = Number(colStr)
      const h = Math.max(360, arr.length * 72 + 40)
      arr.forEach((n, idx) => {
        const y = arr.length === 1 ? h / 2 : 46 + (idx * (h - 92)) / (arr.length - 1)
        placed.push({ ...n, x: colX, y })
      })
    }
    const edges = graph.edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
    return { nodes: placed, edges }
  }, [graph, hiddenKinds])

  const posMap = useMemo(() => new Map(layout.nodes.map((n) => [n.id, n])), [layout.nodes])
  const pathSet = useMemo(() => new Set(graph?.shortest_path || []), [graph?.shortest_path])
  const pathEdgeSet = useMemo(() => {
    const p = graph?.shortest_path || []
    const s = new Set<string>()
    for (let i = 0; i < p.length - 1; i++) {
      s.add(`${p[i]}->${p[i + 1]}`)
      s.add(`${p[i + 1]}->${p[i]}`)
    }
    return s
  }, [graph?.shortest_path])

  const toggleKind = (kind: string) => {
    setHiddenKinds((prev) => {
      const next = new Set(prev)
      if (next.has(kind)) next.delete(kind)
      else next.add(kind)
      return next
    })
  }

  if (loading && !graph) {
    return <LoadingSkeleton label="Building attack graph…" cards={1} rows={3} />
  }
  if (error) {
    return <StatusBanner tone="error" message={error} onRetry={() => load()} />
  }
  if (!graph || graph.nodes.length === 0) {
    return <EmptyState title="No graph entities recorded" description="Correlate findings to this case to visualize entities, blast radius, and shortest hop paths." />
  }

  const maxH = Math.max(380, ...layout.nodes.map((n) => n.y + 60))
  const br = graph.blast_radius

  return (
    <section className="vg-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
        <div>
          <h3 className="vg-section-title">Interactive Entity &amp; Attack Graph</h3>
          <div style={{ fontSize: '0.75rem', color: 'var(--tx3)' }}>
            Pure SVG blast radius &amp; BFS shortest-hop correlation (tenant-isolated). Drag to pan, click any node to inspect.
          </div>
        </div>
        <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
          <button type="button" className="vg-btn" style={{ minHeight: '28px', padding: '0 8px' }} onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.15).toFixed(2))))}>−</button>
          <span className="font-mono" style={{ fontSize: '0.75rem', minWidth: '42px', textAlign: 'center', color: 'var(--tx1)' }}>{Math.round(zoom * 100)}%</span>
          <button type="button" className="vg-btn" style={{ minHeight: '28px', padding: '0 8px' }} onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))}>+</button>
          <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }) }}>Reset</button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(92px, 1fr))', gap: '8px' }}>
        {[
          ['Findings', br.findings],
          ['Hosts', br.hosts],
          ['IPs', br.ips],
          ['Users', br.users],
          ['MITRE', br.mitre_techniques],
          ['IOCs', br.iocs],
          ['Related Cases', br.related_cases]
        ].map(([label, val]) => (
          <div key={String(label)} className="vg-panel" style={{ padding: '7px 10px' }}>
            <div style={{ fontSize: '0.6875rem', color: 'var(--tx3)' }}>{label}</div>
            <div className="font-mono" style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--tx0)' }}>{val}</div>
          </div>
        ))}
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
        {ALL_KINDS.map((k) => {
          const active = !hiddenKinds.has(k)
          return (
            <button
              key={k}
              type="button"
              aria-pressed={active}
              onClick={() => toggleKind(k)}
              className={`vg-pill${active ? ' ac' : ''}`}
              style={{ cursor: 'pointer', fontFamily: 'var(--font-mono)', border: '1px solid var(--ln1)' }}
            >
              {k}
            </button>
          )
        })}
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'end' }}>
        <div style={{ flex: '1 1 180px' }}>
          <label htmlFor="ag-from" style={{ display: 'block', fontSize: '0.7rem', color: 'var(--tx2)', marginBottom: '2px' }}>Path From</label>
          <select id="ag-from" className="vg-select" value={fromNode} onChange={(e) => setFromNode(e.target.value)}>
            {graph.nodes.map((n) => (
              <option key={n.id} value={n.id}>{n.kind}: {n.label}</option>
            ))}
          </select>
        </div>
        <div style={{ flex: '1 1 180px' }}>
          <label htmlFor="ag-to" style={{ display: 'block', fontSize: '0.7rem', color: 'var(--tx2)', marginBottom: '2px' }}>Path To</label>
          <select id="ag-to" className="vg-select" value={toNode} onChange={(e) => setToNode(e.target.value)}>
            <option value="">Auto highest-priority target</option>
            {graph.nodes.map((n) => (
              <option key={n.id} value={n.id}>{n.kind}: {n.label}</option>
            ))}
          </select>
        </div>
        <button type="button" className="vg-btn vg-btn-primary" onClick={() => load(fromNode, toNode || undefined)}>
          Trace Shortest Path
        </button>
        {graph.shortest_path.length > 1 && (
          <span className="vg-pill good font-mono">{graph.shortest_path.length - 1} hop(s)</span>
        )}
      </div>

      <div
        role="img"
        aria-label={`Attack graph for case ${caseId} with ${br.total_nodes} nodes and ${br.total_edges} edges`}
        style={{
          border: '1px solid var(--ln1)',
          borderRadius: 'var(--r-md)',
          background: 'var(--bg0)',
          overflow: 'hidden',
          cursor: dragging ? 'grabbing' : 'grab',
          touchAction: 'none'
        }}
        onPointerDown={(e) => {
          setDragging(true)
          dragStart.current = { x: e.clientX, y: e.clientY, px: pan.x, py: pan.y }
        }}
        onPointerMove={(e) => {
          if (!dragging) return
          setPan({
            x: dragStart.current.px + (e.clientX - dragStart.current.x),
            y: dragStart.current.py + (e.clientY - dragStart.current.y)
          })
        }}
        onPointerUp={() => setDragging(false)}
        onPointerLeave={() => setDragging(false)}
      >
        <svg viewBox={`0 0 880 ${maxH}`} style={{ width: '100%', height: '380px', display: 'block' }}>
          <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
            {layout.edges.map((e, i) => {
              const s = posMap.get(e.source)
              const t = posMap.get(e.target)
              if (!s || !t) return null
              const onPath = pathEdgeSet.has(`${e.source}->${e.target}`)
              const mx = (s.x + t.x) / 2
              const my = (s.y + t.y) / 2
              return (
                <g key={i}>
                  <line
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke={onPath ? 'var(--ac)' : 'var(--ln2)'}
                    strokeWidth={onPath ? 2.5 : 1.2}
                    strokeOpacity={onPath ? 1 : 0.7}
                  />
                  <text x={mx} y={my - 4} textAnchor="middle" fill="var(--tx3)" fontSize="9" fontFamily="var(--font-mono)">
                    {e.relation}
                  </text>
                </g>
              )
            })}

            {layout.nodes.map((n) => {
              const onPath = pathSet.has(n.id)
              const isSel = selectedNode?.id === n.id
              const color = KIND_COLOR[n.kind]
              return (
                <g
                  key={n.id}
                  transform={`translate(${n.x} ${n.y})`}
                  style={{ cursor: 'pointer' }}
                  onClick={(ev) => {
                    ev.stopPropagation()
                    setSelectedNode(n)
                  }}
                >
                  <rect
                    x={-68}
                    y={-18}
                    width={136}
                    height={36}
                    rx={8}
                    fill="var(--bg2)"
                    stroke={isSel ? 'var(--tx0)' : onPath ? 'var(--ac)' : color}
                    strokeWidth={isSel || onPath ? 2.2 : 1.4}
                  />
                  <circle cx={-54} cy={0} r={5} fill={color} />
                  <text x={-42} y={-2} fill="var(--tx0)" fontSize="10" fontWeight="600" fontFamily="var(--font-ui)">
                    {n.label.length > 16 ? `${n.label.slice(0, 15)}…` : n.label}
                  </text>
                  <text x={-42} y={10} fill="var(--tx3)" fontSize="8.5" fontFamily="var(--font-mono)">
                    {n.kind}
                  </text>
                </g>
              )
            })}
          </g>
        </svg>
      </div>

      {selectedNode && (
        <div className="vg-panel" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontWeight: 700, fontSize: '0.8125rem', color: 'var(--tx0)' }}>
              {selectedNode.kind.toUpperCase()}: {selectedNode.label}
            </span>
            <button type="button" className="vg-btn" style={{ minHeight: '24px', fontSize: '0.7rem' }} onClick={() => setSelectedNode(null)}>
              Close
            </button>
          </div>
          <pre className="font-mono" style={{ margin: 0, fontSize: '0.7rem', color: 'var(--tx2)', whiteSpace: 'pre-wrap' }}>
            {JSON.stringify({ id: selectedNode.id, ...selectedNode.meta }, null, 2)}
          </pre>
        </div>
      )}
    </section>
  )
}
