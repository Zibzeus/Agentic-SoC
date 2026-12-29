import { useState } from 'react'
import { StatusBanner } from '../components/UiStates'

type DocTab = 'quickstart' | 'webhooks' | 'stix' | 'ai' | 'features'

const DOC_TABS: Array<{ id: DocTab; label: string }> = [
  { id: 'quickstart', label: 'Quick Start & LAN' },
  { id: 'webhooks', label: 'SIEM Webhooks' },
  { id: 'stix', label: 'STIX / TAXII & CISA KEV' },
  { id: 'ai', label: 'Local SLM & Router' },
  { id: 'features', label: 'Feature Map' }
]

const QUICK_LINKS = [
  { label: 'Swagger UI', href: '/docs', desc: 'Interactive OpenAPI explorer & live tester' },
  { label: 'ReDoc', href: '/redoc', desc: 'Clean reference documentation for all routes' },
  { label: 'OpenAPI 3.1 JSON', href: '/openapi.json', desc: 'Machine-readable schema for SDKs & CI' },
  { label: 'Health Check', href: '/healthz', desc: 'Live API version, env, and WIB timestamp' }
]

const FEATURE_ROWS = [
  ['Mission Control', 'KPI overview, source health, install readiness'],
  ['Triage', 'Entity risk buckets, kill-chain progress, snooze/escalate'],
  ['Investigations', 'Epistemic Brief, Attack Graph SVG, Verdict Memory, Forensic Export'],
  ['Approvals (4-Eyes)', 'Anti-self-approval containment quorum & dry-run execution'],
  ['Deep Hunt & FinOps', 'Bounded hunts, What It Cannot See, token & USD budget caps'],
  ['Learning & TI', 'pgvector verdict recall, STIX 2.1, TAXII 2.1, CISA KEV & Re-Sweep'],
  ['Integrations & MCP', 'Encrypted connectors, MCP JSON import, SIEM webhook ingest'],
  ['AI Models (Bifrost)', 'Local SLM (Ollama) + OpenAI-compatible router auto-fetch picker'],
  ['Security & Identity', 'PQC enc:v2-pq posture, ML-DSA-65 signing, users & TOTP MFA'],
  ['Agents & Swarms', 'WORKFLOW.md timeline, custom agents, SKILL.md catalog & swarms'],
  ['Platform Config', 'No-code live runtime toggles synced across API & MCP runner'],
  ['Evals & Mock SIEM', 'Offline replay scenarios & deterministic mock SIEM seeding'],
  ['Docs & API', 'Swagger/ReDoc gateway, integration guides & canonical Feature Map']
]

function CodeSnippet({ title, code, onCopy }: { title: string; code: string; onCopy: (label: string) => void }) {
  const copy = async () => {
    await navigator.clipboard.writeText(code)
    onCopy(title)
  }
  return (
    <div className="vg-panel" style={{ padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
        <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--tx1)' }}>{title}</span>
        <button type="button" className="vg-btn" style={{ minHeight: '26px', padding: '0 10px', fontSize: '0.75rem' }} onClick={copy}>
          Copy
        </button>
      </div>
      <pre style={{ margin: 0, overflowX: 'auto', fontSize: '0.75rem', lineHeight: 1.5, fontFamily: 'var(--font-mono)', color: 'var(--tx0)' }}>
        <code>{code}</code>
      </pre>
    </div>
  )
}

export default function DocsAndApi() {
  const [active, setActive] = useState<DocTab>('quickstart')
  const [copiedMsg, setCopiedMsg] = useState('')
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:7100'

  const handleCopy = (label: string) => {
    setCopiedMsg(`Copied "${label}" snippet to clipboard.`)
    setTimeout(() => setCopiedMsg(''), 2500)
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <h1 className="vg-page-title">Docs &amp; API Gateway</h1>
          <span className="vg-pill">v0.7.0 · OpenAPI 3.1</span>
        </div>
        <p className="vg-page-sub">
          Live Swagger/ReDoc documentation proxied on the same LAN gateway plus copyable SIEM, STIX/TAXII, and AI router guides.
        </p>
      </div>

      {copiedMsg && <StatusBanner tone="success" message={copiedMsg} />}

      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '12px' }}>
        {QUICK_LINKS.map((item) => (
          <a
            key={item.href}
            href={item.href}
            target="_blank"
            rel="noreferrer"
            className="vg-card"
            style={{ padding: '14px 16px', textDecoration: 'none', display: 'flex', flexDirection: 'column', gap: '4px' }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.875rem', fontWeight: 700, color: 'var(--ac)' }}>{item.label}</span>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.6875rem', color: 'var(--tx2)' }}>{item.href}</span>
            </div>
            <span style={{ fontSize: '0.75rem', color: 'var(--tx2)' }}>{item.desc}</span>
          </a>
        ))}
      </section>

      <div role="tablist" aria-label="Documentation sections" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
        {DOC_TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            type="button"
            aria-selected={active === t.id}
            className={`vg-btn${active === t.id ? ' vg-btn-primary' : ''}`}
            onClick={() => setActive(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      <section className="vg-card" style={{ padding: '18px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
        {active === 'quickstart' && (
          <>
            <h2 className="vg-section-title">Quick Start, RBAC &amp; LAN Access</h2>
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx1)', lineHeight: 1.55 }}>
              The web gateway listens on <code>{origin}</code> and proxies API, SSE streams (<code>/api/v1/stream/events</code>),
              MCP JSON-RPC (<code>/mcp</code>), and OpenAPI docs (<code>/docs</code>, <code>/redoc</code>, <code>/openapi.json</code>).
              Database, NATS, Bifrost, and MCP Runner remain bound on localhost.
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px', fontSize: '0.75rem' }}>
              <div className="vg-panel" style={{ padding: '10px 12px' }}>
                <strong style={{ color: 'var(--tx0)' }}>Roles &amp; 4-Eyes</strong>
                <div style={{ color: 'var(--tx2)', marginTop: '4px' }}>
                  <code>readonly</code> can read/export/stream only (HTTP 403 on mutations). Containment proposer cannot self-approve.
                </div>
              </div>
              <div className="vg-panel" style={{ padding: '10px 12px' }}>
                <strong style={{ color: 'var(--tx0)' }}>Zero-Fabrication &amp; PQC</strong>
                <div style={{ color: 'var(--tx2)', marginTop: '4px' }}>
                  Missing confidence stays <code>null</code> (<code>Not recorded</code>). Secrets use <code>enc:v2-pq</code> and ledger hashes SHA-256.
                </div>
              </div>
            </div>
            <CodeSnippet
              title="Verify API & Docs Endpoints"
              onCopy={handleCopy}
              code={`curl -sS ${origin}/healthz\ncurl -sS -o /dev/null -w "docs=%{http_code}\\n" ${origin}/docs\ncurl -sS -o /dev/null -w "openapi=%{http_code}\\n" ${origin}/openapi.json`}
            />
          </>
        )}

        {active === 'webhooks' && (
          <>
            <h2 className="vg-section-title">SIEM-Agnostic Webhook Ingest (OCSF / ECS / Wazuh / Splunk)</h2>
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx1)' }}>
              Send any JSON alert payload with HMAC-SHA256 signature and timestamp replay guard (±300s).
              Auto-normalization extracts host, IP, user, MITRE ATT&amp;CK IDs, and IoCs.
            </p>
            <CodeSnippet
              title="HMAC-Signed Webhook Push"
              onCopy={handleCopy}
              code={`TS=$(date +%s)\nBODY='{"event_id":"evt-001","severity":"high","title":"Suspicious PowerShell","host":"WIN-FIN-01","src_ip":"203.0.113.42"}'\nSIG=$(printf "%s.%s" "$TS" "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')\ncurl -X POST ${origin}/api/v1/ingest/webhook/<source_id> \\\n  -H "Content-Type: application/json" \\\n  -H "X-Agentic-Timestamp: $TS" \\\n  -H "X-Agentic-Signature: sha256=$SIG" \\\n  -d "$BODY"`}
            />
          </>
        )}

        {active === 'stix' && (
          <>
            <h2 className="vg-section-title">Hybrid Active + Passive STIX 2.1, TAXII 2.1 &amp; CISA KEV</h2>
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx1)' }}>
              Pull actively from TAXII 2.1 collections or official CISA KEV (<code>www.cisa.gov</code>), push STIX 2.1 bundles passively,
              or export tenant IoCs as STIX 2.1 JSON. Every new indicator automatically triggers Retrospective TI Re-Sweep.
            </p>
            <CodeSnippet
              title="Passive STIX 2.1 Bundle Push"
              onCopy={handleCopy}
              code={`curl -X POST ${origin}/api/v1/threat-intel/stix/bundle \\\n  -H "Authorization: Bearer $JWT_TOKEN" \\\n  -H "Content-Type: application/json" \\\n  -d '{"type":"bundle","id":"bundle--example","objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--1","pattern":"[ipv4-addr:value = '\''198.51.100.25'\'']","pattern_type":"stix","labels":["high","c2"]}]}'`}
            />
            <CodeSnippet
              title="Export Tenant IoCs & Sync CISA KEV"
              onCopy={handleCopy}
              code={`curl -H "Authorization: Bearer $JWT_TOKEN" ${origin}/api/v1/threat-intel/stix/export -o tenant-stix.json\ncurl -X POST -H "Authorization: Bearer $JWT_TOKEN" "${origin}/api/v1/threat-intel/feeds/cisa-kev/sync?limit=25"`}
            />
          </>
        )}

        {active === 'ai' && (
          <>
            <h2 className="vg-section-title">Vendor-Agnostic AI Hub: Local SLM (L1) + OpenAI-Compatible Router</h2>
            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--tx1)' }}>
              For CPU-only hosts (~16 GB RAM), run <code>fdtn-ai/Foundation-Sec-8B-Reasoning</code> GGUF <code>Q4_K_M</code> (~4.9 GB RAM)
              locally via Ollama for L1 Triage, and point <code>openai_compatible</code> to your router (e.g. 9Router, LiteLLM, or vLLM)
              for L2/L3/Hunt with automatic <code>/v1/models</code> discovery.
            </p>
            <CodeSnippet
              title="Start Optional Local SLM Profile (Q4_K_M)"
              onCopy={handleCopy}
              code={`./tools/setup_local_slm.sh`}
            />
            <CodeSnippet
              title="Auto-Fetch Models from OpenAI-Compatible Router"
              onCopy={handleCopy}
              code={`curl -X POST ${origin}/api/v1/ai/providers/openai_compatible/discover \\\n  -H "Authorization: Bearer $JWT_TOKEN" \\\n  -H "Content-Type: application/json" \\\n  -d '{"base_url":"http://host.docker.internal:20128/v1"}'`}
            />
          </>
        )}

        {active === 'features' && (
          <>
            <h2 className="vg-section-title">Console Feature Map (13 Pages · 23 RLS Tables)</h2>
            <div style={{ overflowX: 'auto' }}>
              <table className="vg-table" style={{ width: '100%', fontSize: '0.8125rem', borderCollapse: 'collapse' }}>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'left', padding: '8px 10px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Page</th>
                    <th style={{ textAlign: 'left', padding: '8px 10px', borderBottom: '1px solid var(--ln1)', color: 'var(--tx2)' }}>Capabilities</th>
                  </tr>
                </thead>
                <tbody>
                  {FEATURE_ROWS.map(([name, desc]) => (
                    <tr key={name}>
                      <td style={{ padding: '8px 10px', borderBottom: '1px solid var(--ln0)', fontWeight: 600, color: 'var(--tx0)', whiteSpace: 'nowrap' }}>{name}</td>
                      <td style={{ padding: '8px 10px', borderBottom: '1px solid var(--ln0)', color: 'var(--tx1)' }}>{desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  )
}
