import React, { useState } from 'react'
import { apiFetch, IntegrationItem } from '../api'

interface CustomMcpBuilderProps {
  onCreated: (msg: string) => void
}

const SAMPLE_JSON = `{
  "mcpServers": {
    "my-custom-mcp": {
      "url": "https://mcp.example.com/v1/mcp",
      "headers": {
        "Authorization": "Bearer \${MY_MCP_TOKEN}"
      }
    }
  }
}`

export default function CustomMcpBuilder({ onCreated }: CustomMcpBuilderProps) {
  const [mode, setMode] = useState<'http' | 'stdio' | 'import'>('http')
  const [id, setId] = useState('')
  const [name, setName] = useState('')
  const [category, setCategory] = useState('Custom MCP')
  const [url, setUrl] = useState('')
  const [token, setToken] = useState('')
  const [command, setCommand] = useState('npx')
  const [argsText, setArgsText] = useState('-y @modelcontextprotocol/server-everything')
  const [rawJson, setRawJson] = useState(SAMPLE_JSON)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const saveDirect = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const cfg: Record<string, unknown> =
        mode === 'http'
          ? { url, ...(token ? { api_token: token } : {}) }
          : { command, args: argsText.split(/\s+/).filter(Boolean) }
      const created = await apiFetch<IntegrationItem>(`/api/v1/integrations/${id.trim().toLowerCase()}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: name.trim() || id.trim(),
          category,
          transport: mode,
          enabled: mode === 'http',
          config: cfg
        })
      })
      onCreated(`Saved custom MCP '${created.id}' (${created.transport}).`)
      setId('')
      setName('')
      setUrl('')
      setToken('')
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const importJson = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const res = await apiFetch<{ imported_count: number; imported_ids: string[] }>(
        '/api/v1/integrations/import-mcp-json',
        { method: 'POST', body: JSON.stringify({ raw_json: rawJson }) }
      )
      onCreated(`Imported ${res.imported_count} MCP server(s): ${res.imported_ids.join(', ')} (review before enabling stdio).`)
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="vg-card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--tx0)' }}>Custom MCP Builder &amp; JSON Import</h2>
          <p style={{ margin: '2px 0 0', fontSize: '12px', color: 'var(--tx2)' }}>
            Add any remote HTTP/SSE MCP server, local stdio MCP command, or paste standard Claude/Cursor/Vigil mcpServers JSON.
          </p>
        </div>
        <div role="group" aria-label="Custom MCP mode" style={{ display: 'flex', gap: '4px', padding: '3px', borderRadius: 'var(--r-sm)', background: 'var(--bg2)', border: '1px solid var(--ln1)' }}>
          {(['http', 'stdio', 'import'] as const).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
              onClick={() => { setMode(m); setError('') }}
              className={`vg-btn${mode === m ? ' vg-btn-primary' : ''}`}
              style={{ minHeight: '26px', border: 'none', fontSize: '11.5px' }}
            >
              {m === 'http' ? 'Remote HTTP' : m === 'stdio' ? 'Local Stdio' : 'Import JSON'}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div role="alert" style={{ padding: '10px 12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--poor-ln)', background: 'var(--poor-bg)', color: 'var(--poor)', fontSize: '12px' }}>
          {error}
        </div>
      )}

      {mode === 'import' ? (
        <form onSubmit={importJson} style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <label htmlFor="mcp-import-json" style={{ fontSize: '12px', fontWeight: 600, color: 'var(--tx1)' }}>
            Paste mcp-config.json / Claude Desktop mcpServers JSON
          </label>
          <textarea
            id="mcp-import-json"
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            spellCheck={false}
            rows={10}
            style={{ width: '100%', padding: '12px', borderRadius: 'var(--r-sm)', border: '1px solid var(--ln1)', background: 'var(--bg0)', color: 'var(--tx0)', fontFamily: 'var(--font-mono)', fontSize: '12px' }}
          />
          <button type="submit" disabled={busy} className="vg-btn vg-btn-primary" style={{ alignSelf: 'flex-start' }}>
            {busy ? 'Importing…' : 'Import mcpServers JSON'}
          </button>
        </form>
      ) : (
        <form onSubmit={saveDirect} className="grid gap-3 md:grid-cols-3">
          <div>
            <label htmlFor="cm-id" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Server ID *</label>
            <input id="cm-id" required className="vg-input" value={id} onChange={(e) => setId(e.target.value)} placeholder="e.g. my-xdr" />
          </div>
          <div>
            <label htmlFor="cm-name" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Display Name *</label>
            <input id="cm-name" required className="vg-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme XDR MCP" />
          </div>
          <div>
            <label htmlFor="cm-cat" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Category</label>
            <input id="cm-cat" className="vg-input" value={category} onChange={(e) => setCategory(e.target.value)} />
          </div>

          {mode === 'http' ? (
            <>
              <div className="md:col-span-2">
                <label htmlFor="cm-url" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>MCP Endpoint URL *</label>
                <input id="cm-url" type="url" required className="vg-input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://mcp.example.com/v1/mcp" />
              </div>
              <div>
                <label htmlFor="cm-tok" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Bearer Token (optional)</label>
                <input id="cm-tok" type="password" className="vg-input" value={token} onChange={(e) => setToken(e.target.value)} />
              </div>
            </>
          ) : (
            <>
              <div>
                <label htmlFor="cm-cmd" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Command *</label>
                <input id="cm-cmd" required className="vg-input" value={command} onChange={(e) => setCommand(e.target.value)} placeholder="npx / uvx / python3" />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="cm-args" style={{ display: 'block', fontSize: '11.5px', color: 'var(--tx2)', marginBottom: '4px' }}>Arguments (space-separated)</label>
                <input id="cm-args" className="vg-input" value={argsText} onChange={(e) => setArgsText(e.target.value)} />
              </div>
            </>
          )}

          <div className="md:col-span-3">
            <button type="submit" disabled={busy} className="vg-btn vg-btn-primary">
              {busy ? 'Saving…' : 'Save Custom MCP'}
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
