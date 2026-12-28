import { useEffect, useMemo, useRef, useState } from 'react'
import { Icon, IconName } from './Icons'

export interface CommandItem {
  id: string
  label: string
  group: string
  icon: IconName
  hint?: string
  onSelect: () => void
}

interface CommandPaletteProps {
  open: boolean
  onClose: () => void
  items: CommandItem[]
}

export default function CommandPalette({ open, onClose, items }: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [query, setQuery] = useState('')

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (open && !el.open) {
      setQuery('')
      el.showModal()
    } else if (!open && el.open) {
      el.close()
    }
  }, [open])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items
    return items.filter(
      (i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q)
    )
  }, [items, query])

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="cmdk-title"
      onClose={onClose}
      style={{ maxInlineSize: 'min(92dvw, 34rem)' }}
    >
      <div style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            padding: '12px 16px',
            borderBottom: '1px solid var(--ln1)'
          }}
        >
          <Icon name="search" size={16} />
          <h1 id="cmdk-title" className="visually-hidden">
            Quick Jump Command Palette
          </h1>
          <input
            type="search"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view or run action..."
            aria-label="Filter commands"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              color: 'var(--tx0)',
              fontSize: '14px',
              outline: 'none'
            }}
          />
          <button
            type="button"
            className="vg-btn"
            style={{ minHeight: '26px', padding: '0 8px', fontSize: '11px' }}
            onClick={onClose}
          >
            Esc
          </button>
        </div>

        <ul style={{ listStyle: 'none', margin: 0, padding: '8px', maxHeight: '340px', overflowY: 'auto' }}>
          {filtered.length === 0 ? (
            <li style={{ padding: '18px', textAlign: 'center', color: 'var(--tx3)', fontSize: '13px' }}>
              No matching views or actions.
            </li>
          ) : (
            filtered.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => {
                    item.onSelect()
                    onClose()
                  }}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '10px',
                    padding: '9px 12px',
                    borderRadius: 'var(--r-sm)',
                    border: 'none',
                    background: 'transparent',
                    color: 'var(--tx0)',
                    cursor: 'pointer',
                    textAlign: 'start'
                  }}
                  onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bg3)')}
                  onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
                >
                  <span style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '13px' }}>
                    <span style={{ color: 'var(--ac)' }}>
                      <Icon name={item.icon} size={15} />
                    </span>
                    {item.label}
                  </span>
                  <span style={{ fontSize: '11px', color: 'var(--tx3)' }}>{item.hint || item.group}</span>
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </dialog>
  )
}
