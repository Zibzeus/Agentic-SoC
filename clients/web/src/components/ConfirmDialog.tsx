import { useEffect, useRef } from 'react'

interface ConfirmDialogProps {
  open: boolean
  title: string
  message: string
  confirmLabel: string
  destructive?: boolean
  onConfirm: () => void
  onCancel: () => void
}

export default function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel,
  destructive = false,
  onConfirm,
  onCancel
}: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const el = ref.current
    if (!el) return
    if (open && !el.open) el.showModal()
    else if (!open && el.open) el.close()
  }, [open])

  const handleClose = () => {
    const el = ref.current
    const val = el?.returnValue || ''
    if (el) el.returnValue = ''
    if (val === 'confirm') onConfirm()
    else onCancel()
  }

  return (
    <dialog ref={ref} aria-labelledby="confirm-dialog-title" onClose={handleClose}>
      <div style={{ padding: '20px 22px' }}>
        <h1 id="confirm-dialog-title" style={{ fontSize: '16px', fontWeight: 700, margin: 0, color: 'var(--tx0)' }}>
          {title}
        </h1>
        <p style={{ margin: '8px 0 0', fontSize: '13px', color: 'var(--tx1)' }}>{message}</p>
        <form method="dialog" style={{ marginTop: '20px', display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
          <button type="submit" value="cancel" autoFocus className="vg-btn">
            Cancel
          </button>
          <button
            type="submit"
            value="confirm"
            className={destructive ? 'vg-btn vg-btn-danger' : 'vg-btn vg-btn-primary'}
          >
            {confirmLabel}
          </button>
        </form>
      </div>
    </dialog>
  )
}
