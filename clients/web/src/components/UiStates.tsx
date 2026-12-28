interface StatusBannerProps {
  tone: 'error' | 'success'
  message: string
  onRetry?: () => void
}

export function StatusBanner({ tone, message, onRetry }: StatusBannerProps) {
  const isError = tone === 'error'
  return (
    <div role={isError ? 'alert' : 'status'} className={`vg-banner ${tone}`}>
      <span style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
        <span aria-hidden="true" style={{ fontWeight: 700 }}>
          {isError ? '!' : '✓'}
        </span>
        <span>
          {isError ? 'Error: ' : ''}
          {message}
        </span>
      </span>
      {onRetry && (
        <button type="button" className="vg-btn" style={{ minHeight: '28px', fontSize: '0.75rem' }} onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  )
}

interface EmptyStateProps {
  title: string
  description: string
  actionLabel?: string
  onAction?: () => void
}

export function EmptyState({ title, description, actionLabel, onAction }: EmptyStateProps) {
  return (
    <div className="vg-empty">
      <div style={{ fontSize: '0.9375rem', fontWeight: 600, color: 'var(--tx0)' }}>{title}</div>
      <p style={{ margin: 0, maxWidth: '420px', fontSize: '0.8125rem', color: 'var(--tx2)' }}>{description}</p>
      {actionLabel && onAction && (
        <button type="button" className="vg-btn vg-btn-primary" style={{ marginTop: '6px' }} onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  )
}

interface LoadingSkeletonProps {
  label?: string
  cards?: number
  rows?: number
}

export function LoadingSkeleton({ label = 'Loading content…', cards = 2, rows = 3 }: LoadingSkeletonProps) {
  return (
    <div>
      <p role="status" className="visually-hidden">
        {label}
      </p>
      <div className="skeleton" aria-busy="true" aria-hidden="true" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
        {Array.from({ length: cards }).map((_, i) => (
          <div key={i} className="skeleton-card">
            <div className="skeleton-line" style={{ width: '36%', height: '16px' }} />
            {Array.from({ length: rows }).map((__, r) => (
              <div key={r} className="skeleton-line" style={{ width: `${92 - r * 14}%` }} />
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}
