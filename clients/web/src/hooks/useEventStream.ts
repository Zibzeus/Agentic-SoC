import { useEffect, useRef, useState } from 'react'
import { getToken } from '../api'

export type StreamStatus = 'live' | 'reconnecting' | 'offline'

export interface StreamEvent {
  event_type: string
  tenant_id?: string
  entity_id?: string
  updated_at?: string
}

interface UseEventStreamOptions {
  enabled: boolean
  onEvent: (event: StreamEvent) => void
  onAuthError: () => void
}

export function useEventStream({ enabled, onEvent, onAuthError }: UseEventStreamOptions): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>('offline')
  const onEventRef = useRef(onEvent)
  const onAuthErrorRef = useRef(onAuthError)

  useEffect(() => {
    onEventRef.current = onEvent
    onAuthErrorRef.current = onAuthError
  }, [onEvent, onAuthError])

  useEffect(() => {
    if (!enabled) {
      setStatus('offline')
      return
    }

    let cancelled = false
    let activeController: AbortController | null = null
    let timer: ReturnType<typeof setTimeout> | null = null
    let attempt = 0

    const scheduleReconnect = () => {
      if (cancelled) return
      setStatus('reconnecting')
      const delay = Math.min(30000, 1000 * 2 ** attempt)
      attempt += 1
      timer = setTimeout(() => {
        void connect()
      }, delay)
    }

    const connect = async () => {
      const token = getToken()
      if (!token || cancelled) {
        setStatus('offline')
        return
      }
      const controller = new AbortController()
      activeController = controller

      try {
        const res = await fetch('/api/v1/stream/events', {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal
        })

        if (res.status === 401 || res.status === 403) {
          setStatus('offline')
          onAuthErrorRef.current()
          return
        }

        if (!res.ok || !res.body) {
          scheduleReconnect()
          return
        }

        attempt = 0
        setStatus('live')

        const reader = res.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ''

        while (!cancelled) {
          const { done, value } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const blocks = buffer.split('\n\n')
          buffer = blocks.pop() ?? ''

          for (const block of blocks) {
            if (!block.trim() || block.startsWith(':')) continue
            let eventName = 'message'
            let dataLine = ''
            for (const line of block.split('\n')) {
              if (line.startsWith('event:')) eventName = line.slice(6).trim()
              else if (line.startsWith('data:')) dataLine += line.slice(5).trim()
            }
            if (!dataLine || eventName === 'connected') continue
            try {
              const parsed = JSON.parse(dataLine) as StreamEvent
              onEventRef.current({ ...parsed, event_type: parsed.event_type || eventName })
            } catch (err) {
              console.warn('Ignored malformed SSE frame:', err)
            }
          }
        }

        if (!cancelled) scheduleReconnect()
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === 'AbortError')) return
        scheduleReconnect()
      }
    }

    void connect()

    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
      if (activeController) activeController.abort()
    }
  }, [enabled])

  return status
}
