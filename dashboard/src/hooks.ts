import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError, type RelnetEvent } from './api'

/** Loads `fn` and reloads it whenever `deps` change (e.g. on new events). */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | undefined>()
  const [error, setError] = useState<string | undefined>()
  const [loading, setLoading] = useState(true)
  const seq = useRef(0)

  const load = useCallback(() => {
    const mine = ++seq.current
    setLoading(true)
    fn()
      .then((d) => {
        if (mine !== seq.current) return
        setData(d)
        setError(undefined)
      })
      .catch((e: unknown) => {
        if (mine !== seq.current) return
        setError(e instanceof Error ? e.message : String(e))
      })
      .finally(() => mine === seq.current && setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  useEffect(load, [load])
  return { data, error, loading, reload: load }
}

/** The browser tab's title: "Routes - Relnet". */
export function useTitle(page: string) {
  useEffect(() => {
    document.title = `${page} - Relnet`
  }, [page])
}

/** Re-renders every `ms` so relative times stay fresh. */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms)
    return () => clearInterval(t)
  }, [ms])
  return now
}

const KEEP = 200

/**
 * Follows the event log by long-poll (GET /v1/events?wait=) while `on`: one
 * network's, or without `network` everything the credential may see.
 * Returns the latest events (newest first) and a counter that changes on
 * every new event, so views can refetch.
 */
export function useEvents(on: boolean, network: string | undefined) {
  const [events, setEvents] = useState<RelnetEvent[]>([])
  const [tick, setTick] = useState(0)
  const [live, setLive] = useState(false)

  useEffect(() => {
    setEvents([])
    setLive(false)
    if (!on) return
    const ctrl = new AbortController()
    let stopped = false

    ;(async () => {
      let cursor: string | undefined
      let backlog: RelnetEvent[] = []
      // Catch up on the retained log first, then follow it.
      for (;;) {
        const page = await api.events({ network, cursor }, ctrl.signal)
        backlog = backlog.concat(page.data).slice(-KEEP)
        cursor = page.next_cursor ?? cursor
        if (page.data.length === 0) break
      }
      if (stopped) return
      setEvents(backlog.reverse())
      setLive(true)
      while (!stopped) {
        try {
          const page = await api.events({ network, cursor, wait: 30 }, ctrl.signal)
          cursor = page.next_cursor ?? cursor
          if (page.data.length) {
            setEvents((prev) => [...page.data.slice().reverse(), ...prev].slice(0, KEEP))
            setTick((t) => t + 1)
          }
          setLive(true)
        } catch (e) {
          if (stopped) return
          if (e instanceof ApiError && e.status === 401) return
          setLive(false)
          await new Promise((r) => setTimeout(r, 3000))
        }
      }
    })().catch(() => {
      if (stopped) return
      setLive(false)
    })

    return () => {
      stopped = true
      ctrl.abort()
    }
  }, [on, network])

  return { events, tick, live }
}
