// What the update card shows, apart from React so that it can be tested.
import type { Release } from './api'

export type Card =
  | { kind: 'none' }
  /** A newer version; `command` when this server has no updater. */
  | { kind: 'available'; version: string; command: boolean }
  /** percent: undefined while there is nothing to measure. */
  | { kind: 'working'; version: string; step: 'starting' | 'downloading' | 'installing'; percent?: number }
  | { kind: 'done'; version: string }
  | { kind: 'failed'; version: string; error: string }

/**
 * `watching`: this page has seen the update under way, so its end is news
 * here; otherwise an old "done" says nothing.
 */
export function cardOf(r: Release | undefined, watching: boolean): Card {
  if (!r) return { kind: 'none' }
  const u = r.self_update
  const version = u?.version ?? r.latest ?? ''
  switch (u?.state) {
    case 'pending':
      return { kind: 'working', version, step: 'starting' }
    case 'downloading':
      return { kind: 'working', version, step: 'downloading', percent: u.percent }
    case 'installing':
      return { kind: 'working', version, step: 'installing' }
    case 'done':
      if (watching && r.current === u.version) return { kind: 'done', version }
      break
    case 'failed':
      // Of a version still to be installed: a newer one, or the installer, leaves it behind.
      if (r.update_available && (!u.version || u.version === r.latest)) return { kind: 'failed', version, error: u.error ?? 'Unknown error' }
  }
  if (r.update_available && r.latest) return { kind: 'available', version: r.latest, command: !u }
  return { kind: 'none' }
}

/** What closing the card remembers: the same news does not come back, the next does. */
export const cardKey = (c: Card, at?: string | null): string =>
  c.kind === 'available' ? `available:${c.version}` : c.kind === 'failed' ? `failed:${c.version}:${at ?? ''}` : c.kind
