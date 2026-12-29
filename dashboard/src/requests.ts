import type { AccessRequest } from './api'
import type { Duration } from './components/Duration'

const UNIT_MS: Record<string, number> = { d: 86_400_000, h: 3_600_000, m: 60_000, s: 1000 }

/** The API's durations ("90s", "1h30m", "7d") in milliseconds; undefined for anything else. */
export function ttlMs(ttl: string): number | undefined {
  if (!/^(\d+[dhms])+$/.test(ttl)) return undefined
  return [...ttl.matchAll(/(\d+)([dhms])/g)].reduce((sum, [, n, unit]) => sum + Number(n) * UNIT_MS[unit], 0)
}

/** A duration for the form, in the largest unit that keeps it whole; empty when it is not whole minutes. */
export function durationOf(ttl: string): Duration {
  const ms = ttlMs(ttl)
  for (const unit of ['d', 'h', 'm'] as const) if (ms && ms % UNIT_MS[unit] === 0) return { amount: String(ms / UNIT_MS[unit]), unit }
  return { amount: '', unit: 'h' }
}

/** What approving sends: only what is less than asked for. Never more: the server refuses that too. */
export function approval(r: Pick<AccessRequest, 'ports' | 'ttl'>, ports: number[], ttl?: string): { body: { ports?: number[]; ttl?: string } } | { error: string } {
  const given = r.ports.filter((p) => ports.includes(p))
  if (!given.length) return { error: 'Choose at least one port.' }
  const [asked, chosen] = [ttlMs(r.ttl), ttl === undefined ? undefined : ttlMs(ttl)]
  if (asked !== undefined && chosen !== undefined && chosen > asked) return { error: `They asked for ${r.ttl}: you can give that or less.` }
  return { body: { ...(given.length < r.ports.length && { ports: given }), ...(chosen !== undefined && chosen !== asked && { ttl }) } }
}

/** When an access would end with a new duration, counted from now; undefined when it keeps its own. */
export function durationEdit(expires: string, ttl: string | undefined, now: number): { expires: string; longer: boolean } | undefined {
  const ms = ttl === undefined ? undefined : ttlMs(ttl)
  if (!ms || ms > 90 * UNIT_MS.d) return undefined
  return { expires: new Date(now + ms).toISOString(), longer: now + ms > Date.parse(expires) }
}

export interface AutoApproval {
  src: string[]
  dst: string[]
  ports: string[]
  max_ttl: string
}

const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : [])

/** The rules of auto_approvers.access of a policy, which may be half-typed. */
export function autoApprovals(doc: unknown): AutoApproval[] {
  const list = (doc as { auto_approvers?: { access?: unknown } | null } | null | undefined)?.auto_approvers?.access
  if (!Array.isArray(list)) return []
  return list
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({ src: strings(r.src), dst: strings(r.dst), ports: strings(r.ports), max_ttl: typeof r.max_ttl === 'string' ? r.max_ttl : '' }))
}
