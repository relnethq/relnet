import type { Machine } from './api'
import { isOnline, machineKind, osInfo } from './util'
import { isExitPrefix } from './views/ExitNode'

// The search box of Machines: free words plus key:value filters, all of them
// required. "web managedby:ana@example.com is:online os:\"macOS 26\""

/** Who manages a machine, as shown: an email, or token:<id>. */
export function managedBy(m: Machine): string {
  return (m.managed_by ?? m.owner ?? '').replace(/^user:/, '')
}

type Filter = {
  hint: string
  match: (m: Machine, value: string, now: number) => boolean
  /** Values to suggest. */
  values: (m: Machine, now: number) => string[]
}

const approved = (m: Machine) => m.routes?.approved ?? []

const IS: Record<string, (m: Machine, now: number) => boolean> = {
  online: isOnline,
  offline: (m, now) => !isOnline(m, now),
  persistent: (m) => machineKind(m) === 'Persistent',
  ephemeral: (m) => machineKind(m) === 'Ephemeral',
  access: (m) => machineKind(m) === 'Access',
  expired: (m) => m.key_status === 'expired',
  outdated: (m) => !!m.update_available,
  'exit-node': (m) => approved(m).some(isExitPrefix),
  subnets: (m) => approved(m).some((p) => !isExitPrefix(p)),
}

const FILTERS: Record<string, Filter> = {
  // Prefix, not substring: ana@… must not find juana@….
  managedby: { hint: 'Email of who added it', match: (m, v) => managedBy(m).toLowerCase().startsWith(v), values: (m) => [managedBy(m)] },
  is: { hint: 'Status or type', match: (m, v, now) => Object.hasOwn(IS, v) && IS[v](m, now), values: () => Object.keys(IS) },
  tag: { hint: 'Exact tag', match: (m, v) => m.tags.some((t) => t.toLowerCase() === v), values: (m) => m.tags },
  os: { hint: 'Operating system', match: (m, v) => `${osInfo(m.os)?.name}\n${m.os}`.toLowerCase().includes(v) && !!m.os, values: (m) => [osInfo(m.os)?.name ?? ''] },
  version: { hint: 'relnet version', match: (m, v) => (m.agent_version ?? '').toLowerCase().startsWith(v), values: (m) => [m.agent_version ?? ''] },
  ip: { hint: 'Mesh address', match: (m, v) => [m.ip, m.ip6 ?? ''].some((x) => x.toLowerCase().startsWith(v)), values: (m) => [m.ip] },
  name: { hint: 'Machine name', match: (m, v) => m.name.toLowerCase().includes(v), values: (m) => [m.name] },
}

/** Splits on spaces, except inside quotes: os:"macOS 26". */
const tokens = (query: string) => query.match(/(?:"[^"]*"?|[^\s"])+/g) ?? []

/** The filter of a token; undefined for plain words, IPv6 addresses included. */
function parse(token: string): { filter: Filter; value: string } | undefined {
  const i = token.indexOf(':')
  const key = token.slice(0, Math.max(i, 0)).toLowerCase()
  return Object.hasOwn(FILTERS, key) ? { filter: FILTERS[key], value: token.slice(i + 1).replaceAll('"', '').toLowerCase() } : undefined
}

export function searchMachines(machines: Machine[], query: string, now: number): Machine[] {
  const all = tokens(query)
  return machines.filter((m) =>
    all.every((t) => {
      const f = parse(t)
      if (f) return !f.value || f.filter.match(m, f.value, now) // "tag:" alone: still typing
      const word = t.replaceAll('"', '').toLowerCase()
      return [m.name, m.fqdn, m.ip, m.ip6 ?? '', m.os ?? '', m.agent_version ?? '', managedBy(m), ...m.tags].some((x) => x.toLowerCase().includes(word))
    }),
  )
}

/** Where the token being typed starts (the end, after a space). */
const lastStart = (query: string) => query.length - (/(?:"[^"]*"?|[^\s"])+$/.exec(query)?.[0].length ?? 0)

/** Whole queries to offer: what is typed, with its last token completed. */
export function suggestQueries(machines: Machine[], query: string, now: number): string[] {
  const start = lastStart(query)
  const last = query.slice(start).toLowerCase()
  const keys = Object.keys(FILTERS).map((k) => `${k}:`)
  const values = (k: string) =>
    [...new Set(machines.flatMap((m) => FILTERS[k].values(m, now)))]
      .filter(Boolean)
      .map((v) => `${k}:${/\s/.test(v) ? `"${v}"` : v}`)
  const typed = parse(last)
  const options = typed ? values(last.slice(0, last.indexOf(':'))) : last ? [...keys, ...Object.keys(FILTERS).flatMap(values)] : keys
  return options.filter((o) => o.toLowerCase().includes(last)).map((o) => query.slice(0, start) + o)
}

/** What a suggestion adds, and the meaning of a bare key. */
export function describeSuggestion(query: string): { text: string; hint?: string } {
  const text = query.slice(lastStart(query))
  return { text, hint: text.endsWith(':') ? FILTERS[text.slice(0, -1)]?.hint : undefined }
}
