import type { Machine } from './api'

/** A machine counts as online if it polled its network map recently. */
export const ONLINE_WINDOW_MS = 2 * 60 * 1000

export function isOnline(m: Machine, now: number): boolean {
  return now - Date.parse(m.last_seen_at) < ONLINE_WINDOW_MS
}

/**
 * The agent reports "<goos>/<arch> · <distro> · <kernel>", the last two when
 * known ("linux/amd64 · Debian GNU/Linux 12 (bookworm) · 6.1.0-28-amd64").
 * Anything else is shown as it came.
 */
export function osInfo(os: string | null | undefined): { name: string; arch?: string; kernel?: string } | undefined {
  if (!os) return undefined
  const [platform, ...rest] = os.split(' · ')
  const [, goos, arch] = /^(\w+)\/(\w+)$/.exec(platform) ?? []
  if (!goos) return { name: os }
  // With one part only, a kernel starts with a digit and a distro does not.
  const distro = rest.length > 1 || (rest[0] && !/^\d/.test(rest[0])) ? rest[0] : undefined
  const kernel = rest.length > 1 ? rest[1] : distro ? undefined : rest[0]
  const name = distro?.replace(' GNU/Linux', '') ?? ({ linux: 'Linux', darwin: 'macOS' }[goos] ?? goos)
  return { name, arch, kernel }
}

export type MachineKind = 'Persistent' | 'Ephemeral' | 'Access'

export function machineKind(m: Machine): MachineKind {
  if (m.access_id) return 'Access'
  if (m.ephemeral) return 'Ephemeral'
  return 'Persistent'
}

function span(ms: number): string {
  const s = Math.round(Math.abs(ms) / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 24) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`
  const d = Math.floor(h / 24)
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`
}

/** "now", "12s ago", "in 42m". */
export function rel(iso: string | null | undefined, now: number): string {
  if (!iso) return 'Never'
  const diff = Date.parse(iso) - now
  if (Math.abs(diff) < 5000) return 'now'
  return diff > 0 ? `in ${span(diff)}` : `${span(diff)} ago`
}

export function left(iso: string, now: number): string {
  const diff = Date.parse(iso) - now
  return diff > 0 ? span(diff) : '—'
}

/** Share of a grant's lifetime still left, 0..1. */
export function remaining(createdIso: string, expiresIso: string, now: number): number {
  const total = Date.parse(expiresIso) - Date.parse(createdIso)
  const rest = Date.parse(expiresIso) - now
  if (total <= 0) return 0
  return Math.max(0, Math.min(1, rest / total))
}

const DATE = new Intl.DateTimeFormat('en', { dateStyle: 'medium' })
const DATE_TIME = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' })

/** "Dec 27, 2026", or with the time. */
export const dateOf = (iso: string) => DATE.format(new Date(iso))
export const dateTimeOf = (iso: string) => DATE_TIME.format(new Date(iso))

export function parsePorts(s: string): number[] {
  return s
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((p) => Number(p))
}

export function parseTags(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean)
}

/** Does an access selector (node:x, tag:y) match this machine? */
export function selects(sel: string, m: Machine): boolean {
  if (sel === `node:${m.name}`) return true
  if (sel.startsWith('tag:')) return m.tags.includes(sel.slice(4))
  return m.subject != null && sel === m.subject
}

type Updatable = { update_available?: boolean; update_blocked?: string | null; update?: { target: string | null; state: string; error: string | null } }

/** The machine's update as the lists show it: under way, possible from here, or neither. */
export function machineUpdate(m: Updatable): { busy: boolean; possible: boolean; label?: string; why?: string } {
  const u = m.update
  const busy = u?.state === 'pending' || u?.state === 'downloading' || u?.state === 'applying'
  if (busy) return { busy, possible: false, label: u!.state === 'pending' ? 'Update ordered' : 'Updating…', why: u!.state === 'pending' ? 'It starts when the machine is connected' : undefined }
  if (!m.update_available) return { busy, possible: false }
  const blocked: Record<string, string> = {
    no_capability: 'Its relnet is too old to update from here: run the install command on it again',
    no_supervisor: 'relnet does not run as a service on it: run the install command on it again',
    no_asset: 'The new release does not have a version for its system',
  }
  if (m.update_blocked) return { busy, possible: false, label: 'Update available', why: blocked[m.update_blocked] ?? m.update_blocked }
  if (u?.state === 'failed') return { busy, possible: true, label: 'Update failed', why: u.error ?? undefined }
  return { busy, possible: true, label: 'Update available', why: 'A newer relnet release is available' }
}

/** Copies text. Browsers only have navigator.clipboard with HTTPS; by IP, the old way. */
export async function copyText(text: string): Promise<void> {
  if (navigator.clipboard) return navigator.clipboard.writeText(text)
  const focused = document.activeElement
  const area = document.createElement('textarea')
  area.value = text
  area.style.position = 'fixed'
  area.style.opacity = '0'
  // Inside the open dialog: what is outside of it cannot be selected.
  ;(focused?.closest('dialog') ?? document.querySelector('dialog[open]') ?? document.body).append(area)
  area.focus()
  area.select()
  const ok = document.execCommand('copy')
  area.remove()
  if (focused instanceof HTMLElement) focused.focus()
  if (!ok) throw new Error('the browser did not copy the text')
}
