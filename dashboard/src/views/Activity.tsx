import type { Network, RelnetEvent } from '../api'
import { useState } from 'react'
import { CountPill, Empty, ListToolbar, PageHeader, SearchInput } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { rel } from '../util'
import { Select } from '../components/Select'

const GREEN = 'var(--success-solid)'
const RED = 'var(--danger-solid)'
const INDIGO = 'var(--accent-blue)'
const AMBER = 'var(--warning-solid)'
const GRAY = 'var(--fg-muted)'

/** Dot color per event type; anything else is drawn neutral. */
export const EVENT_COLOR: Record<string, string> = {
  'network.created': INDIGO,
  'network.deleted': RED,
  'node.registered': GREEN,
  'node.removed': RED,
  'node.key_rotated': INDIGO,
  'node.key_expired': AMBER,
  'node.key_reuse_detected': RED,
  'node.routes_changed': INDIGO,
  'access.created': INDIGO,
  'access.updated': INDIGO,
  'access.revoked': RED,
  'access.expired': GRAY,
  'access_request.created': AMBER,
  'access_request.approved': GREEN,
  'access_request.denied': RED,
  'access_request.cancelled': GRAY,
  'access_request.expired': GRAY,
  'auth_key.created': INDIGO,
  'auth_key.revoked': GRAY,
  'auth_key.rotated': INDIGO,
  'acl.updated': INDIGO,
  'api_token.rotated': INDIGO,
  'api_token.created': INDIGO,
  'api_token.revoked': GRAY,
  'api_token.reset': AMBER,
  'node.disabled': AMBER,
  'node.enabled': GREEN,
  'user.groups_refresh_failed': AMBER,
  'user.created': GREEN,
  'user.deleted': RED,
  'user.role_changed': INDIGO,
  'user.password_changed': INDIGO,
  'user.password_reset_created': AMBER,
  'user.totp_enabled': GREEN,
  'user.totp_disabled': AMBER,
  'role.created': INDIGO,
  'role.updated': INDIGO,
  'role.deleted': RED,
  'webhook.disabled': AMBER,
  'server.leader_changed': AMBER,
  'server.update_requested': INDIGO,
  'server.update_check_changed': INDIGO,
  'server.relay_link_changed': AMBER,
}

/** Events that may mean an attack: shown in red in every list. */
export const ALARMING = new Set(['node.key_reuse_detected'])

type D = Record<string, unknown>
const s = (v: unknown) => (typeof v === 'string' ? v : '')
const list = (v: unknown) => (Array.isArray(v) ? (v as unknown[]).map(String) : [])
const ports = (d: D) => list(d.ports).join(', ')
const obj = (v: unknown): D => (v && typeof v === 'object' ? (v as D) : {})
/** `node:db` → `db`: the API's node selectors are machines in the UI. */
const who = (sel: string) => sel.replace(/^node:/, '')
const asked = (d: D) => `${who(s(d.subject))} asked for ${who(s(d.target))} on ${ports(d)}`

/** `token:<id>` / `user:<email>` → "API token tok_…" / the email. */
export function actor(a: string): string {
  if (a.startsWith('token:')) return `API token ${a.slice(6)}`
  if (a.startsWith('user:')) return a.slice(5)
  if (a.startsWith('auto:tag:')) return `auto-approval for tag:${a.slice(9)}`
  if (a === 'auto:policy') return 'the policy'
  return a || 'someone'
}

const REMOVED: Record<string, string> = {
  deleted: 'removed through the API',
  left: 'left the network',
  expired: 'its time to live ran out',
  inactive: 'an ephemeral machine that stopped checking in',
  access_revoked: 'the grant it joined with was revoked',
  access_expired: 'the grant it joined with expired',
  user_deleted: 'its owner was deleted',
}

/** Why a machine was disabled (Node.disabled.reason). */
const DISABLED: Record<string, string> = {
  idp_group_removed: 'its owner left the groups that gave them access',
  idp_user_inactive: 'its owner is no longer active at the identity provider',
  member_removed: 'its owner was removed from the network',
  admin: 'by an admin',
}

const policyName = (p: string) => (p === 'grants' ? 'grants (only granted access)' : p === 'open' ? 'open (every machine reaches every other)' : p)

/** One human sentence per event, from its data snapshot. */
export function describe(e: RelnetEvent): string {
  const d = e.data
  switch (e.type) {
    case 'network.created':
      return `Network ${s(d.name)} created with policy ${policyName(s(d.policy))}`
    case 'network.updated': {
      const keys = [
        d.key_rotation !== undefined && `key rotation ${s(d.key_rotation) || 'off'}`,
        d.key_expiry !== undefined && `key expiry ${s(d.key_expiry) || 'never'}`,
        d.human_key_expiry !== undefined && `sign-in key expiry ${s(d.human_key_expiry) || 'never'}`,
        obj(d.ipv6).enabled === true && 'IPv6 on',
      ].filter(Boolean)
      return `Network ${s(d.name)} settings changed · policy ${s(d.policy)}${keys.length ? ` · ${keys.join(', ')}` : ''}`
    }
    case 'network.deleted':
      return `Network ${s(d.name)} deleted, with all its machines, grants and keys`
    case 'node.registered':
      return `${s(d.name)} joined${d.ephemeral ? ' as an ephemeral machine' : ''} (${s(d.ip)})`
    case 'node.updated':
      return `${s(d.name)} was updated${Array.isArray(d.tags) ? ` · tags: ${list(d.tags).join(', ') || 'none'}` : ''}`
    case 'node.removed':
      return `${s(d.name)} removed: ${REMOVED[s(d.reason)] ?? s(d.reason)}`
    case 'node.key_rotated':
      return `${s(d.name)} rotated its WireGuard key`
    case 'node.key_expired':
      return `${s(d.name)}'s key expired: it is cut off until it is renewed or signs in again`
    case 'node.key_reuse_detected':
      return `Possible stolen key: a retired key of ${s(d.name)} was used${s(d.remote_ip) ? ` from ${s(d.remote_ip)}` : ''}${s(d.kind) ? ` (${s(d.kind)})` : ''}`
    case 'node.routes_changed': {
      const name = s(obj(d.node).name) || s(d.node)
      const reason = s(d.reason)
      if (reason === 'advertised') return `${name} now advertises ${list(d.advertised).join(', ') || 'no routes'}`
      if (reason === 'failover') return `${name} took over ${list(d.primary).join(', ') || 'routes'} as primary after a failover`
      return `${name}'s approved routes: ${list(d.approved).join(', ') || 'none'}`
    }
    case 'access.created':
      return `${who(s(d.subject))} can reach ${who(s(d.target))} on ${ports(d)}`
    case 'access.updated':
      return `${who(s(d.subject))} → ${who(s(d.target))} :${ports(d)} changed`
    case 'access.revoked':
      return `${who(s(d.subject))} → ${who(s(d.target))} :${ports(d)} revoked`
    case 'access.expired':
      return `${who(s(d.subject))} → ${who(s(d.target))} :${ports(d)} expired`
    case 'access_request.created':
      return `${asked(d)}, for ${s(d.ttl)}`
    case 'access_request.approved':
      return `${asked(d)}: approved by ${actor(s(d.decided_by))}`
    case 'access_request.denied':
      return `${asked(d)}: denied by ${actor(s(d.decided_by))}`
    case 'access_request.cancelled':
      return `${asked(d)}: cancelled`
    case 'access_request.expired':
      return `${asked(d)}: nobody answered in time`
    case 'auth_key.created':
      return `Auth key ${s(d.description) || s(d.id)} created`
    case 'auth_key.revoked':
      return `Auth key ${s(d.description) || s(d.id)} revoked`
    case 'auth_key.rotated': {
      const o = obj(d.old)
      return `Auth key ${s(o.description) || s(o.id)} rotated: ${s(obj(d.new).id)} replaces ${s(o.id)}`
    }
    case 'api_token.created':
      return `API token ${s(d.description) || s(d.id)} created`
    case 'api_token.revoked':
      return `API token ${s(d.description) || s(d.id)} revoked`
    case 'api_token.reset':
      return 'Server admin tokens reset from the command line (relnet control reset-admin-token)'
    case 'node.disabled': {
      const why = s(obj(d.disabled).reason)
      return `${s(d.name)} disabled${why ? `: ${DISABLED[why] ?? why}` : ''}`
    }
    case 'node.enabled':
      return `${s(d.name)} enabled again`
    case 'acl.updated':
      return `Policy updated to v${String(d.version ?? '?')} by ${actor(s(d.author))}`
    case 'api_token.rotated':
      return `API token ${s(d.description) || s(d.id)} rotated`
    case 'user.created':
      return `${s(d.email) || s(d.name)} ${d.role ? `joined with the role ${s(d.role_name) || s(d.role)}` : 'signed in for the first time'}`
    case 'user.updated': {
      const u = obj(d.user)
      const add = list(d.groups_added)
      const rm = list(d.groups_removed)
      const parts = [add.length && `added to ${add.join(', ')}`, rm.length && `removed from ${rm.join(', ')}`].filter(Boolean)
      const via = s(d.source) === 'refresh' ? ' (group refresh)' : s(d.source) === 'admin' ? ' (by an admin)' : ''
      return `${s(u.email) || s(d.user)} ${parts.length ? parts.join(', ') : 'was updated'}${via}`
    }
    case 'user.groups_refresh_failed': {
      const u = obj(d.user)
      const n = Number(d.failures ?? 0)
      return `Could not refresh the groups of ${s(u.email) || s(d.user)}${n > 1 ? ` (${n} times in a row)` : ''}: ${s(d.error) || 'provider error'}`
    }
    case 'user.deleted':
      return `${s(d.email) || s(d.name)} deleted, with their machines`
    case 'user.role_changed':
      return `${s(d.email)}: ${s(d.previous_role_name) || s(d.previous_role)} → ${s(d.role_name) || s(d.role)}, by ${actor(s(d.by))}`
    case 'user.password_changed':
      if (d.via === 'server') return `The password of ${s(d.email)} was reset on the server`
      if (d.via === 'reset_link') return `${s(d.email)} set a new password with the link from ${actor(s(d.by))}`
      return `${s(d.email)} changed their password`
    case 'user.password_reset_created':
      return `${actor(s(d.by))} made a link for ${s(d.email)} to set a new password`
    case 'user.totp_enabled':
      return `${s(d.email)} turned on two-factor sign-in`
    case 'user.totp_disabled':
      if (d.via === 'server') return `Two-factor sign-in of ${s(d.email)} was turned off on the server`
      if (d.via === 'admin') return `${actor(s(d.by))} turned off two-factor sign-in for ${s(d.email)}`
      return `${s(d.email)} turned off two-factor sign-in`
    case 'server.update_check_changed':
      return `${actor(s(d.by))} turned ${d.enabled ? 'on' : 'off'} the search for new relnet versions`
    case 'server.update_requested':
      return `${actor(s(d.by))} asked to update this server from ${s(d.previous_version)} to ${s(d.version)}`
    case 'role.created':
      return `Role ${s(d.name)} created by ${actor(s(d.by))}`
    case 'role.updated':
      return `Role ${s(d.name)} changed by ${actor(s(d.by))} · ${list(d.permissions).join(', ')}`
    case 'role.deleted':
      return `Role ${s(d.name)} deleted by ${actor(s(d.by))}`
    case 'webhook.test':
      return `Test event sent to webhook ${s(d.webhook_id)}`
    case 'webhook.disabled':
      return `Webhook ${s(d.url)} turned off after failing for 24 h`
    case 'server.leader_changed':
      return `Control instance ${s(d.instance_id)} is now the leader (epoch ${String(d.epoch ?? '?')})`
    case 'server.relay_link_changed':
      return `Relay link between ${s(d.a)} and ${s(d.b)} is ${d.up ? 'up' : 'down'}`
    default:
      return e.type.replace(/^node\./, 'machine.')
  }
}

/** The type as shown: the API's `node.*` events are machine events in the UI. */
export const typeLabel = (t: string) => t.replace(/^node\./, 'machine.')

const KINDS: { v: string; label: string; match: (t: string) => boolean }[] = [
  { v: 'all', label: 'All events', match: () => true },
  { v: 'machines', label: 'Machines', match: (t) => t.startsWith('node.') && t !== 'node.routes_changed' },
  { v: 'routes', label: 'Routes', match: (t) => t === 'node.routes_changed' },
  { v: 'access', label: 'Access', match: (t) => t.startsWith('access.') || t.startsWith('access_request.') },
  { v: 'policy', label: 'Policy', match: (t) => t.startsWith('acl.') },
  { v: 'keys', label: 'Auth keys', match: (t) => t.startsWith('auth_key.') },
  { v: 'tokens', label: 'API tokens', match: (t) => t.startsWith('api_token.') },
  { v: 'network', label: 'Network', match: (t) => t.startsWith('network.') },
  { v: 'webhooks', label: 'Webhooks', match: (t) => t.startsWith('webhook.') },
  { v: 'users', label: 'Users, roles and server', match: (t) => t.startsWith('user.') || t.startsWith('role.') || t.startsWith('server.') },
  { v: 'security', label: 'Security alerts', match: (t) => ALARMING.has(t) },
]

export function Activity({ network, events, live, now }: { network: Network; events: RelnetEvent[]; live: boolean; now: number }) {
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('all')
  const q = query.trim().toLowerCase()
  const shown = events.filter(
    (e) =>
      (KINDS.find((k) => k.v === kind)?.match(e.type) ?? true) &&
      (!q || e.type.includes(q) || typeLabel(e.type).includes(q) || describe(e).toLowerCase().includes(q)),
  )

  return (
    <div className="view">
      <PageHeader title="Activity" description={`Everything that changes in ${network.name}, as it happens.`} />
      <ListToolbar
        action={
          <span className="live" title={live ? 'New events appear as they happen' : 'Connecting to the server'}>
            <span className="dot" style={{ background: live ? 'var(--success-solid)' : 'var(--fg-muted)' }} />
            {live ? 'Live' : 'Connecting…'}
          </span>
        }
      >
        <SearchInput label="Search activity" placeholder="Search by machine, tag or event" value={query} onChange={setQuery} />
        <Select variant="filter" label="Event type" value={kind} onChange={setKind} options={KINDS.map((k) => ({ value: k.v, label: k.label }))} />
      </ListToolbar>
      <CountPill n={shown.length} one="event" many="events" />

      {events.length === 0 && live ? (
        <EmptyState scene="activity" title="No events yet">
          Every change in {network.name} shows up here as it happens.
        </EmptyState>
      ) : shown.length === 0 ? (
        <Empty>{events.length ? 'No events match.' : 'Loading…'}</Empty>
      ) : (
        <div className="event-list">
          {shown.map((e) => (
            <div key={e.id} className="event">
              <span className="dot" style={{ background: EVENT_COLOR[e.type] ?? 'var(--fg-soft)' }} />
              <span className="cell-stack">
                <span className="mono small soft">{typeLabel(e.type)}</span>
                <span style={{ color: ALARMING.has(e.type) ? 'var(--danger-fg)' : 'var(--fg)' }}>{describe(e)}</span>
              </span>
              <span className="small muted" title={e.created_at}>
                {rel(e.created_at, now)}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
