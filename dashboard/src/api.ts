// Thin client for the relnet control API (api/openapi.yaml). The dashboard
// uses only the public API, like the CLI.

import { installScript, shellQuote } from './shell'

export type Policy = 'open' | 'grants'

export interface Network {
  id: string
  name: string
  cidr: string
  dns_suffix: string
  policy: Policy
  created_at: string
  /** Key lifetimes (M4): "90d", "12h"… or null for off. */
  key_rotation?: string | null
  key_expiry?: string | null
  human_key_expiry?: string | null
  /** 0.8.0: IPv6 inside the mesh. */
  ipv6?: NetworkIPv6
}

export interface NetworkIPv6 {
  enabled: boolean
  /** The network's ULA /64; null while IPv6 is off. */
  prefix: string | null
}

/** One (machine, prefix) advertised in the network, approved or not (M5). */
export interface Route {
  node_id: string
  /** The machine's name. */
  node: string
  prefix: string
  advertised_at: string
  approved: boolean
  approved_at: string | null
  /** `token:<id>`, `user:<email>` or `auto:tag:<tag>`; null = not approved. */
  approved_by: string | null
  primary: boolean
  exit_node: boolean
  /** 0.8.0: the router also lets this prefix's machines open connections into the mesh. */
  lan_ingress?: boolean
  online: boolean
}

/** `Node.routes` (M5): a machine's subnet routes, sorted. */
export interface NodeRoutes {
  advertised: string[]
  approved: string[]
  primary: string[]
  /** 0.8.0: advertised prefixes whose machines may open connections into the mesh. */
  lan_ingress?: string[]
  /** 0.9.0: false = the router keeps the real source address; null = not reported. */
  snat?: boolean | null
}

export interface Machine {
  id: string
  name: string
  fqdn: string
  ip: string
  /** 0.8.0: IPv6 mesh address; null while the network has IPv6 off. */
  ip6?: string | null
  public_key: string
  tags: string[]
  subject?: string | null
  ephemeral: boolean
  last_seen_at: string
  expires_at: string | null
  network_id: string
  auth_key_id: string | null
  access_id: string | null
  created_at: string
  listen_port: number | null
  endpoints: string[]
  observed_ip: string | null
  discovered_endpoints: string[]
  /** Reported by the agent; null until it does (older control: absent). */
  agent_version?: string | null
  os?: string | null
  /** 0.9.0: the agent runs a release older than the latest one the control knows of. */
  update_available?: boolean
  /** 0.11.0: its last update. */
  update?: { target: string | null; state: 'none' | 'pending' | 'downloading' | 'applying' | 'done' | 'failed'; error: string | null; at: string | null }
  /** 0.11.0: why it cannot be updated from here (null = it can). */
  update_blocked?: string | null
  key_expires_at?: string | null
  /** `user:<email>` of the person who enrolled it through SSO (M4). */
  owner?: string | null
  /** Who added it: `owner`, or the creator of its auth key (`user:<email>` | `token:<id>`). */
  managed_by?: string | null
  /** M4 key rotation. */
  key_rotated_at?: string | null
  key_status?: 'active' | 'expired'
  /** M5: what the agent supports (e.g. "routes"). */
  capabilities?: string[]
  /** M5 subnet routes and exit node. */
  routes?: NodeRoutes
}

type Area = 'machines' | 'access' | 'policy' | 'routes' | 'dns' | 'auth_keys' | 'users'
/** What a role may do. Write includes read. */
export type Permission = `${Area}:read` | `${Area}:write` | 'webhooks:read' | 'settings:write' | 'activity:read' | 'server:read'

/** GET /v1/roles: the built-in admin and user, then the custom ones. */
export interface Role {
  id: string
  name: string
  description: string
  permissions: Permission[]
  builtin: boolean
  /** Accounts that have it. */
  users: number
  created_at: string | null
  updated_at: string | null
}

/** A person: SSO (M4) or a local account with a password. Server-wide, not per network. */
export interface User {
  id: string
  email: string
  issuer: string
  name: string
  created_at: string
  last_login_at: string | null
  groups?: string[]
  /** Local accounts: admin, user or a custom role's id; null for SSO. */
  role?: string | null
  /** Empty for SSO; older servers do not say. */
  role_name?: string
  /** Two-factor sign-in is on (local accounts). */
  totp_enabled?: boolean
  /** 0.8.0: where `groups` came from last. */
  groups_source?: 'login' | 'refresh'
  groups_refreshed_at?: string | null
  /** 0.8.0: the periodic refresh of the provider groups. */
  refresh?: { enabled: boolean; next_at: string | null; error: string | null; failures: number }
}

/** GET /v1/whoami */
export interface WhoAmI {
  token_id: string
  network_id: string | null
  user: User | null
  /** Older servers lack both: see canOf. */
  admin?: boolean
  permissions?: Permission[]
  /** 0.13.0: `agent:<name>` of an agent token, else null. */
  subject?: string | null
}

/** GET /v1/me/sessions */
export interface MySession {
  id: string
  current: boolean
  ip: string | null
  user_agent: string | null
  created_at: string
  last_used_at: string | null
  expires_at: string | null
}

export interface NetworkRef {
  id: string
  name: string
}

/** An invitation link for a network (self-hosted login). */
export interface Invite {
  id: string
  network_id: string
  role: string
  role_name?: string
  /** Who it is for (the invited person cannot change it); null: open. */
  email?: string | null
  created_by: string
  status: 'pending' | 'used' | 'expired' | 'revoked'
  used_by: string | null
  created_at: string
  expires_at: string
  used_at: string | null
  revoked_at: string | null
  /** Only in the answer to its creation. */
  secret?: string
  url?: string
}

export interface Session {
  user: User
  expires_at: string
}

/**
 * The one command that installs relnet on a machine (Linux or macOS) and joins it. It asks for the auth key
 * on the terminal (--ask-key): a key in the command line would be in `ps` for every user and in the history.
 */
export function installCommand(name?: string): string {
  const n = name?.trim()
  return installScript(location.origin, `--ask-key${n ? ` --name ${shellQuote(n)}` : ''}`)
}

export type AccessStatus = 'active' | 'expired' | 'revoked'

export interface Access {
  id: string
  subject: string
  target: string
  ports: number[]
  address: string | null
  target_ips: string[]
  description?: string
  status: AccessStatus
  effective: boolean
  warnings: { code: string; message: string }[]
  subject_node_id?: string | null
  created_at: string
  expires_at: string
  revoked_at: string | null
}

export interface AccessCheckResult {
  allowed: boolean
  reason: 'open_mesh' | 'grant' | 'acl' | 'no_grant' | 'identity_restricted' | 'same_node' | 'node_disabled'
  policy: Policy
  access_ids: string[]
  /** ACL rules that allow it (`v7:ci-db`). */
  acl_rules?: string[]
  /** M5: the subnet router or exit node the traffic goes through. */
  via?: string | null
  /** 0.9.0: every router on the way, in order. */
  via_routers?: string[]
  /** 0.9.0: the source address the destination sees; null when denied. */
  seen_as?: string | null
}

export type AccessRequestStatus = 'pending' | 'approved' | 'denied' | 'cancelled' | 'expired'

/** Somebody asking for a temporary access grant (0.13.0). */
export interface AccessRequest {
  id: string
  network_id: string
  /** `user:<email>` or `agent:<name>`. */
  subject: string
  target: string
  /** What was asked for; `access` has what was given. */
  ports: number[]
  ttl: string
  /** Text of whoever asks: untrusted. */
  reason: string
  status: AccessRequestStatus
  created_at: string
  /** When it lapses if nobody decides. */
  expires_at: string
  decided_at: string | null
  /** `user:<email>`, `token:<id>` or `auto:policy`; null = nobody (pending or expired). */
  decided_by: string | null
  /** Why it was denied; may be empty. */
  decision_reason: string
  /** The grant it became, as it is now; null unless approved. */
  access: { id: string; ports: number[]; status: AccessStatus; expires_at: string } | null
  /** When the agent got its join key; null for a person's. */
  claimed_at: string | null
}

/** GET /v1/me/targets: what the caller may ask for. */
export interface MyTargets {
  network: NetworkRef
  machines: { name: string; tags: string[] }[]
}

export interface MyAccessCheckResult {
  allowed: boolean
  reason: AccessCheckResult['reason']
  access_ids: string[]
}

export interface AuthKey {
  id: string
  description: string
  reusable: boolean
  ephemeral: boolean
  tags: string[]
  node_ttl?: string | null
  uses: number
  status: 'active' | 'used' | 'expired' | 'revoked'
  created_at: string
  expires_at: string
  revoked_at: string | null
  /** Last time a machine registered with it; older servers do not say. */
  last_used_at?: string | null
  /** 0.9.0: `user:<email>` or `token:<id>`; null for keys made before 0.9.0. */
  created_by?: string | null
}

/** GET /v1/server/release (0.9.0). */
export interface Release {
  enabled: boolean
  current: string
  latest: string | null
  url: string | null
  checked_at: string | null
  error: string | null
  update_available: boolean
  /** 0.12.0: the last update ordered from the panel; null = this server has no updater. */
  self_update?: SelfUpdate | null
  /** 0.12.0: the check can be turned on and off from here. */
  switchable?: boolean
}

export interface SelfUpdate {
  state: 'none' | 'pending' | 'downloading' | 'installing' | 'done' | 'failed'
  version: string | null
  /** Of the download. */
  percent: number
  error: string | null
  at: string | null
}

/** GET /v1/server/relay (0.8.0). */
export interface RelayStatus {
  mode: 'leader' | 'mesh'
  instances: {
    id: string
    conns: number
    links: { peer: string; up: boolean; since: string | null; rtt_ms: number | null; tx: number; rx: number; drops: number }[]
  }[]
}

export interface RelnetEvent {
  id: string
  seq: number
  type: string
  network_id: string | null
  created_at: string
  data: Record<string, unknown>
}

interface Page<T> {
  data: T[]
  next_cursor: string | null
}

export class ApiError extends Error {
  status: number
  code?: string
  /** The problem document the server answered, if any. */
  body?: any
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

// The panel signs in with a session cookie (HttpOnly, set by the server). An
// API token pasted on the sign-in page is kept here and sent as Bearer.
const TOKEN_KEY = 'relnet.token'

/** Fired on window whenever the API answers 401. */
export const UNAUTHORIZED = 'relnet:unauthorized'

// `vite dev` only: VITE_RELNET_TOKEN (scripts/dev-dashboard.sh) until the
// first sign-in or sign-out; never in a build, which the binary embeds.
export const auth = {
  get: (): string => localStorage.getItem(TOKEN_KEY) ?? (import.meta.env.DEV ? import.meta.env.VITE_RELNET_TOKEN ?? '' : ''),
  set: (t: string) => localStorage.setItem(TOKEN_KEY, t),
  /** '' (not removed): also stops the dev token. */
  clear: () => localStorage.setItem(TOKEN_KEY, ''),
}

/** 128 random bits. Not crypto.randomUUID: browsers only have it with HTTPS, and the panel also works by IP. */
function randomKey(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * One API call with full control: extra headers (If-Match…) and the response
 * headers (ETag…). Throws ApiError on any non-2xx answer; `error.body` keeps
 * the problem document (e.g. `validation` of 422 acl_invalid).
 */
export async function request<T>(
  method: string,
  path: string,
  opts: { body?: unknown; headers?: Record<string, string>; signal?: AbortSignal; quiet?: boolean } = {},
): Promise<{ data: T; status: number; headers: Headers }> {
  const token = auth.get()
  const headers: Record<string, string> = { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...opts.headers }
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (method === 'POST') headers['Idempotency-Key'] = randomKey()
  const res = await fetch(path, { method, headers, credentials: 'same-origin', body: opts.body === undefined ? undefined : JSON.stringify(opts.body), signal: opts.signal })
  const text = res.status === 204 || res.status === 304 ? '' : await res.text()
  let json: any
  try {
    json = text ? JSON.parse(text) : undefined
  } catch {
    json = text
  }
  if (!res.ok) {
    if (res.status === 401 && !opts.quiet) window.dispatchEvent(new Event(UNAUTHORIZED))
    const msg = json?.detail || json?.title || `${res.status} ${res.statusText}`
    const err = new ApiError(res.status, msg, json?.code)
    err.body = json
    throw err
  }
  return { data: json as T, status: res.status, headers: res.headers }
}

/** `request` returning only the body. */
export async function req<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  return (await request<T>(method, path, { body, signal })).data
}

/** `req` that does not fire UNAUTHORIZED: sign-in pages expect 401s. */
async function quiet<T>(method: string, path: string, body?: unknown): Promise<T> {
  return (await request<T>(method, path, { body, quiet: true })).data
}

/** GET every page of a list endpoint. */
export async function all<T>(path: string): Promise<T[]> {
  const out: T[] = []
  let cursor: string | null = null
  do {
    const sep = path.includes('?') ? '&' : '?'
    const page: Page<T> = await req('GET', `${path}${sep}limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
    out.push(...page.data)
    cursor = page.next_cursor
  } while (cursor)
  return out
}

/** `/v1/networks/<name>` */
export const net = (n: string) => `/v1/networks/${encodeURIComponent(n)}`

export const api = {
  networks: () => all<Network>('/v1/networks'),

  machines: (n: string) => all<Machine>(`${net(n)}/nodes`),
  /** Orders the machine's agent to install the latest release. */
  updateAgent: (n: string, id: string) => req<Machine>('POST', `${net(n)}/nodes/${id}/update`),
  updateMachine: (n: string, id: string, patch: { name?: string; tags?: string[] }) =>
    req<Machine>('PATCH', `${net(n)}/nodes/${id}`, patch),
  removeMachine: (n: string, id: string) => req<void>('DELETE', `${net(n)}/nodes/${id}`),

  // Sign-in (self-hosted login): the session lives in an HttpOnly cookie.
  whoami: () => quiet<WhoAmI>('GET', '/v1/whoami'),
  setupStatus: () => quiet<{ needs_setup: boolean; sso?: boolean }>('GET', '/v1/setup'),
  setup: (body: { code: string; email: string; name: string; password: string }) => quiet<Session>('POST', '/v1/setup', body),
  /** 401 totp_required: the account has two-factor on; send it again with a code. */
  signIn: (email: string, password: string, code?: string) =>
    quiet<Session>('POST', '/v1/auth/session', { email, password, ...(code && { code }) }),
  signOut: () => quiet<void>('DELETE', '/v1/auth/session'),
  lookupInvite: (secret: string) =>
    quiet<{ network: NetworkRef; email?: string | null; expires_at: string }>('POST', '/v1/invites/lookup', { secret }),
  acceptInvite: (body: { secret: string; email: string; name: string; password: string }) =>
    quiet<Session>('POST', '/v1/invites/accept', body),

  // The signed-in person (/v1/me): what an invited user (role user) uses.
  me: () => req<{ user: User; networks: NetworkRef[] }>('GET', '/v1/me'),
  myMachines: () => all<Machine>('/v1/me/machines'),
  removeMyMachine: (id: string) => req<void>('DELETE', `/v1/me/machines/${id}`),
  createMyAuthKey: (network: string) => req<AuthKey & { key: string }>('POST', '/v1/me/auth-keys', { network }),
  myAccess: () => all<Access>('/v1/me/access'),
  // Asking for access, for oneself (0.13.0). `network` may be left out when the person has only one.
  myTargets: (network?: string) => req<MyTargets>('GET', `/v1/me/targets${network ? `?network=${encodeURIComponent(network)}` : ''}`),
  checkMyAccess: (body: { network?: string; target: string; port: number }) => req<MyAccessCheckResult>('POST', '/v1/me/access/check', body),
  myAccessRequests: () => all<AccessRequest>('/v1/me/access-requests'),
  createAccessRequest: (body: { network?: string; target: string; ports: number[]; ttl?: string; reason: string }) =>
    req<AccessRequest>('POST', '/v1/me/access-requests', body),
  cancelAccessRequest: (id: string) => req<void>('DELETE', `/v1/me/access-requests/${id}`),
  mySessions: () => all<MySession>('/v1/me/sessions'),
  endSession: (id: string) => req<void>('DELETE', `/v1/me/sessions/${id}`),
  endOtherSessions: () => req<void>('DELETE', '/v1/me/sessions'),
  /** Ends every session of the person, this one too. */
  changePassword: (current: string, next: string) => req<void>('PUT', '/v1/me/password', { current, new: next }),
  startTotp: (password: string) => req<{ secret: string; uri: string }>('POST', '/v1/me/totp', { password }),
  confirmTotp: (code: string) => req<{ recovery_codes: string[] }>('POST', '/v1/me/totp/confirm', { code }),
  disableTotp: (password: string, code: string) => req<void>('POST', '/v1/me/totp/disable', { password, code }),

  invites: (n: string) => all<Invite>(`${net(n)}/invites`),
  createInvite: (n: string, body: { ttl?: string; role?: string; email?: string }) => req<Invite>('POST', `${net(n)}/invites`, body),
  revokeInvite: (n: string, id: string) => req<void>('DELETE', `${net(n)}/invites/${id}`),

  users: () => all<User>('/v1/users'),
  updateUser: (id: string, patch: { role: string }) => req<User>('PATCH', `/v1/users/${id}`, patch),
  /** A one-time link to set a new password (admins). */
  createPasswordReset: (id: string) => req<{ secret: string; url?: string; expires_at: string }>('POST', `/v1/users/${id}/password-reset`),
  lookupPasswordReset: (secret: string) => quiet<{ email: string; expires_at: string }>('POST', '/v1/password-resets/lookup', { secret }),
  acceptPasswordReset: (secret: string, password: string) => quiet<void>('POST', '/v1/password-resets/accept', { secret, password }),
  resetUserTotp: (id: string) => req<void>('DELETE', `/v1/users/${id}/totp`),
  deleteUser: (id: string) => req<void>('DELETE', `/v1/users/${id}`),
  /** 0.8.0: ask the identity provider for the user's groups now. */
  refreshUser: (id: string) => req<User>('POST', `/v1/users/${id}/refresh`),

  roles: () => all<Role>('/v1/roles'),
  createRole: (body: { name: string; description?: string; permissions: Permission[] }) => req<Role>('POST', '/v1/roles', body),
  updateRole: (id: string, patch: { name?: string; description?: string; permissions?: Permission[] }) => req<Role>('PATCH', `/v1/roles/${id}`, patch),
  deleteRole: (id: string) => req<void>('DELETE', `/v1/roles/${id}`),

  release: () => req<Release>('GET', '/v1/server/release'),
  setUpdateCheck: (enabled: boolean) => req<Release>('PATCH', '/v1/server/release', { enabled }),
  updateServer: () => req<Release>('POST', '/v1/server/update'),
  relay: () => req<RelayStatus>('GET', '/v1/server/relay'),

  access: (n: string) => all<Access>(`${net(n)}/access`),
  createAccess: (n: string, body: { subject: string; target: string; ports: number[]; ttl?: string; description?: string }) =>
    req<Access & { join_key?: string }>('POST', `${net(n)}/access`, body),
  /** Change an active grant; omitted fields stay, ttl counts from now. */
  updateAccess: (n: string, id: string, body: { target?: string; ports?: number[]; ttl?: string; description?: string }) =>
    req<Access>('PATCH', `${net(n)}/access/${id}`, body),
  revokeAccess: (n: string, id: string) => req<void>('DELETE', `${net(n)}/access/${id}`),
  checkAccess: (n: string, body: { from: string; to: string; port: number }) =>
    req<AccessCheckResult>('POST', `${net(n)}/access/check`, body),

  /** Oldest first. */
  accessRequests: (n: string, status?: AccessRequestStatus) =>
    all<AccessRequest>(`${net(n)}/access-requests${status ? `?status=${status}` : ''}`),
  /** Only fewer ports and a shorter ttl than asked for; left out, what was asked for. */
  approveAccessRequest: (n: string, id: string, body: { ports?: number[]; ttl?: string } = {}) =>
    req<AccessRequest>('POST', `${net(n)}/access-requests/${id}/approve`, body),
  denyAccessRequest: (n: string, id: string, body: { reason?: string } = {}) =>
    req<AccessRequest>('POST', `${net(n)}/access-requests/${id}/deny`, body),

  authKeys: (n: string) => all<AuthKey>(`${net(n)}/auth-keys`),
  createAuthKey: (
    n: string,
    body: { description?: string; reusable?: boolean; ephemeral?: boolean; tags?: string[]; ttl?: string; node_ttl?: string },
  ) => req<AuthKey & { key: string }>('POST', `${net(n)}/auth-keys`, body),
  revokeAuthKey: (n: string, id: string) => req<void>('DELETE', `${net(n)}/auth-keys/${id}`),
  /** 0.8.0: a new key with the same settings; the old one keeps working for `grace`. */
  rotateAuthKey: (n: string, id: string, body: { grace?: string; ttl?: string }) =>
    req<AuthKey & { key: string }>('POST', `${net(n)}/auth-keys/${id}/rotate`, body),

  events: (params: { network?: string; cursor?: string; wait?: number; limit?: number }, signal?: AbortSignal) => {
    const q = new URLSearchParams()
    if (params.network) q.set('network', params.network)
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.wait) q.set('wait', String(params.wait))
    q.set('limit', String(params.limit ?? 200))
    return req<Page<RelnetEvent>>('GET', `/v1/events?${q}`, undefined, signal)
  },
}
