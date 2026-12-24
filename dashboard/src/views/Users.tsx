import { useState } from 'react'
import { KeyRound, Monitor, RefreshCw, Shield, ShieldCheck, ShieldOff, Smartphone, Trash2, UserPlus } from 'lucide-react'
import { api, ApiError, type Invite, type Machine, type Network, type Role, type User } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { CountPill, Empty, Group, ListToolbar, Modal, PageHeader, RowMenu, SearchInput, type MenuAction } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { managedBy } from '../machineSearch'
import type { Can } from '../permissions'
import { dateOf, rel } from '../util'
import { Select } from '../components/Select'
import { useLoad } from '../hooks'
import { CommandBox } from './AddMachine'
import { permissionLines, roleError } from './Roles'

// Groups only exist for SSO people: without any, the column is not shown.
const COLS = { gridTemplateColumns: 'minmax(0, 1.9fr) minmax(0, 1fr) 150px 32px' }
const COLS_GROUPS = { gridTemplateColumns: 'minmax(0, 1.9fr) minmax(0, 1fr) minmax(0, 1.2fr) 150px 32px' }
/** Credentials outlive the admin who made them. */
const KEEPS_TOKENS = ' API tokens, auth keys and webhooks they created keep working: revoke them in their own pages if needed.'
const ACTIVE_MS = 30 * 24 * 3600 * 1000
const AVATAR = ['#1447e6', '#009966', '#e17100', '#c800de', '#0084d1']

/** Initials for the avatar: "Ana Ruiz" → AR, ana@x → A. */
function initials(u: User): string {
  const words = (u.name || u.email.split('@')[0]).split(/[\s._-]+/).filter(Boolean)
  return (words.length > 1 ? words[0][0] + words[1][0] : words[0]?.[0] ?? '?').toUpperCase()
}

function colorOf(id: string): string {
  let h = 0
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) | 0
  return AVATAR[Math.abs(h) % AVATAR.length]
}

type RoleOption = Pick<Role, 'id' | 'name' | 'permissions'>
const ADMIN: RoleOption = { id: 'admin', name: 'Admin', permissions: [] }
const USER: RoleOption = { id: 'user', name: 'User', permissions: [] }

/** Older servers send no role_name. */
const roleName = (x: { role?: string | null; role_name?: string }) => x.role_name || [ADMIN, USER].find((r) => r.id === x.role)?.name || x.role || ''

export function Users(props: {
  network: Network
  users: User[] | undefined
  error: string | undefined
  machines: Machine[]
  /** Who is signed in; null with an API token. */
  me: User | null
  admin: boolean
  can: Can
  now: number
  onChanged: () => void
  /** Go to Machines, filtered to the ones this user manages. */
  onShowMachines: (email: string) => void
}) {
  const { network, machines, now, me, admin, can } = props
  const canWrite = can('users:write')
  const seesMachines = can('machines:read')
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<'all' | 'machines' | 'inactive'>('all')
  const [adding, setAdding] = useState(false)
  const [changing, setChanging] = useState<User>()
  const [resetting, setResetting] = useState<User>()
  // 501/403 on servers or tokens without local accounts: no invitations then.
  const invites = useLoad(() => api.invites(network.name).catch(() => [] as Invite[]), [network.name, adding])
  // Loaded again whenever a dialog opens: another admin may have changed them.
  const custom = useLoad(async () => (admin ? (await api.roles().catch(noRoles)).filter((r) => !r.builtin) : []), [admin, adding, changing])
  const roles = [USER, ...(custom.data ?? []), ADMIN]

  const owned = (u: User) => machines.filter((m) => m.owner === `user:${u.email}`)
  const managed = (u: User) => machines.filter((m) => managedBy(m) === u.email)
  const active = (u: User) => !!u.last_login_at && now - Date.parse(u.last_login_at) < ACTIVE_MS

  const q = query.trim().toLowerCase()
  const users = (props.users ?? [])
    .filter((u) => !q || [u.name, u.email, roleName(u), ...(u.groups ?? [])].some((x) => x.toLowerCase().includes(q)))
    .filter((u) => (filter === 'machines' && seesMachines ? managed(u).length > 0 : filter === 'inactive' ? !active(u) : true))
    .sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email))
  const groups = [
    { label: 'Active in the last 30 days', rows: users.filter(active) },
    { label: 'Inactive', rows: users.filter((u) => !active(u)) },
  ].filter((g) => g.rows.length)
  const withGroups = (props.users ?? []).some((u) => isSso(u) || u.groups?.length)
  const cols = withGroups ? COLS_GROUPS : COLS

  async function refreshGroups(u: User) {
    try {
      await api.refreshUser(u.id)
      props.onChanged()
    } catch (e) {
      if (e instanceof ApiError && e.code === 'no_refresh_token')
        notify('Could not refresh the groups', `relnet has no refresh token for ${u.email}: group refresh is off, or the provider gave none. Their groups update the next time they sign in.`)
      else if (e instanceof ApiError && e.status === 502) notify('Could not refresh the groups', `The identity provider did not answer. Nothing changed; try again later.`)
      else if (e instanceof ApiError && e.status === 503) notify('Could not refresh the groups', `A refresh of ${u.email} is already running. Try again in a few seconds.`)
      else if (e instanceof ApiError && e.status === 404) notify('Could not refresh the groups', 'This user no longer exists, or this server cannot refresh groups.')
      else notify('Could not refresh the groups', errorText(e))
    }
  }

  async function resetTotp(u: User) {
    if (!(await ask({ title: `Reset two-factor for ${u.email}?`, body: 'For when they lost their phone and recovery codes. Their password alone will be enough to sign in until they set it up again.', action: 'Reset', danger: true }))) return
    try {
      await api.resetUserTotp(u.id)
      props.onChanged()
    } catch (e) {
      notify('Could not reset two-factor', errorText(e))
    }
  }

  async function remove(u: User) {
    const n = owned(u).length
    const what = !seesMachines ? ' Their machines will be removed.' : n ? ` Their ${n} machine${n === 1 ? '' : 's'} in ${network.name} (and any in other networks) will be removed.` : ''
    if (!(await ask({ title: `Delete ${u.email}?`, body: `Their sign-in tokens are revoked.${what} Signing in again creates a new user.${u.role === 'admin' ? KEEPS_TOKENS : ''}`, action: 'Delete', danger: true }))) return
    try {
      await api.deleteUser(u.id)
      props.onChanged()
    } catch (e) {
      notify('Could not delete the user', roleError(e))
    }
  }

  /** Asks first when it makes or removes an admin. False when cancelled. */
  async function setRole(u: User, role: RoleOption): Promise<boolean> {
    const self = u.id === me?.id
    if (role.id === 'admin') {
      const ok = await ask({ title: `Make ${u.email} an admin?`, body: ADMIN_WARNING, action: 'Make admin' })
      if (!ok) return false
    } else if (u.role === 'admin') {
      const left = role.id === 'user' ? 'only their own machines and access' : `what the role ${role.name} gives`
      const ok = await ask({
        title: self ? 'Stop being an admin?' : `Remove ${u.email} as admin?`,
        body: self
          ? `This is your own account: you will lose access to the admin pages right away and keep ${left.replace('their', 'your')}. Only another admin can give it back.`
          : `They keep ${left}. It applies right away.${KEEPS_TOKENS}`,
        action: 'Remove admin',
        danger: true,
      })
      if (!ok) return false
    }
    await api.updateUser(u.id, { role: role.id })
    if (self) location.reload() // what this page may show has changed
    else props.onChanged()
    return true
  }

  const setRoleNow = (u: User, role: RoleOption) =>
    void setRole(u, role).catch((e) => notify(`Could not change the role of ${u.email}`, roleError(e)))

  function actionsFor(u: User): MenuAction[] {
    const out: MenuAction[] = []
    if (seesMachines) out.push({ label: `View machines (${managed(u).length})`, icon: Monitor, onSelect: () => props.onShowMachines(u.email) })
    if (canWrite && isSso(u) && u.refresh) out.push({ label: 'Refresh groups', icon: RefreshCw, onSelect: () => void refreshGroups(u) })
    if (admin && !isSso(u)) {
      if (u.role === 'admin') out.push({ label: 'Remove admin', icon: ShieldOff, onSelect: () => setRoleNow(u, USER) })
      else out.push({ label: 'Make admin', icon: ShieldCheck, onSelect: () => setRoleNow(u, ADMIN) })
      // With only Admin and User, the item above already does it.
      if (custom.data?.length || custom.error) out.push({ label: 'Change role…', icon: Shield, onSelect: () => setChanging(u) })
    }
    if (admin && !isSso(u) && u.id !== me?.id) out.push({ label: 'Reset password…', icon: KeyRound, onSelect: () => setResetting(u) })
    if (admin && u.totp_enabled && u.role !== 'admin') out.push({ label: 'Reset two-factor', icon: Smartphone, onSelect: () => void resetTotp(u) })
    if (canWrite && (admin || u.role === 'user')) out.push({ label: 'Delete user', icon: Trash2, danger: true, onSelect: () => void remove(u) })
    return out
  }

  return (
    <div className="view">
      <PageHeader title="Users" description="People with an account on this server: invited with a link, or signed in with single sign-on. Users are shared by every network." />
      <ListToolbar
        action={
          canWrite && (
            <button className="btn primary" onClick={() => setAdding(true)}>
              <UserPlus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Invite user
            </button>
          )
        }
      >
        <SearchInput label="Search users" placeholder="Search by name, email, role or group" value={query} onChange={setQuery} />
        <Select<typeof filter>
          variant="filter"
          label="Show"
          value={filter}
          onChange={setFilter}
          options={[
            { value: 'all', label: 'All' },
            ...(seesMachines ? [{ value: 'machines' as const, label: `With machines in ${network.name}` }] : []),
            { value: 'inactive', label: 'Inactive' },
          ]}
        />
      </ListToolbar>
      <CountPill n={users.length} one="user" many="users" />

      {props.error ? (
        <Empty>{props.error}</Empty>
      ) : props.users === undefined ? (
        <Empty>Loading…</Empty>
      ) : props.users.length === 0 ? (
        <EmptyState
          scene="users"
          title="No users yet"
          action={
            canWrite && (
              <button className="btn primary" onClick={() => setAdding(true)}>
                <UserPlus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Invite user
              </button>
            )
          }
        >
          People appear here when they accept an invitation or first sign in with SSO.
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No users match.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 600 }}>
            <div className="tbl-head" style={cols}>
              <span>User</span>
              <span>Role</span>
              {withGroups && <span>Groups</span>}
              <span>Last sign-in</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((u) => {
                  const actions = actionsFor(u)
                  return (
                    <div key={u.id} className="tbl-row" style={cols}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0, padding: '8px 0' }}>
                        <span className="avatar user-avatar" style={{ background: colorOf(u.id) }} aria-hidden="true">
                          {initials(u)}
                        </span>
                        <span className="cell-stack">
                          <span className="cell-name">
                            {u.name || u.email.split('@')[0]}
                            {u.id === me?.id && <span className="muted"> (you)</span>}
                          </span>
                          <span className="cell-sub" title={u.email}>{u.email}</span>
                        </span>
                      </span>
                      {isSso(u) ? (
                        <span className="small muted" title="Signs in with single sign-on: the identity provider decides what they may do">SSO</span>
                      ) : (
                        <span style={{ display: 'flex', gap: 4, minWidth: 0 }}>
                          <span className={`tint ${u.role === 'admin' ? 'indigo' : 'gray'} cell-sub`} title={roleName(u)}>{roleName(u)}</span>
                          {u.totp_enabled && <span className="tint gray" title="Two-factor sign-in is on">2FA</span>}
                        </span>
                      )}
                      {withGroups && (
                        <span className="cell-stack" style={{ gap: 4, padding: '8px 0' }}>
                          <span className="tags">
                            {u.groups?.length ? u.groups.map((x) => <span key={x} className="tag">{x}</span>) : <span className="muted">—</span>}
                          </span>
                          <GroupsSource u={u} now={now} />
                        </span>
                      )}
                      <span className="cell-stack">
                        <span className="small soft">{u.last_login_at ? rel(u.last_login_at, now) : 'Never'}</span>
                        <span className="cell-sub" title={`Joined ${u.created_at}`}>Joined {dateOf(u.created_at)}</span>
                      </span>
                      {actions.length ? <RowMenu label={`Actions for ${u.email}`} actions={actions} /> : <span />}
                    </div>
                  )
                })}
              </div>
            ))}
          </div>
        </div>
      )}

      <PendingInvites network={network} invites={invites.data ?? []} now={now} canRevoke={canWrite} onChanged={invites.reload} />

      <Modal open={adding} onClose={() => setAdding(false)}>
        {adding && <InviteUser onClose={() => setAdding(false)} network={network} roles={admin ? roles : undefined} rolesError={custom.error} onCreated={invites.reload} />}
      </Modal>
      <Modal open={!!resetting} onClose={() => setResetting(undefined)}>
        {resetting && <ResetLink user={resetting} onClose={() => setResetting(undefined)} />}
      </Modal>
      <Modal open={!!changing} onClose={() => setChanging(undefined)}>
        {changing && <ChangeRole user={changing} roles={roles} rolesError={custom.error} onSave={(r) => setRole(changing, r)} onClose={() => setChanging(undefined)} />}
      </Modal>
    </div>
  )
}

/** A one-time link for somebody who forgot their password. */
function ResetLink({ user, onClose }: { user: User; onClose: () => void }) {
  const [link, setLink] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (link) return onClose()
    setBusy(true)
    setError(undefined)
    try {
      const r = await api.createPasswordReset(user.id)
      setLink(r.url ?? `${location.origin}/reset#${r.secret}`)
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Reset password</h2>
      <p className="lead">
        {link
          ? `Send this link to ${user.email} and nobody else: whoever opens it gets into their account. It works once, for 24 hours, and is shown only now.`
          : `Create a link for ${user.email} to set a new password. Their current password and sessions stay until they use it.`}
      </p>
      {link && <CommandBox text={link} disabled={false} />}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        {!link && (
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        )}
        <button className="btn primary" disabled={busy}>
          {link ? 'Done' : busy ? 'Creating…' : 'Create link'}
        </button>
      </div>
    </form>
  )
}

/** SSO people (role null); local accounts have no identity provider to refresh from. */
const isSso = (u: User) => !u.role

/** Servers without custom roles answer 404. */
function noRoles(e: unknown): Role[] {
  if (e instanceof ApiError && e.status === 404) return []
  throw e
}

const ADMIN_WARNING = 'They will control everything on this server: its machines, access, people and API tokens. They can also remove you.'

/** Role selector with a line on what the chosen one gives. */
function RoleField({ id, value, onChange, roles, rolesError }: { id: string; value: string; onChange: (v: string) => void; roles: RoleOption[]; rolesError?: string }) {
  const role = roles.find((r) => r.id === value)
  return (
    <div className="field">
      <label htmlFor={id}>Role</label>
      <Select id={id} value={value} onChange={onChange} options={roles.map((r) => ({ value: r.id, label: r.name }))} />
      {value === 'admin' ? (
        <span className="role-warning" role="status">{ADMIN_WARNING}</span>
      ) : (
        role && (
          <span className="hint" role="status">
            {role.permissions.length ? `Their own machines, plus ${permissionLines(role.permissions).join('. ')}.` : 'Only their own machines and the access given to them.'}
          </span>
        )
      )}
      {rolesError && <span className="error" role="alert">Could not load the custom roles: {rolesError}</span>}
    </div>
  )
}

/** The role of a local account, among the built-in and the custom ones. */
function ChangeRole(props: { user: User; roles: RoleOption[]; rolesError?: string; onSave: (r: RoleOption) => Promise<boolean>; onClose: () => void }) {
  const { user, roles } = props
  const [value, setValue] = useState(user.role ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const role = roles.find((r) => r.id === value)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!role) return
    setBusy(true)
    setError(undefined)
    try {
      if (await props.onSave(role)) props.onClose()
    } catch (err) {
      setError(roleError(err))
    }
    setBusy(false)
  }

  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Change role</h2>
      <p className="lead">The new role of {user.email} applies right away.</p>
      <RoleField id="user-role" value={value} onChange={setValue} roles={roles} rolesError={props.rolesError} />
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={props.onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy || !role || value === user.role}>
          {busy ? 'Saving…' : 'Change role'}
        </button>
      </div>
    </form>
  )
}

/** 0.8.0: where the groups came from, and the state of their periodic refresh. */
function GroupsSource({ u, now }: { u: User; now: number }) {
  if (!isSso(u) || !u.refresh) return null
  const r = u.refresh
  if (r.error)
    return (
      <span className="small" style={{ color: 'var(--warning-fg)' }} title={r.error}>
        {`Refresh failing${r.failures > 1 ? ` (${r.failures} times)` : ''}: ${r.error}`}
      </span>
    )
  if (u.groups_source === 'refresh' && u.groups_refreshed_at)
    return <span className="small muted" title={u.groups_refreshed_at}>{`Refreshed ${rel(u.groups_refreshed_at, now)}`}</span>
  return <span className="small muted">{r.enabled ? 'From sign-in · refreshed periodically' : 'From sign-in'}</span>
}

/** Turns the API's refusals into something to read on the page. */
export function explainUsersError(err: unknown): never {
  if (err instanceof ApiError) {
    if (err.status === 403) throw new Error('Listing users needs a server-wide API token; this one is limited to a network.')
    if (err.status === 501) throw new Error("This server doesn't support users.")
  }
  throw err
}

const INVITE_TTL = [
  { value: '1d', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
]

/** An invitation link for the network: whoever opens it creates an account.
 *  Only admins choose its role (`roles`); for the rest it is User. */
function InviteUser({ onClose, network, roles, rolesError, onCreated }: { onClose: () => void; network: Network; roles?: RoleOption[]; rolesError?: string; onCreated: () => void }) {
  const [role, setRole] = useState('user')
  const [ttl, setTtl] = useState('7d')
  const [email, setEmail] = useState('')
  const [link, setLink] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (link) return onClose()
    setBusy(true)
    setError(undefined)
    try {
      // User is the default; older servers know no other.
      const inv = await api.createInvite(network.name, {
        ttl,
        ...(role === 'user' ? {} : { role }),
        ...(email.trim() ? { email: email.trim() } : {}),
      })
      setLink(inv.url ?? `${location.origin}/invite#${inv.secret}`)
      onCreated()
    } catch (err) {
      setError(roleError(err))
    } finally {
      setBusy(false)
    }
  }

  const sso = `sudo relnet up -control ${location.origin} -login -network ${network.name}`
  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Invite user</h2>
      <p className="lead">
        {link
          ? 'Send this link to the person. It works once and is shown only now.'
          : `Create a link to send to someone. With it they make an account and add their own machines to ${network.name}.${roles ? '' : ' They see nothing else.'}`}
      </p>
      {link ? (
        <CommandBox text={link} disabled={false} />
      ) : (
        <>
          <div className="field">
            <label htmlFor="inv-email">Email</label>
            <input id="inv-email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            <span className="hint">The account gets this email; the person cannot change it. Leave it empty to let them choose one.</span>
          </div>
          {roles && <RoleField id="inv-role" value={role} onChange={setRole} roles={roles} rolesError={rolesError} />}
          <div className="field">
            <label htmlFor="inv-ttl">Link expires after</label>
            <Select id="inv-ttl" value={ttl} onChange={setTtl} options={INVITE_TTL} />
          </div>
        </>
      )}
      {!link && (
        <span className="hint">
          With single sign-on, people can also just sign in: list them in the ACL and they run <span className="mono">{sso}</span>
        </span>
      )}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        {!link && (
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        )}
        <button className="btn primary" disabled={busy}>
          {link ? 'Done' : busy ? 'Creating…' : 'Create link'}
        </button>
      </div>
    </form>
  )
}

const INVITE_COLS = { gridTemplateColumns: 'minmax(0, 1.3fr) minmax(0, 0.9fr) minmax(0, 1.2fr) 92px 92px 32px' }

/** The network's invitation links that can still be used. */
function PendingInvites({ network, invites, now, canRevoke, onChanged }: { network: Network; invites: Invite[]; now: number; canRevoke: boolean; onChanged: () => void }) {
  const pending = invites.filter((i) => i.status === 'pending')
  if (!pending.length) return null
  async function revoke(i: Invite) {
    if (!(await ask({ title: 'Revoke this invitation?', body: 'Its link stops working.', action: 'Revoke', danger: true }))) return
    try {
      await api.revokeInvite(network.name, i.id)
      onChanged()
    } catch (e) {
      notify('Could not revoke the invitation', errorText(e))
    }
  }
  return (
    <div className="table-scroll" style={{ marginTop: 32 }}>
      <div style={{ minWidth: 600 }}>
        <Group label="Pending invitations" count={pending.length} />
        <div className="tbl-head" style={INVITE_COLS}>
          <span>Invitation</span>
          <span>Role</span>
          <span>Created by</span>
          <span>Created</span>
          <span>Expires</span>
          <span />
        </div>
        {pending.map((i) => (
          <div key={i.id} className="tbl-row" style={INVITE_COLS}>
            <span className="mono cell-sub" title={i.id}>{i.id}</span>
            <span style={{ display: 'flex', minWidth: 0 }}>
              <span className={`tint ${i.role === 'admin' ? 'indigo' : 'gray'} cell-sub`} title={roleName(i)}>{roleName(i)}</span>
            </span>
            <span className="cell-sub" title={i.created_by}>{i.created_by.replace(/^user:/, '')}</span>
            <span className="small soft">{rel(i.created_at, now)}</span>
            <span className="small soft">{rel(i.expires_at, now)}</span>
            {canRevoke ? <RowMenu label={`Actions for ${i.id}`} actions={[{ label: 'Revoke invitation', icon: Trash2, danger: true, onSelect: () => void revoke(i) }]} /> : <span />}
          </div>
        ))}
      </div>
    </div>
  )
}
