import { useState } from 'react'
import { Copy, Pencil, Plus, Trash2 } from 'lucide-react'
import { api, ApiError, type Permission, type Role } from '../api'
import { ask, notify } from '../components/dialogs'
import { CountPill, Empty, ListToolbar, Modal, PageHeader, RowMenu } from '../components/ui'
import { useLoad } from '../hooks'
import './Roles.css'

type Level = 'none' | 'read' | 'write'
const LEVEL: Record<Level, string> = { none: 'No access', read: 'Read', write: 'Read & write' }

interface Area {
  id: string
  name: string
  text: string
  /** What the permission leads to, when that is more than it seems. */
  implies?: string
  levels?: Level[]
}

const AREAS: Area[] = [
  { id: 'machines', name: 'Machines', text: 'All machines. Write: rename, tag and remove them.' },
  { id: 'access', name: 'Temporary access', text: 'Who was given access, to what and until when.', implies: 'Write lets them open network access for themselves.' },
  { id: 'policy', name: 'Policy', text: 'The rules of who can reach what.', implies: 'Write lets them open network access for themselves.' },
  { id: 'routes', name: 'Routes', text: 'Subnets and exit nodes. Write: approve them.' },
  { id: 'dns', name: 'DNS', text: 'Names and DNS servers of the network.' },
  { id: 'auth_keys', name: 'Auth keys', text: 'Keys that add machines.', implies: 'Write lets them add machines with any tag.' },
  { id: 'users', name: 'Users', text: 'People and roles. Write: invite or delete Users.' },
  { id: 'webhooks', name: 'Webhooks', text: 'Endpoints that receive events, and their deliveries.', levels: ['none', 'read'] },
  { id: 'settings', name: 'Settings', text: 'Key lifetimes, IPv6 and updates.', levels: ['none', 'write'] },
  { id: 'activity', name: 'Activity', text: 'The log of changes.', implies: 'Shows events from all areas, not only these.', levels: ['none', 'read'] },
  { id: 'server', name: 'Server', text: 'Version, relay and instances of the control server.', levels: ['none', 'read'] },
]

/** Write includes read. */
const levelOf = (perms: Permission[], area: string): Level =>
  perms.includes(`${area}:write` as Permission) ? 'write' : perms.includes(`${area}:read` as Permission) ? 'read' : 'none'

const namesAt = (perms: Permission[], level: Level) => AREAS.filter((a) => levelOf(perms, a.id) === level).map((a) => a.name)

/** The permissions in words: ["Read & write: Machines, DNS", "Read: Users"]. */
export const permissionLines = (perms: Permission[]): string[] =>
  (['write', 'read'] as const).flatMap((l) => {
    const names = namesAt(perms, l)
    return names.length ? [`${LEVEL[l]}: ${names.join(', ')}`] : []
  })

const FIELD: Record<string, string> = { name: 'Name', description: 'Description', permissions: 'Permissions', role: 'Role' }

/** An API failure in words, with the field errors of a 422. */
export function roleError(e: unknown): string {
  if (e instanceof ApiError) {
    const fields: { field: string; message: string }[] | undefined = e.body?.errors
    if (fields?.length) return fields.map((f) => `${FIELD[f.field] ?? f.field}: ${f.message}`).join('. ')
    if (e.code === 'last_admin') return 'This is the only admin account. Make somebody else an admin first.'
    if (e.code === 'not_local_account') return 'This person signs in with single sign-on: the identity provider decides what they may do.'
    if (e.code === 'role_name_taken') return 'Another role already has that name.'
    if (e.code === 'role_limit') return 'This server already has 50 roles, the most it allows. Delete one first.'
  }
  return e instanceof Error ? e.message : String(e)
}

const COLS = { gridTemplateColumns: 'minmax(0, 1.2fr) minmax(0, 1.5fr) 64px 32px' }
const people = (n: number) => `${n} ${n === 1 ? 'person' : 'people'}`

export function Roles({ admin, tick, onChanged }: { admin: boolean; tick: number; onChanged: () => void }) {
  const roles = useLoad(() => api.roles(), [tick])
  /** The role to start from; with an id, the one being edited. */
  const [editing, setEditing] = useState<Partial<Role>>()

  function changed() {
    roles.reload()
    onChanged()
  }

  async function remove(r: Role) {
    if (!(await ask({ title: `Delete the role ${r.name}?`, body: 'This cannot be undone.', action: 'Delete', danger: true }))) return
    try {
      await api.deleteRole(r.id)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'role_in_use')
        notify(`${r.name} is still in use`, 'In Users, move the people who have it to another role and revoke the pending invitations that give it. Then delete it.')
      else notify('Could not delete the role', roleError(e))
    }
    changed() // also after a failure: the list may be out of date
  }

  return (
    <div className="view">
      <PageHeader title="Roles" description="What each person can see and change in this panel. Everyone can always manage their own machines." />
      <ListToolbar
        action={
          admin && (
            <button className="btn primary" onClick={() => setEditing({})}>
              <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              New role
            </button>
          )
        }
      >
        <span className="hint">Managing roles, API tokens and webhooks, and deleting the network, are always for admins only.</span>
      </ListToolbar>
      {roles.data && <CountPill n={roles.data.length} one="role" many="roles" />}
      {roles.error && <Empty>Cannot load the roles: {roles.error}</Empty>}
      {!roles.data ? (
        !roles.error && <Empty>Loading…</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 560 }}>
            <div className="tbl-head" style={COLS}>
              <span>Role</span>
              <span>Permissions</span>
              <span>People</span>
              <span />
            </div>
            {roles.data.map((r) => (
              <div key={r.id} className="tbl-row" style={COLS}>
                <span className="cell-stack role-cell">
                  <span style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                    <span className="cell-name" title={r.name}>{r.name}</span>
                    {r.builtin && <span className="tag" style={{ flex: 'none' }}>Built-in</span>}
                  </span>
                  {r.description && <span className="cell-sub">{r.description}</span>}
                </span>
                <span className="cell-stack small soft role-cell">
                  {r.id === 'admin' ? (
                    <span>Everything</span>
                  ) : r.permissions.length ? (
                    permissionLines(r.permissions).map((l) => <span key={l}>{l}</span>)
                  ) : (
                    <span className="muted">No extra permissions</span>
                  )}
                </span>
                <span className="small soft">{r.users}</span>
                {admin && !r.builtin ? (
                  <RowMenu
                    label={`Actions for ${r.name}`}
                    actions={[
                      { label: 'Edit', icon: Pencil, onSelect: () => setEditing(r) },
                      {
                        label: 'Duplicate',
                        icon: Copy,
                        onSelect: () => setEditing({ name: `${r.name.slice(0, 35)} copy`, description: r.description, permissions: r.permissions }),
                      },
                      { label: 'Delete', icon: Trash2, danger: true, onSelect: () => void remove(r) },
                    ]}
                  />
                ) : (
                  <span />
                )}
              </div>
            ))}
          </div>
        </div>
      )}
      <Modal open={!!editing} onClose={() => setEditing(undefined)}>
        {editing && <RoleEditor role={editing} onClose={() => setEditing(undefined)} onSaved={changed} />}
      </Modal>
    </div>
  )
}

/** Creates a role, or edits the one given when it has an id. */
function RoleEditor({ role, onClose, onSaved }: { role: Partial<Role>; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(role.name ?? '')
  const [description, setDescription] = useState(role.description ?? '')
  const [levels, setLevels] = useState<Record<string, Level>>(() =>
    Object.fromEntries(AREAS.map((a) => [a.id, levelOf(role.permissions ?? [], a.id)])),
  )
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    const permissions = AREAS.filter((a) => levels[a.id] !== 'none').map((a) => `${a.id}:${levels[a.id]}` as Permission)
    if (!permissions.length) return setError('Give it access to at least one area. Without any, it is the same as User.')
    setBusy(true)
    setError(undefined)
    try {
      const body = { name: name.trim(), description: description.trim(), permissions }
      await (role.id ? api.updateRole(role.id, body) : api.createRole(body))
      onSaved()
      onClose()
    } catch (err) {
      setError(roleError(err))
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="role-form">
      <h2>{role.id ? `Edit ${role.name}` : 'New role'}</h2>
      <div className="role-fields">
        <div className="field">
          <label htmlFor="role-name">Name</label>
          <input id="role-name" className="input" required maxLength={40} autoComplete="off" placeholder="Support" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="role-desc">Description</label>
          <input id="role-desc" className="input" maxLength={200} autoComplete="off" placeholder="Optional" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
      </div>
      <div className="role-grid">
        {AREAS.map((a) => (
          <div key={a.id} className="role-area" role="radiogroup" aria-labelledby={`role-${a.id}`} aria-describedby={`role-${a.id}-text`}>
            <span id={`role-${a.id}`} className="role-area-name">{a.name}</span>
            <span id={`role-${a.id}-text`} className="role-area-text">
              {a.text}
              {a.implies && <span className="role-implies"> {a.implies}</span>}
            </span>
            <span className="role-levels">
              {(['none', 'read', 'write'] as const).map((l) =>
                !a.levels || a.levels.includes(l) ? (
                  <label key={l}>
                    <input type="radio" name={`role-${a.id}`} checked={levels[a.id] === l} onChange={() => setLevels({ ...levels, [a.id]: l })} />
                    <span>{LEVEL[l]}</span>
                  </label>
                ) : (
                  <i key={l} /> // keeps the columns aligned
                ),
              )}
            </span>
          </div>
        ))}
      </div>
      {error && <span className="error" role="alert">{error}</span>}
      <div className="role-foot">
        <span className="hint">
          {role.id && !!role.users && <b>Saving applies at once to the {people(role.users)} with this role. </b>}
          Roles, API tokens, changing webhooks and deleting the network are always for admins only.
        </span>
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            {busy ? 'Saving…' : role.id ? 'Save role' : 'Create role'}
          </button>
        </div>
      </div>
    </form>
  )
}
