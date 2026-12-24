import { Fragment, useState } from 'react'
import { api, installCommand, type AuthKey, type Machine, type Network } from '../api'
import { ChevronRight, KeyRound, Plus, RotateCcwKey, Trash2 } from 'lucide-react'
import { ApiError } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { CopyButton, CountPill, Empty, Group, ListStatus, ListToolbar, Modal, PageHeader, RowMenu, SearchInput, type ListLoad } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { dateOf, dateTimeOf, parseTags, rel } from '../util'
import { DurationInput, ONE_HOUR, ttlOf } from '../components/Duration'
import { Select } from '../components/Select'
import { useCan } from '../permissions'
import { actor } from './Activity'

const COLS = { gridTemplateColumns: '16px minmax(0, 1.9fr) minmax(0, 0.9fr) 92px minmax(0, 1fr) minmax(0, 1fr) 84px 32px' }
const STATUS: Record<AuthKey['status'], [string, string]> = {
  active: ['Active', 'var(--success-fg)'],
  used: ['Used', 'var(--fg-muted)'],
  expired: ['Expired', 'var(--fg-muted)'],
  revoked: ['Revoked', 'var(--fg-muted)'],
}

export function AuthKeys(props: {
  network: Network
  keys: AuthKey[]
  load?: ListLoad
  machines: Machine[]
  onOpenMachine: (id: string) => void
  now: number
  onChanged: () => void
  createOpen: boolean
  setCreateOpen: (v: boolean) => void
}) {
  const { keys, now, network } = props
  const canWrite = useCan()('auth_keys:write')
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState<string>()
  const [rotating, setRotating] = useState<AuthKey | null>(null)
  const q = query.trim().toLowerCase()
  const shown = keys
    .filter((k) => !q || [k.description, k.id, k.created_by ?? '', ...k.tags].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
  const groups = [
    { label: 'Active', rows: shown.filter((k) => k.status === 'active') },
    { label: 'Used, expired or revoked', rows: shown.filter((k) => k.status !== 'active') },
  ].filter((g) => g.rows.length)

  async function revoke(k: AuthKey) {
    if (!(await ask({ title: `Revoke ${k.description || k.id}?`, body: 'Machines already registered with it stay.', action: 'Revoke', danger: true }))) return
    try {
      await api.revokeAuthKey(network.name, k.id)
      props.onChanged()
    } catch (e) {
      notify('Could not revoke the key', errorText(e))
    }
  }

  return (
    <div className="view">
      <PageHeader
        title="Auth keys"
        description={`Keys that let new machines join ${network.name}. Each key is shown only once.`}
      />
      <ListToolbar
        action={
          canWrite && (
            <button className="btn primary" onClick={() => props.setCreateOpen(true)}>
              <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Create auth key
            </button>
          )
        }
      >
        <SearchInput label="Search auth keys" placeholder="Search by description or tag" value={query} onChange={setQuery} />
      </ListToolbar>
      <CountPill n={shown.length} one="key" many="keys" />
      <ListStatus load={props.load} what="auth keys" />
      {props.load?.pending ? null : keys.length === 0 ? (
        <EmptyState
          scene="keys"
          title="No auth keys yet"
          action={
            canWrite && (
              <button className="btn primary" onClick={() => props.setCreateOpen(true)}>
                <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Create auth key
              </button>
            )
          }
        >
          A key lets a new machine join {network.name}.
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No auth keys match.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={COLS}>
              <span />
              <span>Description</span>
              <span>Tags</span>
              <span>Mode</span>
              <span>Last used</span>
              <span>Expires</span>
              <span>Status</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((k) => (
                  <Fragment key={k.id}>
                  <div className="tbl-row clickable" style={COLS} onClick={() => setOpen(open === k.id ? undefined : k.id)}>
                    <button
                      className="cell-link"
                      aria-expanded={open === k.id}
                      aria-label={`Details of ${k.description || k.id}`}
                      onClick={(e) => (e.stopPropagation(), setOpen(open === k.id ? undefined : k.id))}
                    >
                      <ChevronRight size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" style={{ color: 'var(--fg-muted)', transform: open === k.id ? 'rotate(90deg)' : undefined }} />
                    </button>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                      <span className="avatar" style={{ background: 'var(--fill-muted)', color: 'var(--fg-soft)' }}>
                        <KeyRound size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                      </span>
                      <span className="cell-stack">
                        <span className="cell-name">{k.description || 'Untitled key'}</span>
                        <span className="cell-sub">Created {rel(k.created_at, now)}</span>
                      </span>
                    </span>
                    <span className="tags">
                      {k.tags.length ? k.tags.map((t) => <span key={t} className="chip">{t}</span>) : <span className="muted">—</span>}
                    </span>
                    <span>
                      <span className={`tint ${k.reusable ? 'indigo' : 'gray'}`}>{k.reusable ? 'Reusable' : 'Single use'}</span>
                    </span>
                    <span className="cell-stack">
                      <span className="small soft">{lastUsed(k, now)}</span>
                      {k.uses > 1 && <span className="cell-sub">{k.uses} times</span>}
                    </span>
                    <span className="cell-stack">
                      <span className="small soft">{dateOf(k.expires_at)}</span>
                      <span className="cell-sub">{rel(k.expires_at, now)}</span>
                    </span>
                    <span className="status" style={{ color: STATUS[k.status][1] }}>
                      {STATUS[k.status][0]}
                    </span>
                    {k.status === 'active' && canWrite ? (
                      <RowMenu
                        label={`Actions for ${k.description || k.id}`}
                        actions={[
                          { label: 'Rotate key', icon: RotateCcwKey, onSelect: () => setRotating(k) },
                          { label: 'Revoke key', icon: Trash2, danger: true, onSelect: () => void revoke(k) },
                        ]}
                      />
                    ) : (
                      <span />
                    )}
                  </div>
                  {open === k.id && <KeyDetails k={k} now={now} machines={props.machines.filter((m) => m.auth_key_id === k.id)} onOpenMachine={props.onOpenMachine} />}
                  </Fragment>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}
      <Modal open={rotating !== null} onClose={() => setRotating(null)}>
        {rotating && <RotateKey k={rotating} network={network} onClose={() => setRotating(null)} onRotated={props.onChanged} />}
      </Modal>
      <CreateKey open={props.createOpen} onClose={() => props.setCreateOpen(false)} network={network} onCreated={props.onChanged} />
    </div>
  )
}

/** When it last added a machine; an older server only counts the uses. */
function lastUsed(k: AuthKey, now: number): string {
  if (k.last_used_at) return rel(k.last_used_at, now)
  return k.uses ? 'Date unknown' : 'Never'
}

/** What a click on a key shows below its row. */
function KeyDetails({ k, now, machines, onOpenMachine }: { k: AuthKey; now: number; machines: Machine[]; onOpenMachine: (id: string) => void }) {
  const when = (iso: string) => `${dateTimeOf(iso)} (${rel(iso, now)})`
  const seesMachines = useCan()('machines:read')
  const gone = k.uses - machines.length
  const rows: [string, React.ReactNode][] = [
    ['ID', <span className="mono">{k.id}</span>],
    ['Created', when(k.created_at) + (k.created_by ? ` by ${actor(k.created_by)}` : '')],
    [Date.parse(k.expires_at) <= now ? 'Expired' : 'Expires', when(k.expires_at)],
    ...(k.revoked_at ? [['Revoked', when(k.revoked_at)] as [string, string]] : []),
    ['Last used', k.last_used_at ? when(k.last_used_at) : lastUsed(k, now)],
    ['Uses', k.reusable ? `${k.uses} (reusable)` : `${k.uses} of 1`],
    [
      'Machines added',
      k.uses === 0 ? (
        'None yet'
      ) : !seesMachines ? (
        String(k.uses)
      ) : (
        <span className="tags">
          {machines.map((m) => (
            <button key={m.id} className="btn" onClick={() => onOpenMachine(m.id)}>
              {m.name}
            </button>
          ))}
          {gone > 0 && <span className="muted">{machines.length ? `and ${gone} no longer in the network` : 'No longer in the network'}</span>}
        </span>
      ),
    ],
    ...(k.ephemeral ? [['Ephemeral', 'Its machines are removed when their agent stops'] as [string, string]] : []),
    ...(k.node_ttl ? [['Machines last', k.node_ttl] as [string, string]] : []),
  ]
  return (
    <div style={{ padding: '16px 16px 18px 48px', borderBottom: '1px solid var(--border)', background: 'var(--fill-muted)' }}>
      <dl className="kv">
        {rows.map(([label, value]) => (
          <Fragment key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </Fragment>
        ))}
      </dl>
    </div>
  )
}

function CreateKey(props: { open: boolean; onClose: () => void; network: Network; onCreated: () => void }) {
  const [description, setDescription] = useState('')
  const [tags, setTags] = useState('')
  const [ttl, setTtl] = useState(ONE_HOUR)
  const [reusable, setReusable] = useState(false)
  const [ephemeral, setEphemeral] = useState(false)
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [key, setKey] = useState<string>()

  function close() {
    setDescription('')
    setTags('')
    setTtl(ONE_HOUR)
    setReusable(false)
    setEphemeral(false)
    setError(undefined)
    setKey(undefined)
    props.onClose()
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      const res = await api.createAuthKey(props.network.name, {
        description: description.trim() || undefined,
        tags: parseTags(tags),
        ttl: ttlOf(ttl),
        reusable,
        ephemeral,
      })
      setKey(res.key)
      props.onCreated()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const cmd = key ? installCommand() : ''

  return (
    <Modal open={props.open} onClose={close}>
      {key ? (
        <>
          <h2>Auth key created</h2>
          <p className="small muted" style={{ margin: 0 }}>
            It is shown only once. Run this on the machine you want to add, and paste the key when it asks:
          </p>
          <div className="secret">{cmd}</div>
          <div className="secret">{key}</div>
          <div className="dialog-actions">
            <CopyButton text={key} />
            <button className="btn primary" onClick={close}>
              Done
            </button>
          </div>
        </>
      ) : (
        <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <h2>Add a machine to {props.network.name}</h2>
          <div className="field">
            <label htmlFor="ak-desc">Description</label>
            <input id="ak-desc" className="input" placeholder="Database servers" value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
            <div className="field">
              <label htmlFor="ak-tags">Tags</label>
              <input id="ak-tags" className="input mono" placeholder="db, prod" value={tags} onChange={(e) => setTags(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="ak-ttl">Key valid for</label>
              <DurationInput id="ak-ttl" value={ttl} onChange={setTtl} />
              <span className="hint">Up to 90 days</span>
            </div>
          </div>
          <label className="check">
            <input type="checkbox" checked={reusable} onChange={(e) => setReusable(e.target.checked)} /> Reusable (more than one
            machine)
          </label>
          <label className="check">
            <input type="checkbox" checked={ephemeral} onChange={(e) => setEphemeral(e.target.checked)} /> Ephemeral (removed when
            the agent stops)
          </label>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button className="btn primary" disabled={busy}>
              Create auth key
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}

const GRACE = [
  { value: '0s', label: 'Revoke the old key now' },
  { value: '1h', label: 'Keep it working 1 hour' },
  { value: '24h', label: 'Keep it working 1 day' },
  { value: '7d', label: 'Keep it working 7 days' },
]

/** POST .../auth-keys/{id}/rotate: a new key with the same settings; the old one stops after the grace period. */
function RotateKey({ k, network, onClose, onRotated }: { k: AuthKey; network: Network; onClose: () => void; onRotated: () => void }) {
  const [grace, setGrace] = useState('0s')
  const [ttl, setTtl] = useState({ ...ONE_HOUR, amount: '' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [key, setKey] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (key) return onClose()
    setBusy(true)
    setError(undefined)
    try {
      const res = await api.rotateAuthKey(network.name, k.id, { grace, ttl: ttlOf(ttl) })
      setKey(res.key)
      onRotated()
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 404
          ? 'This key no longer exists, or this server cannot rotate auth keys.'
          : err instanceof ApiError && err.status === 409
            ? 'Only active keys rotate, and a key rotates once: rotate its successor instead.'
            : err instanceof Error
              ? err.message
              : String(err),
      )
    } finally {
      setBusy(false)
    }
  }

  const cmd = key ? installCommand() : ''
  const name = k.description || k.id
  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <h2>{key ? 'Auth key rotated' : `Rotate ${name}`}</h2>
      {key ? (
        <>
          <p className="small muted" style={{ margin: 0 }}>
            The new key is shown only once. Update wherever the old one was stored{grace === '0s' ? '; the old key no longer works' : ''}.
            To add a machine with it, run this and paste the key when it asks:
          </p>
          <div className="secret">{key}</div>
          <div className="secret">{cmd}</div>
        </>
      ) : (
        <>
          <p className="small muted" style={{ margin: 0 }}>
            Creates a new key with the same description, tags and options. Machines already registered are not affected.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
            <div className="field">
              <label htmlFor="rot-grace">Old key</label>
              <Select id="rot-grace" value={grace} onChange={setGrace} options={GRACE} />
            </div>
            <div className="field">
              <label htmlFor="rot-ttl">New key valid for</label>
              <DurationInput id="rot-ttl" value={ttl} onChange={setTtl} optional="Same" />
            </div>
          </div>
          <span className="hint">Leave the validity empty to keep the old key's. The grace period never extends the old key past its own expiry.</span>
        </>
      )}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        {key ? (
          <CopyButton text={cmd} />
        ) : (
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        )}
        <button className="btn primary" disabled={busy}>
          {key ? 'Done' : busy ? 'Rotating…' : 'Rotate key'}
        </button>
      </div>
    </form>
  )
}
