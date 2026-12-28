import { useState, type ReactNode } from 'react'
import { ArrowLeft, Pencil, RefreshCw, RotateCcwKey, Tag } from 'lucide-react'
import { api, net, req, type Access, type Machine, type Network, type NodeRoutes, type RelnetEvent } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { CopyButton, Copyable, Empty } from '../components/ui'
import { useCan } from '../permissions'
import { putMachineRoutes, routesError } from './Routes'
import { ExitNodeDialog, families, isExitPrefix } from './ExitNode'
import './Routes.css'
import { ALARMING, describe, EVENT_COLOR } from './Activity'
import { isOnline, left, machineKind, machineUpdate, osInfo, parseTags, rel, selects } from '../util'

const ICON14 = { size: 14, strokeWidth: 1.75, absoluteStrokeWidth: true } as const

/** Kept as an alias: the shared Machine type now carries the M4/M5 fields. */
type MachineM5 = Machine

/** One machine on its own page: #/machines/<mesh ip>. */
export function MachinePage(props: {
  network: Network
  machine: Machine | undefined
  machines: Machine[]
  loading: boolean
  access: Access[]
  events: RelnetEvent[]
  now: number
  onBack: () => void
  onChanged: () => void
}) {
  const { network, now } = props
  const m = props.machine as MachineM5 | undefined
  const can = useCan()
  const canWrite = can('machines:write')
  const [editing, setEditing] = useState<null | 'name' | 'tags'>(null)
  const [updating, setUpdating] = useState(false)
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const back = (
    <button className="btn" style={{ border: 'none', paddingLeft: 8 }} onClick={props.onBack}>
      <ArrowLeft {...ICON14} aria-hidden="true" />
      Machines
    </button>
  )

  if (!m) {
    return (
      <div className="view machine-page">
        <div style={{ padding: '16px 8px 0' }}>{back}</div>
        <Empty>{props.loading ? 'Loading…' : `This machine is no longer in ${network.name}. It was removed or expired.`}</Empty>
      </div>
    )
  }

  const online = isOnline(m, now)
  const kind = machineKind(m)
  const os = osInfo(m.os)
  const grants = props.access
    .filter((a) => a.status === 'active' && (selects(a.subject, m) || selects(a.target, m)))
    .map((a) => ({ a, out: selects(a.subject, m) }))
  const history = props.events
    .filter((e) => (e.type.startsWith('node.') || e.type.startsWith('access.')) && (e.data.id === m.id || (e.data.node as { id?: string } | undefined)?.id === m.id))
    .slice(0, 12)

  function startEdit(what: 'name' | 'tags') {
    setEditing(what)
    setError(undefined)
    setValue(what === 'name' ? m!.name : m!.tags.join(', '))
  }

  async function save(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      await api.updateMachine(network.name, m!.id, editing === 'name' ? { name: value.trim() } : { tags: parseTags(value) })
      setEditing(null)
      props.onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const update = machineUpdate(m)
  async function updateAgent() {
    setUpdating(true)
    try {
      await api.updateAgent(network.name, m!.id)
      props.onChanged()
    } catch (err) {
      notify('Could not update the machine', errorText(err))
    } finally {
      setUpdating(false)
    }
  }

  async function remove() {
    if (!(await ask({ title: `Remove ${m!.name} from ${network.name}?`, body: 'Its agent will shut down its interface.', action: 'Remove', danger: true }))) return
    try {
      await api.removeMachine(network.name, m!.id)
      props.onChanged()
      props.onBack()
    } catch (err) {
      notify('Could not remove the machine', errorText(err))
    }
  }

  return (
    <div className="view machine-page">
      <div style={{ padding: '16px 8px 0' }}>{back}</div>

      <div className="page-head" style={{ paddingTop: 12 }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <h1>{m.name}</h1>
            {online ? (
              <span className="status" style={{ color: 'var(--success-fg)' }}>
                Connected
              </span>
            ) : (
              <span className="status" style={{ color: 'var(--fg-muted)' }}>
                Last seen {rel(m.last_seen_at, now)}
              </span>
            )}
          </div>
          <div className="tags">
            {m.tags.map((t) => (
              <span key={t} className="tag">
                tag:{t}
              </span>
            ))}
            {kind !== 'Persistent' && <span className={`tint ${kind === 'Access' ? 'indigo' : 'amber'}`}>{kind}</span>}
          </div>
        </div>
        {canWrite && (
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn" onClick={() => startEdit('name')}>
              <Pencil {...ICON14} aria-hidden="true" />
              Rename
            </button>
            <button className="btn" onClick={() => startEdit('tags')}>
              <Tag {...ICON14} aria-hidden="true" />
              Edit tags
            </button>
          </div>
        )}
      </div>

      {editing && canWrite && (
        <form onSubmit={save} className="section" style={{ margin: '0 0 40px', maxWidth: 520 }}>
          <div className="field">
            <label htmlFor="edit-machine">{editing === 'name' ? 'New name' : 'Tags (comma separated)'}</label>
            <input id="edit-machine" className="input" autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
          </div>
          {editing === 'name' && <span className="small muted">Its address becomes {value.trim() || '…'}.{network.dns_suffix}</span>}
          {error && <span className="error" role="alert">{error}</span>}
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn primary" disabled={busy}>
              Save
            </button>
            <button type="button" className="btn" onClick={() => setEditing(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="section-stack">
        <section className="section" aria-labelledby="sec-details">
          <h2 id="sec-details">Machine details</h2>
          <dl className="kv">
            <Row k="Name">
              <Copyable text={m.name} label="name" />
            </Row>
            <Row k="Type">
              {kind}
              {m.subject ? ` · ${m.subject}` : ''}
            </Row>
            <Row k="Managed by">{managedBy(m) ? <Copyable text={managedBy(m)!} label="manager" /> : <span className="muted">Unknown</span>}</Row>
            <Row k="OS">{os?.name ?? <span className="muted">Not reported</span>}</Row>
            {os?.arch && <Row k="Architecture">{os.arch}</Row>}
            {os?.kernel && <Row k="Kernel">{os.kernel}</Row>}
            <Row k="relnet version">
              {m.agent_version ?? <span className="muted">Not reported</span>}
              {update.label && (
                <span className={`tint ${update.busy ? 'indigo' : m.update?.state === 'failed' ? 'red' : 'amber'}`} style={{ marginLeft: 8 }}>
                  {update.label}
                </span>
              )}
              {update.possible && canWrite && (
                <button type="button" className="btn" style={{ marginLeft: 8 }} onClick={() => void updateAgent()} disabled={updating}>
                  Update
                </button>
              )}
              {update.label && update.why && <div className="small muted">{update.why}</div>}
            </Row>
            <Row k="Created">{rel(m.created_at, now)}</Row>
            <Row k="Last seen">{online ? 'Connected' : rel(m.last_seen_at, now)}</Row>
            <Row k="Expires">{m.expires_at ? rel(m.expires_at, now) : m.ephemeral ? 'After 5 min idle' : 'Never'}</Row>
            <Row k="ID">
              <Copyable text={m.id} label="ID">
                <span className="muted">{m.id}</span>
              </Copyable>
            </Row>
          </dl>
        </section>

        <section className="section" aria-labelledby="sec-addresses">
          <h2 id="sec-addresses">Addresses</h2>
          <dl className="kv">
            <Row k="Mesh IP">
              <Copyable text={m.ip} label="mesh IP">
                <span className="mono">{m.ip}</span>
              </Copyable>
            </Row>
            {m.ip6 && (
              <Row k="Mesh IPv6">
                <Copyable text={m.ip6} label="mesh IPv6">
                  <span className="mono">{m.ip6}</span>
                </Copyable>
              </Row>
            )}
            <Row k="DNS name">
              <Copyable text={m.fqdn} label="DNS name" />
            </Row>
            <Row k="Endpoints">{list(m.endpoints)}</Row>
            <Row k="Discovered">{list(m.discovered_endpoints)}</Row>
            <Row k="Seen from">
              {m.observed_ip ? (
                <Copyable text={m.observed_ip} label="public IP">
                  <span className="mono">{m.observed_ip}</span>
                </Copyable>
              ) : (
                <span className="muted">—</span>
              )}
            </Row>
            <Row k="Listen port">{m.listen_port ?? <span className="muted">—</span>}</Row>
          </dl>
          <div className="field" style={{ marginTop: 4 }}>
            <span className="small muted">WireGuard public key</span>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <code className="secret" style={{ flex: 1, padding: '6px 10px' }}>
                {m.public_key}
              </code>
              <CopyButton text={m.public_key} />
            </div>
          </div>
        </section>

        <KeysCard key={`keys-${m.id}`} network={network} m={m} now={now} onChanged={props.onChanged} />

        <RoutesCard key={`routes-${m.id}`} network={network} m={m} machines={props.machines} onChanged={props.onChanged} />

        {can('access:read') && (
          <section className="section" aria-labelledby="sec-access">
            <h2 id="sec-access">Access</h2>
            {grants.length === 0 ? (
              <p className="small muted" style={{ margin: 0 }}>
                {network.policy === 'grants'
                  ? 'No access grants. On a grants network, nobody can reach it and it reaches nobody.'
                  : 'No access grants. This network is open: every regular machine can reach it.'}
              </p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column' }}>
                {grants.map(({ a, out }) => (
                  <div key={a.id} className="list-line">
                    <span className={`tint ${out ? 'indigo' : 'green'}`}>{out ? 'Outbound' : 'Inbound'}</span>
                    <span className="cell-stack" style={{ flex: 1 }}>
                      <span style={{ color: 'var(--fg)' }}>
                        {out ? a.target : a.subject} <span className="muted">:{a.ports.join(', ')}</span>
                      </span>
                      {a.description && <span className="small muted">{a.description}</span>}
                    </span>
                    <span className="small muted">{left(a.expires_at, now)} left</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {can('activity:read') && (
          <section className="section" aria-labelledby="sec-activity">
            <h2 id="sec-activity">Recent activity</h2>
            {history.length === 0 ? (
              <p className="small muted" style={{ margin: 0 }}>
                Nothing in the retained event log.
              </p>
            ) : (
              history.map((e) => (
                <div key={e.id} className="list-line">
                  <span className="dot" style={{ background: EVENT_COLOR[e.type] ?? 'var(--fg-soft)' }} />
                  <span style={{ flex: 1, color: ALARMING.has(e.type) ? 'var(--danger-solid)' : 'var(--fg)' }}>{describe(e)}</span>
                  <span className="small muted" title={e.created_at}>
                    {rel(e.created_at, now)}
                  </span>
                </div>
              ))
            )}
          </section>
        )}

        {canWrite && (
          <section className="section" aria-labelledby="sec-danger">
            <h2 id="sec-danger">Danger zone</h2>
            <div className="danger-zone">
              <div className="cell-stack" style={{ gap: 2 }}>
                <span style={{ fontWeight: 500, color: 'var(--fg)' }}>Remove machine</span>
                <span className="small muted">Takes it out of every network map; its agent shuts down the interface.</span>
              </div>
              <button className="btn danger" onClick={() => void remove()}>
                Remove machine
              </button>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}

/** M4 key rotation and expiry: status, dates, and the two admin actions. */
function KeysCard({ network, m, now, onChanged }: { network: Network; m: MachineM5; now: number; onChanged: () => void }) {
  const canWrite = useCan()('machines:write')
  const [busy, setBusy] = useState<null | 'rotate' | 'renew'>(null)
  const [error, setError] = useState<string>()
  const [done, setDone] = useState<string>()
  const expired = m.key_status === 'expired'

  async function act(what: 'rotate' | 'renew') {
    const msg =
      what === 'rotate'
        ? 'Its agent creates a new WireGuard key pair and a new control credential (rln_) on its next network map. Connections survive; its peers may see a gap of a few seconds.'
        : `Its key expiry moves to now plus this network's expiry for this kind of machine.${expired ? ' It comes back into every network map with the same IP and name.' : ''}`
    if (!(await ask({ title: what === 'rotate' ? `Rotate the keys of ${m.name}?` : `Renew the key of ${m.name}?`, body: msg, action: what === 'rotate' ? 'Rotate' : 'Renew' }))) return
    setBusy(what)
    setError(undefined)
    setDone(undefined)
    try {
      await req<Machine>('POST', `${net(network.name)}/nodes/${encodeURIComponent(m.id)}/${what}`)
      setDone(what === 'rotate' ? 'Rotation requested. The agent rotates on its next network map.' : 'Key renewed.')
      onChanged()
    } catch (e) {
      setError(routesError(e, what === 'rotate' ? 'rotate keys' : 'renew keys'))
    } finally {
      setBusy(null)
    }
  }

  return (
    <section className="section" aria-labelledby="sec-keys">
      <h2 id="sec-keys">Keys</h2>
      {expired && (
        <div className="routes-warning" role="alert">
          <strong>Key expired</strong>
          <span>
            {m.name} is out of every network map and its agent is waiting (403 key_expired). Renew its key, or have its owner sign in
            again, to bring it back.
          </span>
        </div>
      )}
      <dl className="kv">
        <Row k="Status">
          {m.key_status === undefined ? (
            <span className="muted">Not reported</span>
          ) : expired ? (
            <span className="status" style={{ color: 'var(--danger-solid)' }}>
              Expired
            </span>
          ) : (
            <span className="status" style={{ color: 'var(--success-fg)' }}>
              Active
            </span>
          )}
        </Row>
        <Row k="Last rotated">
          {m.key_rotated_at ? <span title={m.key_rotated_at}>{rel(m.key_rotated_at, now)}</span> : <span className="muted">Never</span>}
        </Row>
        <Row k="Key expires">
          {m.key_expires_at ? <span title={m.key_expires_at}>{rel(m.key_expires_at, now)}</span> : <span className="muted">Never</span>}
        </Row>
      </dl>
      {canWrite && (
        <>
          <div className="routes-key-action">
            <span className="cell-stack">
              <span style={{ color: 'var(--fg)' }}>Rotate key</span>
              <span className="small muted">Asks the agent to replace its WireGuard key and its control credential on its next map.</span>
            </span>
            <button className="btn" disabled={busy !== null || expired} onClick={() => void act('rotate')}>
              <RotateCcwKey {...ICON14} aria-hidden="true" />
              {busy === 'rotate' ? 'Requesting…' : 'Rotate key'}
            </button>
          </div>
          <div className="routes-key-action">
            <span className="cell-stack">
              <span style={{ color: 'var(--fg)' }}>Renew</span>
              <span className="small muted">
                Sets the key expiry to now plus this network's expiry for its kind. The way back for an expired machine.
                {!m.key_expires_at && !expired && ' Key expiry is off for this machine, so there is nothing to extend.'}
              </span>
            </span>
            <button className={`btn${expired ? ' primary' : ''}`} disabled={busy !== null} onClick={() => void act('renew')}>
              <RefreshCw {...ICON14} aria-hidden="true" />
              {busy === 'renew' ? 'Renewing…' : 'Renew'}
            </button>
          </div>
        </>
      )}
      {done && <span className="small muted">{done}</span>}
      {error && <span className="error" role="alert">{error}</span>}
    </section>
  )
}

/** M5 subnet routes: what the machine advertises, and which of those are approved. */
function RoutesCard({ network, m, machines, onChanged }: { network: Network; m: MachineM5; machines: Machine[]; onChanged: () => void }) {
  const canWrite = useCan()('routes:write')
  const [draft, setDraft] = useState<Set<string> | null>(null)
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  // The PUT answer, shown until the machines list catches up (so the boxes do not flicker back).
  const [saved, setSaved] = useState<NodeRoutes | null>(null)
  const propKey = JSON.stringify(m.routes ?? null)
  const [seenKey, setSeenKey] = useState(propKey)
  if (seenKey !== propKey) {
    setSeenKey(propKey)
    setSaved(null)
  }
  const routes = saved ?? m.routes

  if (!routes) {
    return (
      <section className="section" aria-labelledby="sec-routes">
        <h2 id="sec-routes">Routes</h2>
        <p className="small muted" style={{ margin: 0 }}>
          This server doesn't report routes.
        </p>
      </section>
    )
  }

  const advertised = routes.advertised ?? []
  const approvedNow = new Set(routes.approved ?? [])
  const primary = new Set(routes.primary ?? [])
  const chosen = draft ?? approvedNow
  const dirty = draft !== null && (draft.size !== approvedNow.size || [...draft].some((p) => !approvedNow.has(p)))

  // Being an exit node is one thing to approve, whatever prefixes it takes.
  const exits = advertised.filter(isExitPrefix)
  const rows = [...advertised.filter((p) => !isExitPrefix(p)).map((p) => [p]), ...(exits.length ? [exits] : [])]

  function toggle(row: string[], on: boolean) {
    const next = new Set(chosen)
    for (const p of row) {
      if (on) next.add(p)
      else next.delete(p)
    }
    setDraft(next)
    setError(undefined)
  }

  const list = advertised.filter((p) => chosen.has(p))

  async function save() {
    const removed = [...approvedNow].filter((p) => !chosen.has(p))
    if (removed.length && !(await ask({ title: `Revoke routes on ${m.name}?`, body: [...new Set(removed.map((p) => (isExitPrefix(p) ? 'exit node' : p)))].join(', '), action: 'Revoke', danger: true }))) return
    // The dialog also asks who may use it, and then puts the list.
    if (list.some((p) => isExitPrefix(p) && !approvedNow.has(p))) return setAsking(true)
    setBusy(true)
    setError(undefined)
    try {
      await put()
    } catch (e) {
      setError(routesError(e, 'change routes'))
    } finally {
      setBusy(false)
    }
  }

  async function put() {
    const res = (await putMachineRoutes(network.name, m.id, list)) as MachineM5
    if (res?.routes) setSaved(res.routes)
    setDraft(null)
    onChanged()
  }

  return (
    <section className="section" aria-labelledby="sec-routes">
      <h2 id="sec-routes">Routes</h2>
      {asking && (
        <ExitNodeDialog
          network={network.name}
          node={m.name}
          machines={machines}
          approve={() =>
            put().catch((e: unknown) => {
              throw new Error(routesError(e, 'change routes'))
            })
          }
          onClose={() => setAsking(false)}
          onDone={() => setError(undefined)}
        />
      )}
      {advertised.length === 0 ? (
        routes.approved?.length || (m.capabilities && !m.capabilities.includes('routes')) ? (
          <p className="small muted" style={{ margin: 0 }}>
            {routes.approved?.length
              ? `Approved but no longer advertised: ${routes.approved.join(', ')}.`
              : 'Advertises no routes. Its agent does not support subnet routes.'}
          </p>
        ) : (
          <>
            <p className="small muted" style={{ margin: 0 }}>
              Offers no routes. On this machine, run one of these to make it an exit node or a router of its subnet:
            </p>
            {['sudo relnet set -advertise-exit-node', 'sudo relnet set -advertise-routes 10.0.0.0/24'].map((cmd) => (
              <Copyable key={cmd} text={cmd} label="command">
                <code className="routes-cmd">{cmd}</code>
              </Copyable>
            ))}
          </>
        )
      ) : (
        <>
          <p className="small muted" style={{ margin: 0 }}>
            Prefixes this machine offers. Machines can use an approved one only if an ACL rule or grant lets them reach it.
          </p>
          <div className="routes-list" role="group" aria-label={`Approved routes of ${m.name}`}>
            {rows.map((row) => {
              const p = row[0]
              const exit = isExitPrefix(p)
              const missing = row.filter((x) => !approvedNow.has(x))
              return (
                <div key={p} className="routes-line">
                  <label className="check">
                    <input type="checkbox" checked={row.every((x) => chosen.has(x))} disabled={busy || !canWrite} onChange={(e) => toggle(row, e.target.checked)} />
                    <span className={exit ? undefined : 'mono'} style={{ color: 'var(--fg)' }}>
                      {exit ? 'Exit node' : p}
                    </span>
                    {exit && <span className="small muted">{families(row)}</span>}
                    {routes.lan_ingress?.includes(p) && (
                      <span className="tint indigo" title="Machines on this LAN may open connections into the mesh, where the ACL allows it">
                        LAN ingress
                      </span>
                    )}
                  </label>
                  {missing.length ? (
                    <span className="tint amber">{missing.length < row.length ? `${families(missing)} awaits approval` : 'Awaiting approval'}</span>
                  ) : row.some((x) => primary.has(x)) ? (
                    <span className="status" style={{ color: 'var(--success-fg)' }}>
                      {exit ? 'Serving' : 'Primary'}
                    </span>
                  ) : (
                    <span className="status" style={{ color: 'var(--warning-fg)' }}>
                      Standby
                    </span>
                  )}
                </div>
              )
            })}
          </div>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="routes-actions">
            {canWrite && (
              <button className="btn primary" disabled={busy || !dirty} onClick={() => void save()}>
                {busy ? 'Saving…' : 'Save'}
              </button>
            )}
            {canWrite && dirty && (
              <button className="btn" disabled={busy} onClick={() => setDraft(null)}>
                Cancel
              </button>
            )}
            <span className="small muted">
              {rows.filter((row) => row.every((p) => approvedNow.has(p))).length} of {rows.length} approved
              {routes.snat === false
                ? ' · keeps the real source address'
                : routes.snat === true && advertised.some((p) => !isExitPrefix(p))
                  ? ' · masquerades forwarded traffic'
                  : ''}
            </span>
          </div>
        </>
      )}
    </section>
  )
}

function Row({ k, children }: { k: string; children: ReactNode }) {
  return (
    <>
      <dt>{k}</dt>
      <dd>{children}</dd>
    </>
  )
}

/** Who added it: the SSO owner, or whoever created its auth key (once the control reports it). */
function managedBy(m: Machine): string | null {
  const who = m.managed_by ?? m.owner
  return who ? who.replace(/^user:/, '') : null
}

function list(xs: string[]): ReactNode {
  if (!xs.length) return <span className="muted">—</span>
  return (
    <span style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {xs.map((x) => (
        <Copyable key={x} text={x} label={x}>
          <span className="mono">{x}</span>
        </Copyable>
      ))}
    </span>
  )
}
