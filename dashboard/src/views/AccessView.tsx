import { useEffect, useState } from 'react'
import { api, installCommand, type Access, type AccessCheckResult, type AccessRequest, type Machine, type Network } from '../api'
import { Ban, Pencil, Plus, ShieldQuestion } from 'lucide-react'
import { ask, errorText, notify } from '../components/dialogs'
import { ICON, Arrow, CopyButton, CountPill, Empty, Group, ListStatus, ListToolbar, Modal, PageHeader, RowMenu, SearchInput, type ListLoad } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { useCan } from '../permissions'
import { durationEdit } from '../requests'
import { dateTimeOf, left, parsePorts, remaining } from '../util'
import { DurationInput, ONE_HOUR, ttlOf } from '../components/Duration'
import { Autocomplete, Select } from '../components/Select'
import { AccessRequests, subjectIcon } from './AccessRequests'

const COLS = { gridTemplateColumns: 'minmax(0, 1.7fr) 16px minmax(0, 1.1fr) minmax(0, 0.7fr) minmax(0, 1fr) 110px 32px' }

const REASON: Record<AccessCheckResult['reason'], string> = {
  open_mesh: 'The network is open: regular machines reach each other.',
  grant: 'Allowed by an active access grant.',
  acl: 'Allowed by the ACL policy.',
  node_disabled: 'One of the two machines is disabled.',
  no_grant: 'No active access allows it. Remember: access is one-way.',
  identity_restricted: 'An identity machine only reaches the targets of its own grant.',
  same_node: 'Same machine.',
}

function statusOf(a: Access, now: number): { label: string; color: string; bar: string } {
  if (a.status === 'revoked') return { label: 'Revoked', color: 'var(--fg-muted)', bar: 'var(--fg-muted)' }
  if (a.status === 'expired') return { label: 'Expired', color: 'var(--fg-muted)', bar: 'var(--fg-muted)' }
  if (Date.parse(a.expires_at) - now < 10 * 60 * 1000) return { label: 'Expiring soon', color: 'var(--warning-fg)', bar: 'var(--warning-solid)' }
  if (!a.effective) return { label: 'Not enforced', color: 'var(--warning-fg)', bar: 'var(--accent-blue)' }
  return { label: 'Active', color: 'var(--success-fg)', bar: 'var(--accent-blue)' }
}

export function AccessView(props: {
  network: Network
  machines: Machine[]
  access: Access[]
  load?: ListLoad
  /** The requests nobody has answered yet. */
  requests: AccessRequest[]
  requestsLoad: ListLoad
  now: number
  /** Changes with every event. */
  tick: number
  onChanged: () => void
  createOpen: boolean
  setCreateOpen: (v: boolean) => void
}) {
  const { network, machines, access, now } = props
  const can = useCan()
  const canWrite = can('access:write')
  const [query, setQuery] = useState('')
  const [scope, setScope] = useState<'active' | 'all'>('active')
  const [checking, setChecking] = useState(false)
  const [editing, setEditing] = useState<Access>()

  const regular = machines.filter((m) => !m.subject).map((m) => `node:${m.name}`)
  const identities = [...new Set(access.filter((a) => !/^(node|tag):/.test(a.subject)).map((a) => a.subject))]
  const tags = [...new Set(machines.flatMap((m) => m.tags))].map((t) => `tag:${t}`)
  const fromOptions = [...regular, ...tags, ...identities]
  const toOptions = [...regular, ...tags]

  const q = query.trim().toLowerCase()
  const shown = access
    .filter((a) => scope === 'all' || a.status === 'active')
    .filter((a) => !q || [a.subject, a.target, a.description ?? '', a.ports.join(',')].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => a.expires_at.localeCompare(b.expires_at))
  const groups = [
    { label: 'Active', rows: shown.filter((a) => a.status === 'active') },
    { label: 'Ended', rows: shown.filter((a) => a.status !== 'active').reverse() },
  ].filter((g) => g.rows.length)

  async function revoke(a: Access) {
    if (!(await ask({ title: `Revoke ${a.subject} → ${a.target}?`, body: 'Open connections are cut too.', action: 'Revoke', danger: true }))) return
    try {
      await api.revokeAccess(network.name, a.id)
      props.onChanged()
    } catch (e) {
      notify('Could not revoke the access', errorText(e))
    }
  }

  return (
    <div className="view">
      <PageHeader
        title="Temporary access"
        description={
          <>
            {network.policy === 'grants'
              ? 'Connections allowed for a limited time, on top of the policy. '
              : `${network.name} is open: regular machines already reach each other, so this only matters for identities. `}
            {can('policy:read') && (
              <>
                For permanent rules, use <a href="#/policy">Policy</a>.
              </>
            )}
          </>
        }
      />
      <AccessRequests network={network} pending={props.requests} load={props.requestsLoad} now={now} tick={props.tick} onChanged={props.onChanged} />
      <section className="access-grants" aria-labelledby="grants-title">
      <h2 id="grants-title">Access grants</h2>
      <ListToolbar
        action={
          <>
            <button className="btn" onClick={() => setChecking(true)}>
              <ShieldQuestion {...ICON} aria-hidden="true" />
              Check access
            </button>
            {canWrite && (
              <button className="btn primary" onClick={() => props.setCreateOpen(true)}>
                <Plus {...ICON} aria-hidden="true" />
                New access
              </button>
            )}
          </>
        }
      >
          <SearchInput label="Search access" placeholder="Search by subject, target or port" value={query} onChange={setQuery} />
          <Select
            variant="filter"
            label="Show"
            value={scope}
            onChange={setScope}
            options={[
              { value: 'active', label: 'Active' },
              { value: 'all', label: 'All' },
            ]}
          />
      </ListToolbar>
      <CountPill n={shown.length} one="grant" many="grants" />
      <Checker open={checking} onClose={() => setChecking(false)} network={network} from={fromOptions} to={toOptions} />

      <ListStatus load={props.load} what="access grants" />
      {props.load?.pending ? null : access.length === 0 ? (
        <EmptyState
          scene="access"
          title="No temporary access yet"
          action={
            canWrite && (
              <button className="btn primary" onClick={() => props.setCreateOpen(true)}>
                <Plus {...ICON} aria-hidden="true" />
                New access
              </button>
            )
          }
        >
          Open a connection for a limited time. It closes on its own.
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No access matches.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={COLS}>
              <span>Subject</span>
              <span />
              <span>Target</span>
              <span>Ports</span>
              <span>Time left</span>
              <span>Status</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((a) => {
                  const st = statusOf(a, now)
                  const pct = a.status === 'active' ? remaining(a.created_at, a.expires_at, now) : 0
                  const Icon = subjectIcon(a.subject)
                  return (
                    <div key={a.id} className="tbl-row" style={COLS} title={a.warnings.map((w) => w.message).join('\n') || undefined}>
                      <span className="row">
                        <span className="avatar quiet">
                          <Icon {...ICON} aria-hidden="true" />
                        </span>
                        <span className="cell-stack">
                          <span className="cell-name" title={a.subject}>{a.subject}</span>
                          <span className="cell-sub">{a.description || a.address || a.id}</span>
                        </span>
                      </span>
                      <Arrow />
                      <span className="cell-name small" style={{ fontWeight: 400 }} title={a.target}>{a.target}</span>
                      <span className="mono small soft">{a.ports.join(', ')}</span>
                      <span className="row">
                        <span className="bar">
                          <span style={{ width: `${pct * 100}%`, background: st.bar }} />
                        </span>
                        <span className="small" style={{ color: 'var(--fg-muted)', width: 56 }}>
                          {a.status === 'active' ? left(a.expires_at, now) : '—'}
                        </span>
                      </span>
                      <span className="status" style={{ color: st.color }}>
                        {st.label}
                      </span>
                      {a.status === 'active' && canWrite && (
                        <RowMenu
                          label={`Actions for ${a.subject} to ${a.target}`}
                          actions={[
                            { label: 'Edit access', icon: Pencil, onSelect: () => setEditing(a) },
                            { label: 'Revoke access', icon: Ban, danger: true, onSelect: () => void revoke(a) },
                          ]}
                        />
                      )}
                    </div>
                  )
                })}
              </div>
            ))}
          </div>
        </div>
      )}
      <p className="small muted table-note">
        Access is one-way: the subject initiates, the target only replies. When access expires or is revoked, open
        connections are cut too.
      </p>
      </section>

      <CreateAccess
        open={props.createOpen && canWrite}
        onClose={() => props.setCreateOpen(false)}
        network={network}
        subjects={fromOptions}
        targets={toOptions}
        onCreated={props.onChanged}
        now={now}
      />
      <CreateAccess
        open={!!editing}
        editing={editing}
        onClose={() => setEditing(undefined)}
        network={network}
        subjects={fromOptions}
        targets={toOptions}
        onCreated={props.onChanged}
        now={now}
      />
    </div>
  )
}

function Checker({ open, onClose, network, from, to }: { open: boolean; onClose: () => void; network: Network; from: string[]; to: string[] }) {
  const [f, setF] = useState(from[0] ?? '')
  const [t, setT] = useState(to.find((x) => x !== from[0]) ?? to[0] ?? '')
  const [port, setPort] = useState('5432')
  const [result, setResult] = useState<AccessCheckResult>()
  const [error, setError] = useState<string>()

  async function check(e: React.FormEvent) {
    e.preventDefault()
    setError(undefined)
    setResult(undefined)
    try {
      setResult(await api.checkAccess(network.name, { from: f, to: t, port: Number(port) }))
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }

  return (
    <Modal open={open} onClose={onClose}>
    <form className="stack" onSubmit={check}>
      <h2>Check access</h2>
      <p className="small muted">
        Can one machine open a connection to another on {network.name}? Access is one-way. Besides machines, From takes a LAN address behind a
        router (<span className="mono">192.168.1.20</span>, <span className="mono">host:printer</span>) and To an IPv4 or IPv6 address.
      </p>
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) 90px', gap: 10 }}>
      <div className="field">
        <label htmlFor="chk-from">From</label>
        <Autocomplete id="chk-from" className="input mono" value={f} onChange={setF} options={from} />
      </div>
      <div className="field">
        <label htmlFor="chk-to">To</label>
        <Autocomplete id="chk-to" className="input mono" value={t} onChange={setT} options={to} />
      </div>
      <div className="field">
        <label htmlFor="chk-port">Port</label>
        <input id="chk-port" className="input" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
      </div>
      </div>
      {result && <CheckResult r={result} />}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
        <button className="btn primary">Check</button>
      </div>
    </form>
    </Modal>
  )
}

function CheckResult({ r }: { r: AccessCheckResult }) {
  const routers = r.via_routers?.length ? r.via_routers : r.via ? [r.via] : []
  const rules = r.acl_rules ?? []
  return (
    <div className="stack tight">
      <div className="row">
        <div className={`verdict ${r.allowed ? 'ok' : 'no'}`}>{r.allowed ? 'Allowed' : 'Denied'}</div>
        <span className="small muted">{REASON[r.reason] ?? r.reason}</span>
      </div>
      {(routers.length > 0 || r.seen_as || rules.length > 0 || r.access_ids.length > 0) && (
        <dl className="kv">
          {routers.length > 0 && (
            <>
              <dt>{routers.length === 1 ? 'Through router' : 'Through routers'}</dt>
              <dd className="mono">{routers.join(' → ')}</dd>
            </>
          )}
          {r.seen_as && (
            <>
              <dt>Arrives from</dt>
              <dd>
                <span className="mono">{r.seen_as}</span>
                <span className="small muted"> · the source address the destination sees</span>
              </dd>
            </>
          )}
          {rules.length > 0 && (
            <>
              <dt>ACL rules</dt>
              <dd className="mono">{rules.join(', ')}</dd>
            </>
          )}
          {r.access_ids.length > 0 && (
            <>
              <dt>Grants</dt>
              <dd className="mono">{r.access_ids.join(', ')}</dd>
            </>
          )}
        </dl>
      )}
    </div>
  )
}

function CreateAccess(props: {
  open: boolean
  onClose: () => void
  network: Network
  subjects: string[]
  targets: string[]
  onCreated: () => void
  /** Edit this active grant instead of creating one (the subject stays). */
  editing?: Access
  now: number
}) {
  const edit = props.editing
  const seesPolicy = useCan()('policy:read')
  const [subject, setSubject] = useState('')
  const [target, setTarget] = useState('')
  const [ports, setPorts] = useState('')
  const [ttl, setTtl] = useState(ONE_HOUR)
  const [description, setDescription] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [joinKey, setJoinKey] = useState<string>()

  useEffect(() => {
    if (!props.open || !edit) return
    setSubject(edit.subject)
    setTarget(edit.target)
    setPorts(edit.ports.join(', '))
    // Empty: keep the current expiry. In minutes when under an hour is left.
    setTtl({ amount: '', unit: Date.parse(edit.expires_at) - Date.now() <= 3_600_000 ? 'm' : 'h' })
    setDescription(edit.description ?? '')
    setError(undefined)
  }, [props.open, edit])

  function close() {
    setSubject('')
    setTarget('')
    setPorts('')
    setTtl(ONE_HOUR)
    setDescription('')
    setError(undefined)
    setJoinKey(undefined)
    props.onClose()
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      if (edit) {
        const p = parsePorts(ports)
        await api.updateAccess(props.network.name, edit.id, {
          target: target.trim() !== edit.target ? target.trim() : undefined,
          ports: p.join(',') !== edit.ports.join(',') ? p : undefined,
          ttl: ttlOf(ttl),
          description: description.trim() !== (edit.description ?? '') ? description.trim() : undefined,
        })
        props.onCreated()
        close()
        return
      }
      const res = await api.createAccess(props.network.name, {
        subject: subject.trim(),
        target: target.trim(),
        ports: parsePorts(ports),
        ttl: ttlOf(ttl),
        description: description.trim() || undefined,
      })
      props.onCreated()
      if (res.join_key) setJoinKey(res.join_key)
      else close()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open={props.open} onClose={close}>
      {joinKey ? (
        <>
          <h2>Access created</h2>
          <p className="small muted">
            {subject} gets a single-use join key. It is shown only once and expires with the access.
          </p>
          <div className="secret">{joinKey}</div>
          <div className="secret">{installCommand()}</div>
          <div className="dialog-actions">
            <CopyButton text={joinKey} />
            <button className="btn primary" onClick={close}>
              Done
            </button>
          </div>
        </>
      ) : (
        <form className="stack" onSubmit={submit}>
          <h2>{edit ? 'Edit access' : 'New access'}</h2>
          <div className="field">
            <label htmlFor="acc-subject">Subject (who initiates)</label>
            <Autocomplete
              id="acc-subject"
              className="input mono"
              placeholder="node:web, tag:ci or agent:deploy-bot"
              value={subject}
              onChange={setSubject}
              options={props.subjects}
              disabled={!!edit}
              title={edit ? 'The subject cannot change: revoke this access and create another.' : undefined}
              required
            />
          </div>
          <div className="field">
            <label htmlFor="acc-target">Target</label>
            <Autocomplete
              id="acc-target"
              className="input mono"
              placeholder="node:db or tag:db"
              value={target}
              onChange={setTarget}
              options={props.targets}
              required
            />
          </div>
          <div className="cols-2">
            <div className="field">
              <label htmlFor="acc-ports">Ports</label>
              <input id="acc-ports" className="input mono" placeholder="5432, 443" value={ports} onChange={(e) => setPorts(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="acc-ttl">{edit ? 'Duration (from now)' : 'Duration'}</label>
              <DurationInput id="acc-ttl" value={ttl} onChange={setTtl} optional={edit && 'Keep'} />
            </div>
          </div>
          {edit && <EndsHint expires={edit.expires_at} ttl={ttlOf(ttl)} now={props.now} />}
          <span className="hint">
            {edit && 'Leave the duration empty to keep the current one. '}Up to 90 days.
            {seesPolicy && (
              <>
                {' '}
                For something permanent, add a rule in{' '}
                <a href="#/policy" onClick={close}>
                  Policy
                </a>
                .
              </>
            )}
          </span>
          <div className="field">
            <label htmlFor="acc-desc">Description (optional)</label>
            <input id="acc-desc" className="input" value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <p className="small muted">
            <span className="mono">node:</span> and <span className="mono">tag:</span> apply to machines already in the network
            (a tag covers every machine with it, now and later). An identity like <span className="mono">agent:…</span> gets a
            single-use join key: the machine that joins with it only sees this target.
          </p>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button className="btn primary" disabled={busy}>
              {edit ? 'Save' : 'Create access'}
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}

/** When the edited access ends, and when it would with the duration typed. */
function EndsHint({ expires, ttl, now }: { expires: string; ttl?: string; now: number }) {
  const next = durationEdit(expires, ttl, now)
  if (!next) {
    return (
      <span className="hint">
        Ends in {left(expires, now)} ({dateTimeOf(expires)}).
      </span>
    )
  }
  return (
    <span className="hint" style={next.longer ? { color: 'var(--warning-fg)' } : undefined}>
      Will end in {left(next.expires, now)} ({dateTimeOf(next.expires)}), {next.longer ? 'later' : 'sooner'} than it does now (in {left(expires, now)}).
    </span>
  )
}
