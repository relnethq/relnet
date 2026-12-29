import { useState, type ReactNode } from 'react'
import { Bot, Check, Plus, Server, Tag, User, X, type LucideIcon } from 'lucide-react'
import { api, ApiError, type AccessRequest, type AccessRequestStatus, type Network, type NetworkRef } from '../api'
import { DurationInput, ONE_HOUR, ttlOf } from '../components/Duration'
import { errorText, notify } from '../components/dialogs'
import { Autocomplete, Select } from '../components/Select'
import { Arrow, Empty, ICON, LoadError, Modal, type ListLoad } from '../components/ui'
import { useLoad } from '../hooks'
import { useCan } from '../permissions'
import { approval, durationOf } from '../requests'
import { left, parsePorts, rel } from '../util'
import { actor } from './Activity'
import './AccessRequests.css'

export function subjectIcon(subject: string): LucideIcon {
  if (subject.startsWith('node:')) return Server
  if (subject.startsWith('tag:')) return Tag
  if (subject.startsWith('agent:')) return Bot
  return User
}

const STATUS: Record<AccessRequestStatus, { label: string; cls: string }> = {
  pending: { label: 'Waiting', cls: 'warn' },
  approved: { label: 'Approved', cls: 'ok' },
  denied: { label: 'Denied', cls: 'bad' },
  cancelled: { label: 'Cancelled', cls: 'muted' },
  expired: { label: 'Expired', cls: 'muted' },
}

/** An API failure in words, with the field errors of a 422. */
function failure(e: unknown): string {
  const fields: { field: string; message: string }[] | undefined = e instanceof ApiError ? e.body?.errors : undefined
  return fields?.length ? fields.map((f) => `${f.field}: ${f.message}`).join('; ') : errorText(e)
}

/** What became of a request, in one line. */
function outcome(r: AccessRequest, now: number): string {
  if (r.status === 'pending') return `Asked ${rel(r.created_at, now)} · expires ${rel(r.expires_at, now)}`
  if (r.status === 'expired') return `Nobody answered in time · asked ${rel(r.created_at, now)}`
  const when = rel(r.decided_at ?? r.created_at, now)
  if (r.status === 'cancelled') return `Cancelled ${when}`
  const by = r.decided_by ? ` by ${actor(r.decided_by)}` : ''
  if (r.status === 'denied') return `Denied${by} ${when}`
  const given = r.access && r.access.ports.length < r.ports.length ? ` · only ${r.access.ports.length === 1 ? 'port' : 'ports'} ${r.access.ports.join(', ')}` : ''
  const grant = !r.access ? '' : r.access.status === 'active' ? ` · ${left(r.access.expires_at, now)} left` : ` · access ${r.access.status}`
  return `Approved${by} ${when}${given}${grant}`
}

function RequestRow({ r, now, mine, children }: { r: AccessRequest; now: number; mine?: boolean; children?: ReactNode }) {
  const Icon = subjectIcon(mine ? r.target : r.subject)
  return (
    <li className="request">
      <div className="request-main">
        <span className="avatar quiet">
          <Icon {...ICON} aria-hidden="true" />
        </span>
        <div className="cell-stack">
          <span className="request-what">
            {!mine && (
              <>
                <span>{r.subject}</span>
                <Arrow />
              </>
            )}
            <span>{r.target}</span>
          </span>
          <span className="small soft">
            {r.ports.length === 1 ? 'Port' : 'Ports'} {r.ports.join(', ')} for {r.ttl}
          </span>
          <span className="small muted">
            Reason: <span className="request-reason soft">{r.reason}</span>
          </span>
          {r.decision_reason && (
            <span className="small muted">
              Answer: <span className="request-reason soft">{r.decision_reason}</span>
            </span>
          )}
          <span className="small muted">{outcome(r, now)}</span>
        </div>
      </div>
      <div className="request-side">
        {r.status !== 'pending' || !children ? <span className={`status ${STATUS[r.status].cls}`}>{STATUS[r.status].label}</span> : children}
      </div>
    </li>
  )
}

const SHOWN = 10

/** The settled requests, newest first, a few at a time. */
function Settled({ requests, now, mine }: { requests: AccessRequest[]; now: number; mine?: boolean }) {
  const [count, setCount] = useState(SHOWN)
  const at = (r: AccessRequest) => r.decided_at ?? r.expires_at
  const settled = requests.filter((r) => r.status !== 'pending').sort((a, b) => Date.parse(at(b)) - Date.parse(at(a)))
  return (
    <>
      {settled.slice(0, count).map((r) => (
        <RequestRow key={r.id} r={r} now={now} mine={mine} />
      ))}
      {settled.length > count && (
        <li className="request">
          <button type="button" className="btn requests-more" onClick={() => setCount(count + 50)}>
            Show more
          </button>
        </li>
      )}
    </>
  )
}

// ---- Deciding (Temporary access)

/** Who is asking for access to the network, and what was decided before. */
export function AccessRequests(props: { network: Network; pending: AccessRequest[]; load: ListLoad; now: number; tick: number; onChanged: () => void }) {
  const { network, pending, now } = props
  const canWrite = useCan()('access:write')
  const [show, setShow] = useState<'pending' | 'decided'>('pending')
  const [approving, setApproving] = useState<AccessRequest>()
  const [denying, setDenying] = useState<AccessRequest>()
  const decided = useLoad(() => (show === 'decided' ? api.accessRequests(network.name) : Promise.resolve(undefined)), [network.name, show, props.tick])
  const load: ListLoad = show === 'pending' ? props.load : { pending: !decided.data, error: decided.error, retry: decided.reload }
  const rows = show === 'pending' ? pending : (decided.data ?? []).filter((r) => r.status !== 'pending')

  return (
    <section className="section requests" aria-labelledby="requests-title">
      <div className="section-head">
        <h2 id="requests-title">Requests</h2>
        <Select
          variant="filter"
          label="Requests shown"
          value={show}
          onChange={setShow}
          options={[
            { value: 'pending', label: 'Waiting' },
            { value: 'decided', label: 'Decided' },
          ]}
        />
      </div>
      {load.error ? (
        <LoadError error={`Could not load the access requests: ${load.error}`} onRetry={load.retry} />
      ) : load.pending ? (
        <Empty>Loading…</Empty>
      ) : rows.length === 0 ? (
        <Empty>{show === 'pending' ? 'Nobody is waiting for access.' : 'No request has been decided yet.'}</Empty>
      ) : (
        <ul className="requests-list">
          {show === 'decided' ? (
            <Settled requests={rows} now={now} />
          ) : (
            rows.map((r) => (
              <RequestRow key={r.id} r={r} now={now}>
                {canWrite && (
                  <>
                    <button type="button" className="btn" aria-label={`Deny ${r.subject} to ${r.target}`} onClick={() => setDenying(r)}>
                      <X {...ICON} aria-hidden="true" />
                      Deny
                    </button>
                    <button type="button" className="btn" aria-label={`Approve ${r.subject} to ${r.target}`} onClick={() => setApproving(r)}>
                      <Check {...ICON} aria-hidden="true" />
                      Approve
                    </button>
                  </>
                )}
              </RequestRow>
            ))
          )}
        </ul>
      )}
      <Modal open={!!approving} onClose={() => setApproving(undefined)}>
        {approving && <Approve r={approving} network={network.name} onClose={() => setApproving(undefined)} onChanged={props.onChanged} />}
      </Modal>
      <Modal open={!!denying} onClose={() => setDenying(undefined)}>
        {denying && <Deny r={denying} network={network.name} onClose={() => setDenying(undefined)} onChanged={props.onChanged} />}
      </Modal>
    </section>
  )
}

interface DecisionProps {
  r: AccessRequest
  network: string
  onClose: () => void
  onChanged: () => void
}

/** Runs a decision; a 409 means that somebody else was faster, so the lists reload then too. */
function useDecision(props: DecisionProps) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  async function decide(call: () => Promise<unknown>) {
    setBusy(true)
    setError(undefined)
    try {
      await call()
      props.onChanged()
      props.onClose()
    } catch (e) {
      const settled = e instanceof ApiError && e.code === 'request_not_pending'
      setError(settled ? 'This request is no longer waiting: somebody decided it, it was cancelled or it expired.' : failure(e))
      if (settled) props.onChanged()
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, setError, decide }
}

/** `narrow`: the form below it already has the ports and the duration. */
function RequestFacts({ r, narrow }: { r: AccessRequest; narrow?: boolean }) {
  return (
    <dl className="kv">
      <dt>Who</dt>
      <dd>{r.subject}</dd>
      <dt>Target</dt>
      <dd>{r.target}</dd>
      {!(narrow && r.ports.length > 1) && (
        <>
          <dt>{r.ports.length === 1 ? 'Port' : 'Ports'}</dt>
          <dd>{r.ports.join(', ')}</dd>
        </>
      )}
      {!narrow && (
        <>
          <dt>Duration</dt>
          <dd>{r.ttl}</dd>
        </>
      )}
      <dt>Reason</dt>
      <dd className="request-reason">{r.reason}</dd>
    </dl>
  )
}

function Approve(props: DecisionProps) {
  const { r } = props
  const [ports, setPorts] = useState(r.ports)
  const [ttl, setTtl] = useState(() => durationOf(r.ttl))
  const { busy, error, setError, decide } = useDecision(props)

  function submit(e: React.FormEvent) {
    e.preventDefault()
    const a = approval(r, ports, ttlOf(ttl))
    if ('error' in a) return setError(a.error)
    void decide(() => api.approveAccessRequest(props.network, r.id, a.body))
  }

  return (
    <form className="stack" onSubmit={submit}>
      <h2>Approve request</h2>
      <p className="muted">You can give less than they asked for, not more.</p>
      <RequestFacts r={r} narrow />
      {r.ports.length > 1 && (
        <fieldset className="request-ports">
          <legend className="section-label">Ports to open</legend>
          {r.ports.map((p) => (
            <label key={p} className="check">
              <input type="checkbox" checked={ports.includes(p)} onChange={(e) => setPorts(e.target.checked ? [...ports, p] : ports.filter((x) => x !== p))} />
              {p}
            </label>
          ))}
        </fieldset>
      )}
      <div className="field">
        <label htmlFor="req-ttl">Duration to give</label>
        <DurationInput id="req-ttl" value={ttl} onChange={setTtl} optional={r.ttl} />
        <span className="hint">Counts from now. At most {r.ttl}, which is also what an empty field gives.</span>
      </div>
      {r.subject.startsWith('agent:') && <p className="small muted">The agent collects its own join key. It is not shown to you.</p>}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={props.onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy}>
          {busy ? 'Approving…' : 'Approve'}
        </button>
      </div>
    </form>
  )
}

function Deny(props: DecisionProps) {
  const { r } = props
  const [reason, setReason] = useState('')
  const { busy, error, decide } = useDecision(props)
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault()
        void decide(() => api.denyAccessRequest(props.network, r.id, { reason: reason.trim() || undefined }))
      }}
    >
      <h2>Deny request</h2>
      <p className="muted">They can ask again.</p>
      <RequestFacts r={r} />
      <div className="field">
        <label htmlFor="req-deny">Answer (optional)</label>
        <input id="req-deny" className="input" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />
        <span className="hint">They see it next to their request.</span>
      </div>
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={props.onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy}>
          {busy ? 'Denying…' : 'Deny'}
        </button>
      </div>
    </form>
  )
}

// ---- Asking (My access)

export const AskButton = ({ onClick }: { onClick: () => void }) => (
  <button type="button" className="btn primary" onClick={onClick}>
    <Plus {...ICON} aria-hidden="true" />
    Request access
  </button>
)

/** The person's own requests: the waiting ones, which they may cancel, then the rest. */
export function MyRequests({ requests, now, onChanged }: { requests: AccessRequest[]; now: number; onChanged: () => void }) {
  const [busy, setBusy] = useState<string>()

  async function cancel(r: AccessRequest) {
    setBusy(r.id)
    try {
      await api.cancelAccessRequest(r.id)
    } catch (e) {
      notify('Could not cancel the request', failure(e))
    } finally {
      setBusy(undefined)
      onChanged()
    }
  }

  return (
    <section className="section requests" aria-labelledby="my-requests-title">
      <h2 id="my-requests-title">My requests</h2>
      <ul className="requests-list">
        {requests
          .filter((r) => r.status === 'pending')
          .map((r) => (
            <RequestRow key={r.id} r={r} now={now} mine>
              <span className="status warn">Waiting</span>
              <button type="button" className="btn" disabled={busy === r.id} aria-label={`Cancel the request for ${r.target}`} onClick={() => void cancel(r)}>
                Cancel
              </button>
            </RequestRow>
          ))}
        <Settled requests={requests} now={now} mine />
      </ul>
    </section>
  )
}

export function AskAccess({ networks, onClose, onCreated }: { networks: NetworkRef[]; onClose: () => void; onCreated: () => void }) {
  const [network, setNetwork] = useState(networks[0]?.name ?? '')
  const targets = useLoad(() => api.myTargets(network), [network])
  const [target, setTarget] = useState('')
  const [ports, setPorts] = useState('')
  const [ttl, setTtl] = useState(ONE_HOUR)
  const [reason, setReason] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const machines = targets.data?.machines ?? []
  const options = [...machines.map((m) => `node:${m.name}`), ...[...new Set(machines.flatMap((m) => m.tags))].sort().map((t) => `tag:${t}`)]

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      const r = await api.createAccessRequest({ network, target: target.trim(), ports: parsePorts(ports), ttl: ttlOf(ttl), reason: reason.trim() })
      onCreated()
      onClose()
      if (r.status === 'approved') notify('Access approved', `The policy allows it without asking anybody. It lasts ${r.ttl}.`)
    } catch (err) {
      setError(err instanceof ApiError && err.code === 'request_limit' ? 'You already have 20 requests waiting. Cancel one first.' : failure(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      <h2>Request access</h2>
      <p className="muted">For a limited time, from the machines you added. Somebody has to approve it within 24 hours.</p>
      {networks.length > 1 && (
        <div className="field">
          <label htmlFor="ask-net">Network</label>
          <Select id="ask-net" value={network} onChange={setNetwork} options={networks.map((n) => ({ value: n.name, label: n.name }))} />
        </div>
      )}
      <div className="field">
        <label htmlFor="ask-target">Target</label>
        <Autocomplete id="ask-target" className="input" placeholder="node:db or tag:db" value={target} onChange={setTarget} options={options} required />
        <span className="hint">{targets.error ? `Could not load the machines: ${targets.error}` : 'A machine, or a tag for every machine that has it.'}</span>
      </div>
      <div className="cols-2">
        <div className="field">
          <label htmlFor="ask-ports">Ports</label>
          <input id="ask-ports" className="input" placeholder="5432, 443" value={ports} onChange={(e) => setPorts(e.target.value)} required />
        </div>
        <div className="field">
          <label htmlFor="ask-ttl">Duration</label>
          <DurationInput id="ask-ttl" value={ttl} onChange={setTtl} />
        </div>
      </div>
      <div className="field">
        <label htmlFor="ask-reason">Reason</label>
        <input id="ask-reason" className="input" placeholder="What you need it for" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} required />
      </div>
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy}>
          {busy ? 'Sending…' : 'Send request'}
        </button>
      </div>
    </form>
  )
}
