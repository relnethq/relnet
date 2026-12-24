import { useEffect, useState } from 'react'
import { Check, Copy, History, Pencil, Play, Plus, Power, PowerOff, RefreshCw, Trash2, Webhook as WebhookIcon } from 'lucide-react'
import { all, ApiError, net, req, type RelnetEvent } from '../api'
import { ask } from '../components/dialogs'
import { CountPill, Empty, Group, ListToolbar, Modal, PageHeader, RowMenu, SearchInput } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { useLoad } from '../hooks'
import { rel } from '../util'
import type { ViewProps } from './types'
import './Webhooks.css'
import { Select } from '../components/Select'

// ---- API (api/openapi.yaml: webhooks) ----

type WebhookStatus = 'active' | 'failing' | 'disabled'

interface Webhook {
  id: string
  network_id: string
  url: string
  description: string
  /** Empty = every event type. */
  event_types: string[]
  enabled: boolean
  status: WebhookStatus
  last_delivery_at: string | null
  last_error: string | null
  created_at: string
}

interface WebhookCreated extends Webhook {
  /** Signing secret, returned only by create. */
  secret: string
}

interface WebhookDelivery {
  id: string
  event_id: string
  attempt: number
  status_code: number | null
  error: string | null
  duration_ms: number
  created_at: string
}

interface WebhookInput {
  url?: string
  description?: string
  event_types?: string[]
  enabled?: boolean
}

const hooksPath = (n: string) => `${net(n)}/webhooks`
const hookPath = (n: string, id: string) => `${hooksPath(n)}/${encodeURIComponent(id)}`
const webhooksApi = {
  list: (n: string) => all<Webhook>(hooksPath(n)),
  create: (n: string, body: WebhookInput) => req<WebhookCreated>('POST', hooksPath(n), body),
  update: (n: string, id: string, patch: WebhookInput) => req<Webhook>('PATCH', hookPath(n, id), patch),
  remove: (n: string, id: string) => req<void>('DELETE', hookPath(n, id)),
  deliveries: (n: string, id: string) => all<WebhookDelivery>(`${hookPath(n, id)}/deliveries`),
  test: (n: string, id: string) => req<RelnetEvent>('POST', `${hookPath(n, id)}/test`),
}

/** EventType enum of the OpenAPI document, grouped by resource. User-facing names ("machine", not "node"). */
const EVENT_KINDS: { label: string; types: string[] }[] = [
  { label: 'Machines', types: ['node.registered', 'node.updated', 'node.removed', 'node.key_rotated', 'node.key_expired', 'node.key_reuse_detected', 'node.routes_changed'] },
  { label: 'Access grants', types: ['access.created', 'access.updated', 'access.revoked', 'access.expired'] },
  { label: 'Auth keys', types: ['auth_key.created', 'auth_key.revoked'] },
  { label: 'Network', types: ['network.created', 'network.updated', 'network.deleted', 'acl.updated', 'api_token.rotated'] },
  { label: 'Webhooks', types: ['webhook.test', 'webhook.disabled'] },
  // user.created/updated/deleted and server.leader_changed are server-level events (network_id null):
  // a network's webhook never receives them, so they are not offered.
]

/** Event types as shown in the UI: the API says "node", people see "machine". */
const showType = (t: string) => t.replace(/^node\./, 'machine.')

/** Turn API failures into something a person can act on. */
function explain(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 403)
      return `Your credential is not allowed to manage the webhooks of this network (${e.message}). Use a server token or one scoped to this network.`
    // An unknown route answers 404 not_found "route <METHOD> <path> not found": an older server without webhooks.
    const route = typeof e.body?.detail === 'string' && /^route \S+ \S+ not found$/.test(e.body.detail)
    if ((e.status === 404 && (route || e.code !== 'not_found')) || e.status === 405 || e.status === 501)
      return 'This server does not support webhooks. Upgrade the control server to use them.'
    if (e.code === 'webhook_url_forbidden')
      return 'The server does not allow webhooks to private, loopback or link-local addresses. Use a public URL.'
    const errs = (e.body?.errors ?? []) as { field?: string; message?: string }[]
    if (errs.length) return errs.map((x) => (x.field ? `${x.field}: ${x.message}` : x.message)).join('; ')
    return e.message
  }
  return e instanceof Error ? e.message : String(e)
}

// ---- Page ----

const COLS = { gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 1.2fr) minmax(0, 1.2fr) minmax(0, 0.7fr) 32px' }
type Filter = 'all' | 'enabled' | 'disabled'

const STATUS: Record<WebhookStatus, [string, string]> = {
  active: ['Active', 'var(--success-fg)'],
  failing: ['Failing', 'var(--warning-fg)'],
  disabled: ['Disabled', 'var(--fg-muted)'],
}

/** Keyed by network so switching networks never shows (or edits) the previous network's webhooks. */
export function Webhooks(props: ViewProps) {
  return <WebhooksPage key={props.network.name} {...props} />
}

/** How often to re-read state that changes without an event (retries, failing → active). */
const POLL_MS = 5000

/**
 * The server turned this webhook off after 24 h of failures if the latest
 * `webhook.disabled` event for it (data: the Webhook) still matches its
 * current state; a later manual disable/enable changes nothing in it, but
 * any delivery since then moves `last_delivery_at`.
 */
function autoDisabledIds(events: RelnetEvent[], hooks: Webhook[]): Set<string> {
  const out = new Set<string>()
  for (const h of hooks) {
    if (h.enabled) continue
    // events are newest first
    const ev = events.find((e) => e.type === 'webhook.disabled' && (e.data as { id?: unknown }).id === h.id)
    if (ev && (ev.data as { last_delivery_at?: unknown }).last_delivery_at === h.last_delivery_at) out.add(h.id)
  }
  return out
}

function WebhooksPage(props: ViewProps) {
  const { network, now, events } = props
  const canWrite = props.admin
  const { data, error, loading, reload } = useLoad(
    () =>
      webhooksApi.list(network.name).catch((e) => {
        throw new Error(explain(e))
      }),
    [network.name, props.tick],
  )
  const hooks = data ?? []
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [editing, setEditing] = useState<Webhook | 'new' | null>(null)
  // By id, so the dialog always sees the freshest copy of the webhook (and closes if it is deleted).
  const [deliveriesId, setDeliveriesId] = useState<string | null>(null)
  const deliveriesOf = hooks.find((h) => h.id === deliveriesId) ?? null

  // Retries and recoveries emit no event: while a webhook is failing, poll the list.
  const anyFailing = hooks.some((h) => h.status === 'failing')
  useEffect(() => {
    if (!anyFailing) return
    const t = setInterval(reload, POLL_MS)
    return () => clearInterval(t)
  }, [anyFailing, reload])
  const [notice, setNotice] = useState<{ text: string; error?: boolean }>()
  // Event types of the test events sent from here, to label their deliveries.
  const [sent, setSent] = useState<Record<string, string>>({})

  const q = query.trim().toLowerCase()
  const shown = hooks
    .filter((h) => filter === 'all' || (filter === 'enabled') === h.enabled)
    .filter((h) => !q || [h.url, h.description, h.id].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
  const groups = [
    { label: 'Enabled', rows: shown.filter((h) => h.enabled) },
    { label: 'Disabled', rows: shown.filter((h) => !h.enabled) },
  ].filter((g) => g.rows.length)

  const autoDisabled = autoDisabledIds(events, hooks)
  const recordSent = (ev: RelnetEvent) => setSent((s) => ({ ...s, [ev.id]: ev.type }))

  async function act(fn: () => Promise<unknown>, ok?: string) {
    setNotice(undefined)
    try {
      await fn()
      if (ok) setNotice({ text: ok })
      reload()
    } catch (e) {
      setNotice({ text: explain(e), error: true })
    }
  }

  const toggle = (h: Webhook) =>
    act(
      () => webhooksApi.update(network.name, h.id, { enabled: !h.enabled }),
      h.enabled ? `Disabled ${h.url}.` : `Enabled ${h.url}. Delivery resumes from the event that failed, if any.`,
    )

  const test = (h: Webhook) =>
    act(async () => {
      recordSent(await webhooksApi.test(network.name, h.id))
      // The delivery happens in the background: refresh the status shortly after.
      setTimeout(reload, 1500)
    }, !h.enabled
      ? `Test event queued for ${h.url}. It is delivered once the webhook is enabled again.`
      : h.status === 'failing'
        ? `Test event queued for ${h.url}. Events are delivered in order, so it waits until the failing one goes through.`
        : `Test event sent to ${h.url}. Check its deliveries for the result.`)

  const remove = async (h: Webhook) => {
    if (!(await ask({ title: 'Delete this webhook?', body: `${h.url} stops receiving events. Its delivery history is deleted too.`, action: 'Delete', danger: true }))) return
    void act(() => webhooksApi.remove(network.name, h.id))
  }

  return (
    <div className="view">
      <PageHeader
        title="Webhooks"
        description={`Endpoints that receive the events of ${network.name} as signed HTTP POST requests.`}
      />
      <ListToolbar
        action={
          canWrite && (
            <button className="btn primary" onClick={() => setEditing('new')}>
              <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Add webhook
            </button>
          )
        }
      >
        <SearchInput label="Search webhooks" placeholder="Search by URL or description" value={query} onChange={setQuery} />
        <Select
          variant="filter"
          label="Webhook state"
          value={filter}
          onChange={setFilter}
          options={[
            { value: 'all', label: 'All' },
            { value: 'enabled', label: 'Enabled' },
            { value: 'disabled', label: 'Disabled' },
          ]}
        />
      </ListToolbar>
      <CountPill n={shown.length} one="webhook" many="webhooks" />
      {notice && (
        <p className={notice.error ? 'error' : 'small muted'} role={notice.error ? 'alert' : 'status'} style={{ margin: '0 16px' }}>
          {notice.text}
        </p>
      )}

      {error && data && (
        <p className="error" role="alert" style={{ margin: '0 16px' }}>
          Could not refresh: {error}
        </p>
      )}
      {error && !data ? (
        <Empty>{error}</Empty>
      ) : loading && !data ? (
        <Empty>Loading webhooks…</Empty>
      ) : hooks.length === 0 ? (
        <EmptyState
          scene="webhooks"
          title="No webhooks yet"
          action={
            canWrite && (
              <button className="btn primary" onClick={() => setEditing('new')}>
                <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Add webhook
              </button>
            )
          }
        >
          Send the events of {network.name} to a URL of yours.
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No webhooks match.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={COLS}>
              <span>Endpoint</span>
              <span>Events</span>
              <span>Status</span>
              <span>Created</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((h) => (
                  <div key={h.id} className="tbl-row" style={COLS}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                      <span className="avatar" style={{ background: 'var(--fill-muted)', color: 'var(--fg-soft)' }}>
                        <WebhookIcon size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                      </span>
                      <span className="cell-stack" style={{ minWidth: 0 }}>
                        <span className="webhooks-url" title={h.url}>
                          {h.url}
                        </span>
                        <span className="cell-sub">{h.description || h.id}</span>
                      </span>
                    </span>
                    <span className="webhooks-events">
                      {h.event_types.length === 0 ? (
                        <span className="tint indigo">All events</span>
                      ) : (
                        <>
                          {h.event_types.slice(0, 2).map((t) => (
                            <span key={t} className="chip">
                              {showType(t)}
                            </span>
                          ))}
                          {h.event_types.length > 2 && (
                            <span className="tint gray" title={h.event_types.map(showType).join(', ')}>
                              +{h.event_types.length - 2}
                            </span>
                          )}
                        </>
                      )}
                    </span>
                    <StatusCell h={h} now={now} auto={autoDisabled.has(h.id)} />
                    <span className="small" style={{ color: 'var(--fg-muted)' }} title={new Date(h.created_at).toLocaleString()}>
                      {rel(h.created_at, now)}
                    </span>
                    <RowMenu
                      label={`Actions for webhook ${h.url}`}
                      actions={[
                        { label: 'View deliveries', icon: History, onSelect: () => setDeliveriesId(h.id) },
                        ...(canWrite
                          ? [
                              { label: 'Send test', icon: Play, onSelect: () => void test(h) },
                              h.enabled
                                ? { label: 'Disable', icon: PowerOff, onSelect: () => void toggle(h) }
                                : { label: 'Enable', icon: Power, onSelect: () => void toggle(h) },
                              { label: 'Edit', icon: Pencil, onSelect: () => setEditing(h) },
                              { label: 'Delete', icon: Trash2, danger: true, onSelect: () => void remove(h) },
                            ]
                          : []),
                      ]}
                    />
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}

      <EditWebhook
        key={`edit-${editing === 'new' ? 'new' : (editing?.id ?? 'closed')}`}
        open={editing !== null}
        hook={editing === 'new' ? null : editing}
        network={network.name}
        onClose={() => setEditing(null)}
        onSaved={reload}
      />
      <Deliveries
        key={`deliveries-${deliveriesOf?.id ?? 'closed'}`}
        hook={deliveriesOf}
        admin={props.admin}
        network={network.name}
        now={now}
        tick={props.tick}
        events={events}
        sent={sent}
        onClose={() => setDeliveriesId(null)}
        onSent={(ev) => {
          recordSent(ev)
          reload()
        }}
      />
    </div>
  )
}

function StatusCell({ h, now, auto }: { h: Webhook; now: number; auto: boolean }) {
  const [label, color] = STATUS[h.status]
  let sub: string
  if (h.status === 'disabled') sub = auto ? 'Turned off after failing for 24 h' : 'Turned off'
  else if (!h.last_delivery_at) sub = 'No deliveries yet'
  else if (h.status === 'failing') sub = `Retrying · last try ${rel(h.last_delivery_at, now)}`
  else sub = `Delivered ${rel(h.last_delivery_at, now)}`
  return (
    <span className="webhooks-status">
      <span className="status" style={{ color }}>
        {label}
      </span>
      <span className="small muted">{sub}</span>
      {h.last_error && h.status !== 'active' && (
        <span className="webhooks-err" title={h.last_error}>
          {h.last_error}
        </span>
      )}
    </span>
  )
}

// ---- Create / edit ----

function EditWebhook(props: { open: boolean; hook: Webhook | null; network: string; onClose: () => void; onSaved: () => void }) {
  const h = props.hook
  const [url, setUrl] = useState(h?.url ?? '')
  const [description, setDescription] = useState(h?.description ?? '')
  const [allTypes, setAllTypes] = useState(h ? h.event_types.length === 0 : true)
  const [types, setTypes] = useState<Set<string>>(new Set(h?.event_types ?? []))
  const [enabled, setEnabled] = useState(true)
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState<WebhookCreated>()

  function flip(t: string, on: boolean) {
    setTypes((s) => {
      const n = new Set(s)
      if (on) n.add(t)
      else n.delete(t)
      return n
    })
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!allTypes && types.size === 0) {
      setError('Pick at least one event type, or choose all events.')
      return
    }
    setBusy(true)
    setError(undefined)
    const event_types = allTypes ? [] : [...types]
    try {
      if (h) {
        await webhooksApi.update(props.network, h.id, { url: url.trim(), description: description.trim(), event_types })
        props.onSaved()
        props.onClose()
      } else {
        const res = await webhooksApi.create(props.network, {
          url: url.trim(),
          description: description.trim() || undefined,
          event_types,
          enabled,
        })
        setCreated(res)
        props.onSaved()
      }
    } catch (err) {
      setError(explain(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open={props.open} onClose={props.onClose}>
      {created ? (
        <>
          <h2>Webhook created</h2>
          <p className="small muted" style={{ margin: 0 }}>
            This is its signing secret. It is shown only once: store it now.
          </p>
          <SecretBox text={created.secret} />
          <p className="webhooks-help">
            Each request carries <code>webhook-id</code>, <code>webhook-timestamp</code> and <code>webhook-signature</code> headers
            (Standard Webhooks). Verify it by computing <code>HMAC-SHA256</code> of <code>{'<id>.<timestamp>.<body>'}</code> with the
            base64-decoded part of the secret after <code>whsec_</code>, and comparing it to the <code>v1,</code> value.
          </p>
          <div className="dialog-actions">
            <button className="btn primary" onClick={props.onClose}>
              Done
            </button>
          </div>
        </>
      ) : (
        <form onSubmit={submit} className="webhooks-form">
          <h2>{h ? 'Edit webhook' : `Add a webhook to ${props.network}`}</h2>
          <div className="field">
            <label htmlFor="wh-url">Endpoint URL</label>
            <input
              id="wh-url"
              className="input mono"
              type="url"
              required
              maxLength={2048}
              placeholder="https://hooks.example.com/relnet"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="wh-desc">Description</label>
            <input
              id="wh-desc"
              className="input"
              maxLength={200}
              placeholder="Slack bridge"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <fieldset style={{ border: 0, margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <legend className="section-label" style={{ marginBottom: 8 }}>
              Events
            </legend>
            <label className="check">
              <input type="checkbox" checked={allTypes} onChange={(e) => setAllTypes(e.target.checked)} /> All events, including
              types added later
            </label>
            <div className="webhooks-kinds" aria-disabled={allTypes}>
              {EVENT_KINDS.map((k) => {
                const on = k.types.filter((t) => types.has(t)).length
                return (
                  <div key={k.label} className="webhooks-kind">
                    <label className="check webhooks-kind-title">
                      <input
                        type="checkbox"
                        disabled={allTypes}
                        checked={on === k.types.length}
                        ref={(el) => {
                          if (el) el.indeterminate = on > 0 && on < k.types.length
                        }}
                        onChange={(e) => k.types.forEach((t) => flip(t, e.target.checked))}
                      />
                      {k.label}
                    </label>
                    {k.types.map((t) => (
                      <label key={t} className="check" style={{ paddingLeft: 22 }}>
                        <input type="checkbox" disabled={allTypes} checked={types.has(t)} onChange={(e) => flip(t, e.target.checked)} />
                        <code>{showType(t)}</code>
                      </label>
                    ))}
                  </div>
                )
              })}
            </div>
            <span className="small muted">
              Test events are always delivered, whatever you pick here. Server-wide events (users, leader changes) are not sent to
              network webhooks.
            </span>
          </fieldset>
          {!h && (
            <label className="check">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Start delivering right away
            </label>
          )}
          {error && (
            <span className="error" role="alert">
              {error}
            </span>
          )}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={props.onClose}>
              Cancel
            </button>
            <button className="btn primary" disabled={busy}>
              {h ? 'Save changes' : 'Add webhook'}
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}

function SecretBox({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      className="cmd-box"
      onClick={() => {
        void navigator.clipboard.writeText(text)
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
    >
      <code>{text}</code>
      <span className="cmd-hint">
        {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
        {copied ? 'Copied' : 'Click to copy'}
      </span>
    </button>
  )
}

// ---- Deliveries ----

const DCOLS = { gridTemplateColumns: '0.9fr 1.3fr 0.5fr 0.6fr 0.6fr minmax(160px, 2fr)' }

function Deliveries(props: {
  hook: Webhook | null
  /** Sending a test, like any change to a webhook, is for admins. */
  admin: boolean
  network: string
  now: number
  tick: number
  events: RelnetEvent[]
  sent: Record<string, string>
  onClose: () => void
  onSent: (ev: RelnetEvent) => void
}) {
  const h = props.hook
  const { data, error, loading, reload } = useLoad(
    () =>
      h
        ? webhooksApi.deliveries(props.network, h.id).then(
            (d) => d.slice().reverse(), // the API returns oldest first
            (e) => {
              throw new Error(explain(e))
            },
          )
        : Promise.resolve([] as WebhookDelivery[]),
    [h?.id, props.network, props.tick],
  )
  // Attempts (retries included) emit no event: poll while the dialog is open.
  const open = h !== null
  useEffect(() => {
    if (!open) return
    const t = setInterval(reload, POLL_MS)
    return () => clearInterval(t)
  }, [open, reload])
  const [testing, setTesting] = useState(false)
  const [notice, setNotice] = useState<{ text: string; error?: boolean }>()
  const typeOf = (id: string) => props.sent[id] ?? props.events.find((e) => e.id === id)?.type

  async function sendTest(hook: Webhook) {
    setTesting(true)
    setNotice(undefined)
    try {
      props.onSent(await webhooksApi.test(props.network, hook.id))
      setNotice({
        text:
          hook.status === 'failing'
            ? 'Test event queued. Events are delivered in order, so it waits until the failing one goes through.'
            : hook.enabled
              ? 'Test event queued. Its attempt appears here in a moment.'
              : 'Test event queued. It is delivered once the webhook is enabled again.',
      })
      setTimeout(reload, 1500)
    } catch (e) {
      setNotice({ text: explain(e), error: true })
    } finally {
      setTesting(false)
    }
  }

  return (
    <Modal open={h !== null} onClose={props.onClose}>
      {h && (
        <div className="webhooks-deliveries">
          <div className="webhooks-deliveries-head">
            <div>
              <h2>Deliveries</h2>
              <span className="webhooks-url" title={h.url}>
                {h.url}
              </span>
              <span className="small muted">The last 100 attempts, newest first. Failed events are retried, then the webhook is turned off after 24 h of failures.</span>
            </div>
            <button className="btn" onClick={reload} disabled={loading}>
              <RefreshCw size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Refresh
            </button>
          </div>
          {error ? (
            <Empty>{error}</Empty>
          ) : !data ? (
            <Empty>Loading deliveries…</Empty>
          ) : data.length === 0 ? (
            <EmptyState scene="webhooks" title="No deliveries yet">
              {props.admin && 'Send a test event to try the endpoint.'}
            </EmptyState>
          ) : (
            <div className="table-scroll webhooks-deliveries-list">
              <div style={{ minWidth: 760 }}>
                <div className="tbl-head" style={DCOLS}>
                  <span>Time</span>
                  <span>Event</span>
                  <span>Attempt</span>
                  <span>Result</span>
                  <span>Duration</span>
                  <span>Error</span>
                </div>
                {data.map((d) => {
                  const ok = d.status_code !== null && d.status_code >= 200 && d.status_code < 300
                  const type = typeOf(d.event_id)
                  return (
                    <div key={d.id} className="tbl-row" style={DCOLS}>
                      <span className="small" title={new Date(d.created_at).toLocaleString()}>
                        {rel(d.created_at, props.now)}
                      </span>
                      <span className="cell-stack" style={{ minWidth: 0 }}>
                        <span className="cell-name mono" style={{ fontSize: 12 }}>
                          {type ? showType(type) : 'Event'}
                        </span>
                        <span className="cell-sub">{d.event_id}</span>
                      </span>
                      <span className="small soft">{d.attempt === 1 ? '1st' : `Retry ${d.attempt - 1}`}</span>
                      <span className="status" style={{ color: ok ? 'var(--success-fg)' : 'var(--danger-fg)' }}>
                        {d.status_code ?? 'No response'}
                      </span>
                      <span className="small soft">{d.duration_ms} ms</span>
                      <span className="webhooks-err" title={d.error ?? ''} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                        {d.error ?? <span className="muted">—</span>}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
          {notice && (
            <p className={notice.error ? 'error' : 'small muted'} role={notice.error ? 'alert' : 'status'} style={{ margin: 0 }}>
              {notice.text}
            </p>
          )}
          <div className="dialog-actions">
            {props.admin && (
              <button className="btn" disabled={testing} onClick={() => void sendTest(h)}>
                <Play size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Send test
              </button>
            )}
            <button className="btn primary" onClick={props.onClose}>
              Close
            </button>
          </div>
        </div>
      )}
    </Modal>
  )
}
