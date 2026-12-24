import { useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, net, req, type Network, type Policy } from '../api'
import { ask } from '../components/dialogs'
import { Copyable, Empty, Modal, PageHeader } from '../components/ui'
import { useLoad } from '../hooks'
import { useCan } from '../permissions'
import { rel } from '../util'
import type { ViewProps } from './types'
import { AuthLayout } from './Auth'
import './NetworkGeneral.css'
import { Select } from '../components/Select'

// Settings → General (GET/PATCH/DELETE /v1/networks/{network}) and the
// first-run "Create your network" screen (POST /v1/networks).

/** `Duration` in the API: "90d", "12h"… or null for off. */
type Duration = string | null

/** The Network schema with the key settings api.ts does not type yet. */
interface NetworkFull extends Network {
  key_rotation: Duration
  key_expiry: Duration
  human_key_expiry: Duration
}

type NetworkUpdate = Partial<Pick<NetworkFull, 'policy' | 'key_rotation' | 'key_expiry' | 'human_key_expiry'>> & { ipv6?: boolean }

/** Pattern of a network name (NetworkCreate.name). */
const NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const DURATION_RE = /^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$/

/** Readable message of an API error, with the field errors of a 422. */
function explain(e: unknown, action: string): string {
  if (e instanceof ApiError) {
    if (e.status === 403)
      return action.endsWith('networks')
        ? `This token can't ${action}: it is scoped to one network. Creating or deleting networks needs a server-wide token.`
        : `This token can't ${action}.`
    if (e.status === 404) return 'This network no longer exists.'
    const errs: { field?: string; message?: string }[] | undefined = e.body?.errors
    if (Array.isArray(errs) && errs.length) return errs.map((x) => (x.field ? `${label(x.field)}: ${x.message}` : x.message)).join(' · ')
    return e.message
  }
  return e instanceof Error ? e.message : String(e)
}

function label(field: string): string {
  return (
    { key_rotation: 'Key rotation', key_expiry: 'Machine key expiry', human_key_expiry: 'Personal machine key expiry', name: 'Name', policy: 'Policy' }[
      field
    ] ?? field
  )
}

/** Seconds in a duration string, or NaN if it is not one. */
function seconds(d: string): number {
  const m = DURATION_RE.exec(d)
  if (!d || !m) return NaN
  const [, dd, hh, mm, ss] = m.map((x) => (x ? parseInt(x, 10) : 0))
  return dd * 86400 + hh * 3600 + mm * 60 + ss
}

/** "90d" → "90 days", "36h" → "1 day 12 hours", null → "Never". */
function humanize(d: Duration): string {
  if (!d) return 'Never'
  const s = seconds(d)
  if (Number.isNaN(s)) return d
  const parts: [number, string][] = [
    [Math.floor(s / 86400), 'day'],
    [Math.floor((s % 86400) / 3600), 'hour'],
    [Math.floor((s % 3600) / 60), 'minute'],
    [s % 60, 'second'],
  ]
  return (
    parts
      .filter(([n]) => n > 0)
      .map(([n, u]) => `${n} ${u}${n === 1 ? '' : 's'}`)
      .join(' ') || '0 seconds'
  )
}

/** Client-side check of a duration field; undefined if fine. */
function durationError(d: Duration): string | undefined {
  if (d === null) return undefined
  const s = seconds(d.trim())
  if (Number.isNaN(s)) return 'Use a duration like 30d, 12h or 1d12h.'
  if (s < 3600) return 'At least 1 hour.'
  return undefined
}

const same = (a: Duration, b: Duration) => (a ?? '') === (b ?? '')

// ---------------------------------------------------------------- General

export function NetworkGeneral(props: ViewProps) {
  const name = props.network.name
  const { data, error, loading, reload } = useLoad(() => req<NetworkFull>('GET', net(name)), [name, props.tick])

  // useLoad keeps the previous network's data while the new one loads: never
  // show (or edit, or delete) another network than the selected one.
  if (!data || data.name !== name) {
    return (
      <div className="view">
        <PageHeader title="General" description={`Name, access policy and key lifetimes of ${name}.`} />
        <Empty>{error ? `Couldn't load ${name}: ${error}` : loading ? 'Loading…' : 'Network not found.'}</Empty>
      </div>
    )
  }

  const saved = () => {
    reload()
    props.onChanged()
  }

  return (
    <div className="view">
      <PageHeader title="General" description={`Name, access policy, key lifetimes and IPv6 of ${name}.`} />
      {error && (
        <p className="error" role="alert" style={{ margin: '0 16px 12px' }}>
          Couldn't refresh: {error}
        </p>
      )}

      <div className="section-stack">
        <section className="section" aria-labelledby="gen-network">
          <h2 id="gen-network">Network</h2>
          <dl className="kv">
            <Row k="Name">{data.name}</Row>
            <Row k="ID">
              <Copyable text={data.id} label="network ID">
                <span className="mono muted">{data.id}</span>
              </Copyable>
            </Row>
            <Row k="Address range">
              <span className="mono">{data.cidr}</span>
              {data.ipv6?.enabled && data.ipv6.prefix && <span className="mono muted"> · {data.ipv6.prefix}</span>}
            </Row>
            <Row k="DNS suffix">
              <span className="mono">{data.dns_suffix}</span>
              <span className="muted"> · machines are reachable as name.{data.dns_suffix}</span>
            </Row>
            <Row k="Created">
              <span title={data.created_at}>
                {new Date(data.created_at).toLocaleString()} <span className="muted">({rel(data.created_at, props.now)})</span>
              </span>
            </Row>
          </dl>
        </section>

        {/* Keyed by id so unsaved drafts never leak into another network. */}
        <PolicyCard key={`p:${data.id}`} network={data} onSaved={saved} />
        <KeysCard key={`k:${data.id}`} network={data} onSaved={saved} />
        {data.ipv6 && <Ipv6Card key={`6:${data.id}`} network={data} onSaved={saved} />}
        {props.admin && <DangerZone key={data.id} network={data} onDeleted={() => {
          props.onSelectNetwork('')
          props.onChanged()
        }} />}
      </div>
    </div>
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

async function patch(name: string, body: NetworkUpdate): Promise<NetworkFull> {
  return req<NetworkFull>('PATCH', net(name), body)
}

// ---------------------------------------------------------------- Policy

const POLICIES: { id: Policy; title: string; summary: string; detail: string }[] = [
  {
    id: 'open',
    title: 'Open',
    summary: 'Every regular machine reaches every other.',
    detail: 'A full mesh: new machines can talk to all the others at once. Machines enrolled through an access grant still see only their target.',
  },
  {
    id: 'grants',
    title: 'Grants',
    summary: 'Deny by default.',
    detail: 'Machines reach each other only where an ACL rule or an active access grant connects them. A machine with neither is isolated.',
  },
]

function PolicyChoice(props: { name: string; value: Policy; onChange: (p: Policy) => void; disabled?: boolean; current?: Policy }) {
  return (
    <div className="general-radios" role="radiogroup" aria-label="Access policy">
      {POLICIES.map((p) => (
        <label key={p.id} className={`general-radio${props.value === p.id ? ' on' : ''}`}>
          <input
            type="radio"
            name={props.name}
            value={p.id}
            checked={props.value === p.id}
            disabled={props.disabled}
            onChange={() => props.onChange(p.id)}
          />
          <span className="general-radio-body">
            <span className="general-radio-title">
              {p.title}
              {props.current === p.id && <span className="tint gray">Current</span>}
            </span>
            <span className="general-radio-summary">{p.summary}</span>
            <span className="small muted">{p.detail}</span>
          </span>
        </label>
      ))}
    </div>
  )
}

function PolicyCard({ network, onSaved }: { network: NetworkFull; onSaved: () => void }) {
  // The policy's rules only count in grants: switching takes their permission too.
  const canSwitch = useCan()('policy:write')
  const [draft, setDraft] = useState<Policy | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [ok, setOk] = useState(false)
  const value = draft ?? network.policy
  const dirty = value !== network.policy

  async function save(e: FormEvent) {
    e.preventDefault()
    if (!dirty) return
    const warn =
      value === 'open'
        ? `Every regular machine will reach every other one, whatever the ACL rules and grants say.`
        : `Machines lose every connection not allowed by an ACL rule or an active access grant.`
    if (!(await ask({ title: `Switch ${network.name} to ${value === 'open' ? 'Open' : 'Grants'}?`, body: warn, action: 'Switch', danger: true }))) return
    setBusy(true)
    setError(undefined)
    try {
      await patch(network.name, { policy: value })
      setDraft(null)
      setOk(true)
      setTimeout(() => setOk(false), 2000)
      onSaved()
    } catch (err) {
      setError(explain(err, 'change this network'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="section" aria-labelledby="gen-policy" onSubmit={save}>
      <h2 id="gen-policy">Access policy</h2>
      <p className="small muted general-lead">Decides who can reach whom inside this network. The change reaches every machine at once.</p>
      <PolicyChoice name="gen-policy" value={value} current={network.policy} disabled={busy || !canSwitch} onChange={(p) => setDraft(p === network.policy ? null : p)} />
      {dirty && (
        <p className="general-note">
          {value === 'open'
            ? 'Opening the network ignores ACL rules and grants for regular machines. Use it as a last resort if a bad ACL locked machines out.'
            : 'Before switching, make sure ACL rules or access grants cover the connections you need; everything else stops working.'}
        </p>
      )}
      {canSwitch ? (
        <SaveBar dirty={dirty} busy={busy} ok={ok} error={error} onReset={() => setDraft(null)} />
      ) : (
        <span className="hint">Your role can't change this: it also takes permission to edit the policy.</span>
      )}
    </form>
  )
}

function SaveBar(props: { dirty: boolean; busy: boolean; ok: boolean; error?: string; invalid?: boolean; onReset: () => void }) {
  return (
    <div className="general-savebar">
      <button className="btn primary" disabled={!props.dirty || props.busy || props.invalid}>
        {props.busy ? 'Saving…' : 'Save changes'}
      </button>
      {props.dirty && (
        <button type="button" className="btn" disabled={props.busy} onClick={props.onReset}>
          Discard
        </button>
      )}
      {props.error && <span className="error" role="alert">{props.error}</span>}
      {!props.error && props.ok && <span className="small muted" role="status">Saved.</span>}
      {!props.error && !props.ok && props.dirty && <span className="small muted">Unsaved changes</span>}
    </div>
  )
}

// ---------------------------------------------------------------- Keys

const PRESETS: { v: Duration; label: string }[] = [
  { v: null, label: 'Never' },
  { v: '30d', label: '30 days' },
  { v: '90d', label: '90 days' },
  { v: '180d', label: '180 days' },
  { v: '365d', label: '1 year' },
]

const CUSTOM = '__custom'

type KeyField = 'key_rotation' | 'key_expiry' | 'human_key_expiry'

const KEY_FIELDS: { f: KeyField; title: string; hint: string }[] = [
  {
    f: 'key_rotation',
    title: 'Rotate keys every',
    hint: 'Agents swap their WireGuard key for a new one on this schedule, without dropping connections. Ephemeral machines never rotate on a schedule. Never turns it off.',
  },
  {
    f: 'key_expiry',
    title: 'Machine keys expire after',
    hint: 'For machines added with an auth key. Counted from the last rotation or renewal; an expired machine drops out of every network map until an admin renews it.',
  },
  {
    f: 'human_key_expiry',
    title: "Personal machines' keys expire after",
    hint: 'For machines a person enrolled by signing in. When the key expires, its owner signs in again (or an admin renews it) to reconnect.',
  },
]

function KeysCard({ network, onSaved }: { network: NetworkFull; onSaved: () => void }) {
  const [draft, setDraft] = useState<Partial<Record<KeyField, Duration>>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [ok, setOk] = useState(false)
  // Remounts the fields (and their preset/custom mode) on save and discard.
  const [epoch, setEpoch] = useState(0)

  const value = (f: KeyField): Duration => (f in draft ? (draft[f] as Duration) : network[f])
  const changed = KEY_FIELDS.map((k) => k.f).filter((f) => !same(value(f), network[f]))
  const dirty = changed.length > 0
  const errors = Object.fromEntries(KEY_FIELDS.map((k) => [k.f, durationError(value(k.f))])) as Record<KeyField, string | undefined>
  const invalid = changed.some((f) => errors[f])
  const expiryTurnedOn = (['key_expiry', 'human_key_expiry'] as const).some((f) => changed.includes(f) && !network[f] && value(f))
  // A shorter expiry is recomputed from each machine's last rotation or
  // renewal, so machines older than the new value expire at once.
  const expiryShortened = (['key_expiry', 'human_key_expiry'] as const).some((f) => {
    const before = network[f]
    const after = value(f)?.trim()
    return changed.includes(f) && !errors[f] && !!before && !!after && seconds(after) < seconds(before)
  })

  async function save(e: FormEvent) {
    e.preventDefault()
    if (!dirty || invalid) return
    const body: NetworkUpdate = {}
    for (const f of changed) body[f] = value(f)?.trim() || null
    setBusy(true)
    setError(undefined)
    try {
      await patch(network.name, body)
      setDraft({})
      setEpoch((x) => x + 1)
      setOk(true)
      setTimeout(() => setOk(false), 2000)
      onSaved()
    } catch (err) {
      setError(explain(err, 'change this network'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="section" aria-labelledby="gen-keys" onSubmit={save} noValidate>
      <h2 id="gen-keys">Key expiry</h2>
      <p className="small muted general-lead">
        How long a machine's key lasts before it must be rotated or renewed. Changing an expiry recomputes it for every machine in the network.
      </p>
      {KEY_FIELDS.map((k) => (
        <DurationField
          key={`${k.f}:${network[k.f] ?? ''}:${epoch}`}
          id={`gen-${k.f}`}
          title={k.title}
          hint={k.hint}
          value={value(k.f)}
          saved={network[k.f]}
          error={errors[k.f]}
          disabled={busy}
          onChange={(v) => setDraft((d) => ({ ...d, [k.f]: v }))}
        />
      ))}
      {expiryShortened && (
        <p className="general-note">
          A shorter expiry counts from each machine's last key rotation or renewal: machines whose key is already older than the new value
          expire as soon as you save and drop out of the network until they are renewed.
        </p>
      )}
      {expiryTurnedOn && (
        <p className="general-note">
          Turning expiry on doesn't lock anyone out at once: machines that had no expiry get at least 7 more days.
        </p>
      )}
      <SaveBar dirty={dirty} busy={busy} ok={ok} error={error} invalid={invalid} onReset={() => {
        setDraft({})
        setEpoch((x) => x + 1)
      }} />
    </form>
  )
}

function DurationField(props: {
  id: string
  title: string
  hint: string
  value: Duration
  saved: Duration
  error?: string
  disabled?: boolean
  onChange: (v: Duration) => void
}) {
  const isPreset = (v: Duration) => PRESETS.some((p) => same(p.v, v))
  const [custom, setCustom] = useState(() => !isPreset(props.value))
  const selected = custom ? CUSTOM : (PRESETS.find((p) => same(p.v, props.value))?.v ?? '') || 'never'
  const showErr = custom && props.error && !same(props.value, props.saved)

  return (
    <div className="field general-duration">
      <label htmlFor={props.id}>{props.title}</label>
      <div className="general-inline">
        <Select
          id={props.id}
          value={selected}
          disabled={props.disabled}
          onChange={(v) => {
            if (v === CUSTOM) {
              setCustom(true)
              if (!props.value) props.onChange('')
              return
            }
            setCustom(false)
            props.onChange(v === 'never' ? null : v)
          }}
          options={[...PRESETS.map((p) => ({ value: p.v ?? 'never', label: p.label })), { value: CUSTOM, label: 'Custom…' }]}
        />
        {custom && (
          <input
            className="input general-custom"
            aria-label={`${props.title} (custom duration)`}
            aria-invalid={!!showErr}
            placeholder="e.g. 45d or 12h"
            value={props.value ?? ''}
            disabled={props.disabled}
            onChange={(e) => props.onChange(e.target.value)}
          />
        )}
        {custom && !props.error && props.value && <span className="small muted">{humanize(props.value.trim())}</span>}
      </div>
      {showErr && <span className="error" role="alert">{props.error}</span>}
      <span className="hint small muted">{props.hint}</span>
    </div>
  )
}

// ---------------------------------------------------------------- IPv6

/** 0.8.0: `PATCH {ipv6}`. The network gets a ULA /64 and every machine an IPv6 address next to its IPv4 one. */
function Ipv6Card({ network, onSaved }: { network: NetworkFull; onSaved: () => void }) {
  const on = !!network.ipv6?.enabled
  const [draft, setDraft] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [ok, setOk] = useState(false)
  const value = draft ?? on
  const dirty = value !== on

  async function save(e: FormEvent) {
    e.preventDefault()
    if (!dirty) return
    if (!value && !(await ask({ title: `Turn IPv6 off in ${network.name}?`, body: 'Machines lose their IPv6 mesh addresses and AAAA records; IPv6 routes and exit nodes stop working. The addresses are kept for when you turn it back on.', action: 'Turn off', danger: true }))) return
    setBusy(true)
    setError(undefined)
    try {
      await patch(network.name, { ipv6: value })
      setDraft(null)
      setOk(true)
      setTimeout(() => setOk(false), 2000)
      onSaved()
    } catch (err) {
      setError(explain(err, 'change IPv6 (it needs a server-wide token)'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="section" aria-labelledby="gen-ipv6" onSubmit={save}>
      <h2 id="gen-ipv6">
        IPv6{' '}
        <span className={`tint ${on ? 'green' : 'gray'}`} style={{ marginLeft: 6 }}>
          {on ? 'On' : 'Off'}
        </span>
      </h2>
      <p className="small muted general-lead">
        Gives the network a private IPv6 range and every machine an IPv6 address next to its IPv4 one, with AAAA records. Rules apply to both.
        Only agents with IPv6 support get it.
      </p>
      {on && network.ipv6?.prefix && (
        <dl className="kv">
          <Row k="IPv6 range">
            <span className="mono">{network.ipv6.prefix}</span>
          </Row>
        </dl>
      )}
      <label className="check">
        <input type="checkbox" checked={value} disabled={busy} onChange={(e) => setDraft(e.target.checked === on ? null : e.target.checked)} /> Turn on
        IPv6 inside the mesh
      </label>
      {dirty && value && (
        <p className="general-note">Every machine's network map changes at once. Exit nodes with global IPv6 can then also offer ::/0.</p>
      )}
      <SaveBar dirty={dirty} busy={busy} ok={ok} error={error} onReset={() => setDraft(null)} />
    </form>
  )
}

// ---------------------------------------------------------------- Delete

function DangerZone({ network, onDeleted }: { network: NetworkFull; onDeleted: () => void }) {
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  function close() {
    setOpen(false)
    setTyped('')
    setError(undefined)
  }

  async function remove(e: FormEvent) {
    e.preventDefault()
    if (typed !== network.name) return
    setBusy(true)
    setError(undefined)
    try {
      await req<void>('DELETE', net(network.name))
      close()
      onDeleted()
    } catch (err) {
      setError(explain(err, 'delete networks'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="section">
      <h2>Danger zone</h2>
      <div className="danger-zone">
        <div className="cell-stack" style={{ gap: 2 }}>
          <span style={{ fontWeight: 500, color: 'var(--fg)' }}>Delete network</span>
          <span className="small muted">Removes {network.name} and everything in it: machines, grants, auth keys, ACL and DNS. It can't be undone.</span>
        </div>
        <button className="btn danger" onClick={() => setOpen(true)}>
          Delete network
        </button>
      </div>

      <Modal open={open} onClose={close}>
        <form onSubmit={remove} className="add-machine">
          <h2>Delete {network.name}</h2>
          <p className="lead">
            Every machine in it leaves the mesh and its agent shuts down the interface. Access grants, auth keys, routes, the ACL and DNS records
            are deleted too. This can't be undone.
          </p>
          <div className="field">
            <label htmlFor="gen-delete-confirm">
              Type <span className="mono">{network.name}</span> to confirm
            </label>
            <input
              id="gen-delete-confirm"
              className="input"
              autoComplete="off"
              autoFocus
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
          </div>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button className="btn general-delete" disabled={busy || typed !== network.name}>
              {busy ? 'Deleting…' : 'Delete network'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  )
}

// ---------------------------------------------------------------- Create

/** The step between sign-up and the dashboard: shown instead of it while the server has no network (one per server). */
export function CreateNetwork(props: { onCreated: () => void; onSignOut: () => void }) {
  const [name, setName] = useState('')
  // Open, like the API and the CLI: the first two machines see each other.
  const [policy, setPolicy] = useState<Policy>('open')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [touched, setTouched] = useState(false)

  const n = name.trim()
  const nameError = !n
    ? 'Required.'
    : n === 'tag'
      ? '"tag" is reserved for tag names.'
      : !NAME_RE.test(n)
        ? 'Lowercase letters, digits and hyphens; starts and ends with a letter or digit; up to 63 characters.'
        : undefined

  async function create(e: FormEvent) {
    e.preventDefault()
    setTouched(true)
    if (nameError) return
    setBusy(true)
    setError(undefined)
    try {
      await req<Network>('POST', '/v1/networks', { name: n, policy })
    } catch (err) {
      // 409: another admin created it meanwhile; go on to the dashboard.
      if (!(err instanceof ApiError && err.status === 409)) {
        setError(explain(err, 'create networks'))
        setBusy(false)
        return
      }
    }
    // Stays busy: the dashboard replaces this screen once the network loads.
    props.onCreated()
  }

  return (
    <AuthLayout
      foot={
        <button type="button" className="login-link" onClick={props.onSignOut}>
          Sign out
        </button>
      }
    >
      <form onSubmit={create} noValidate>
        <h1>Create your network</h1>
        <p className="lead">Your machines will join this network. This is the last step before the dashboard.</p>

        <div className="field">
          <label htmlFor="cn-name">Name</label>
          <input
            id="cn-name"
            className="input"
            placeholder="prod"
            autoFocus
            autoComplete="off"
            spellCheck={false}
            value={name}
            aria-invalid={touched && !!nameError}
            aria-describedby="cn-name-hint"
            onChange={(e) => setName(e.target.value.toLowerCase())}
            onBlur={() => n && setTouched(true)}
          />
          {touched && nameError ? (
            <span id="cn-name-hint" className="error" role="alert">
              {nameError}
            </span>
          ) : (
            <span id="cn-name-hint" className="hint">
              Lowercase letters, digits and hyphens.
            </span>
          )}
        </div>

        <div className="field">
          <span className="general-field-label">Access policy</span>
          <PolicyChoice name="cn-policy" value={policy} onChange={setPolicy} disabled={busy} />
          <span className="hint">
            {policy === 'grants'
              ? "With Grants, new machines can't reach each other until a rule in Policy connects them. "
              : ''}
            You can change it later in Settings → General.
          </span>
        </div>

        {error && <span className="error" role="alert">{error}</span>}

        <button className="btn primary" disabled={busy}>
          {busy ? 'Creating…' : 'Create network'}
        </button>
      </form>
    </AuthLayout>
  )
}
