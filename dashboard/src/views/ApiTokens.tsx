import { useState } from 'react'
import { Bot, Check, Copy, KeySquare, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { all, ApiError, auth, req, UNAUTHORIZED, type Network, type User } from '../api'
import { ask, notify } from '../components/dialogs'
import { ICON, CopyButton, CountPill, Empty, Group, ListToolbar, Modal, PageHeader, RowMenu, SearchInput } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { useLoad } from '../hooks'
import { copyText, rel } from '../util'
import type { ViewProps } from './types'
import './ApiTokens.css'
import { Select } from '../components/Select'
import { actor } from './Activity'

// ---- API (api/openapi.yaml: ApiToken, ApiTokenCreate, ApiTokenRotate, Whoami)

interface ApiToken {
  id: string
  /** null = server-wide. */
  network_id: string | null
  description: string
  created_at: string
  expires_at: string | null
  last_used_at?: string | null
  /** The SSO user it was issued to (`relnet login`). */
  user_id?: string | null
  /** `user:<email>` or `token:<id>`; null = unknown, absent on older servers. */
  created_by?: string | null
  rotated_at?: string | null
  /** `agent:<name>`: an agent token, which can only ask for access; absent on older servers. */
  subject?: string | null
}

interface Whoami {
  token_id: string
  network_id: string | null
  user: User | null
}

const tokensApi = {
  list: () => all<ApiToken>('/v1/api-tokens'),
  whoami: () => req<Whoami>('GET', '/v1/whoami'),
  create: (body: { network?: string; description?: string; ttl?: string; subject?: string }) =>
    req<ApiToken & { token: string }>('POST', '/v1/api-tokens', body),
  rotate: (id: string, grace: string) => req<ApiToken & { token: string }>('POST', `/v1/api-tokens/${encodeURIComponent(id)}/rotate`, { grace }),
  revoke: (id: string) => req<void>('DELETE', `/v1/api-tokens/${encodeURIComponent(id)}`),
}

/** Listing users needs a server-wide token; without it "Created by" shows the user id. */
async function usersOrNone(): Promise<User[]> {
  try {
    return await all<User>('/v1/users')
  } catch {
    return []
  }
}

/** Readable message for an API failure, with the field errors of a 422. */
function message(err: unknown): string {
  if (err instanceof ApiError) {
    const fields: { field: string; message: string }[] | undefined = err.body?.errors
    if (fields?.length) return fields.map((f) => `${f.field}: ${f.message}`).join('; ')
    if (err.status === 403) return 'This API token is not allowed to do that (server-wide tokens need a server-wide caller).'
  }
  return err instanceof Error ? err.message : String(err)
}

// ---- Page

const COLS = { gridTemplateColumns: 'minmax(0, 2.2fr) minmax(0, 1fr) minmax(0, 1.4fr) minmax(0, 0.7fr) minmax(0, 0.8fr) 32px' }
type ScopeFilter = 'all' | 'server' | 'network' | 'agent'

const isExpired = (t: ApiToken, now: number) => t.expires_at !== null && Date.parse(t.expires_at) <= now

export function ApiTokens(props: ViewProps) {
  const { network, networks, now, tick } = props
  const tokens = useLoad(() => tokensApi.list(), [tick])
  const me = useLoad(() => tokensApi.whoami(), [])
  const users = useLoad(usersOrNone, [])
  const [query, setQuery] = useState('')
  const [scope, setScope] = useState<ScopeFilter>('all')
  const [createOpen, setCreateOpen] = useState(false)
  const [rotating, setRotating] = useState<ApiToken>()

  const serverScoped = me.data ? me.data.network_id === null : undefined
  const netName = (id: string) => networks.find((n) => n.id === id)?.name ?? id
  const userLabel = (id: string) => users.data?.find((u) => u.id === id)?.email ?? id

  const list = tokens.data ?? []
  function creator(t: ApiToken): string {
    if (!t.created_by) return t.user_id ? userLabel(t.user_id) : ''
    const by = list.find((x) => t.created_by === `token:${x.id}`)
    return by?.description ? `API token ${by.description}` : actor(t.created_by)
  }
  const q = query.trim().toLowerCase()
  const shown = list
    .filter((t) => scope === 'all' || (scope === 'server' ? t.network_id === null : scope === 'agent' ? !!t.subject : t.network_id === network.id))
    .filter(
      (t) =>
        !q ||
        [t.description, t.id, t.subject ?? '', t.network_id ? netName(t.network_id) : 'server-wide', creator(t)].some((x) =>
          x.toLowerCase().includes(q),
        ),
    )
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
  const groups = [
    { label: 'Active', rows: shown.filter((t) => !isExpired(t, now)) },
    { label: 'Expired', rows: shown.filter((t) => isExpired(t, now)) },
  ].filter((g) => g.rows.length)

  async function revoke(t: ApiToken) {
    const mine = t.id === me.data?.token_id
    const name = t.description || t.id
    const warn = mine
      ? 'This browser is signed in with this token: revoking it signs you out of the dashboard right away.'
      : t.subject
        ? `${t.subject} can no longer ask for access. The access it got by asking is revoked too, and its machines leave the network.`
        : 'Scripts and tools using it stop working right away.'
    if (!(await ask({ title: `Revoke ${name}?`, body: warn, action: 'Revoke', danger: true }))) return
    try {
      await tokensApi.revoke(t.id)
      if (mine) {
        window.dispatchEvent(new Event(UNAUTHORIZED))
        return
      }
      tokens.reload()
    } catch (e) {
      // 404: someone else already revoked it; refresh so the row goes away.
      if (e instanceof ApiError && e.status === 404) tokens.reload()
      notify('Could not revoke the token', message(e))
    }
  }

  return (
    <div className="view">
      <PageHeader
        title="API tokens"
        description="Tokens for scripts, the CLI and this dashboard, server-wide or limited to one network, and for agents that may only ask for access. Each secret is shown only once."
      />
      <ListToolbar
        action={
          <button className="btn primary" onClick={() => setCreateOpen(true)}>
            <Plus {...ICON} aria-hidden="true" />
            Create token
          </button>
        }
      >
        <SearchInput label="Search API tokens" placeholder="Search by description, ID or scope" value={query} onChange={setQuery} />
        <Select<ScopeFilter>
          variant="filter"
          label="Scope"
          value={scope}
          onChange={setScope}
          options={[
            { value: 'all', label: 'All scopes' },
            { value: 'server', label: 'Server-wide' },
            { value: 'network', label: `This network (${network.name})` },
            { value: 'agent', label: 'Agents' },
          ]}
        />
      </ListToolbar>
      {serverScoped === false && (
        <p className="small muted apitokens-note">
          This browser uses a token limited to {netName(me.data!.network_id!)}: you only see and create tokens for that network.
        </p>
      )}
      <CountPill n={shown.length} one="token" many="tokens" />
      {tokens.error && tokens.data && <p className="error apitokens-note">Could not refresh the list: {tokens.error}</p>}
      {tokens.error && !tokens.data ? (
        <Empty>
          <span className="error" role="alert">Cannot load API tokens: {tokens.error}</span>
        </Empty>
      ) : tokens.loading && !tokens.data ? (
        <Empty>Loading…</Empty>
      ) : list.length === 0 ? (
        <EmptyState
          scene="tokens"
          title="No API tokens yet"
          action={
            <button className="btn primary" onClick={() => setCreateOpen(true)}>
              <Plus {...ICON} aria-hidden="true" />
              Create token
            </button>
          }
        >
          Use relnet from the CLI, your scripts or CI.
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No API tokens match.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={COLS}>
              <span>Description</span>
              <span>Scope</span>
              <span>Created by</span>
              <span>Last used</span>
              <span>Expires</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((t) => {
                  const mine = t.id === me.data?.token_id
                  const expired = isExpired(t, now)
                  return (
                    <div key={t.id} className="tbl-row" style={COLS}>
                      <span className="apitokens-name">
                        <span className="avatar apitokens-avatar">
                          {t.subject ? <Bot {...ICON} aria-hidden="true" /> : <KeySquare {...ICON} aria-hidden="true" />}
                        </span>
                        <span className="cell-stack">
                          <span className="cell-name">
                            {t.description || t.subject || 'Untitled token'}
                            {mine && <span className="tint green apitokens-this">This browser</span>}
                          </span>
                          <span className="cell-sub">
                            {t.subject && `${t.subject} · `}
                            {t.id}
                            {t.rotated_at && ` · rotated ${rel(t.rotated_at, now)}`}
                          </span>
                        </span>
                      </span>
                      <span className="cell-stack apitokens-scope">
                        {t.network_id === null ? (
                          <span className="tint indigo">Server-wide</span>
                        ) : (
                          <span className="tint gray">{netName(t.network_id)}</span>
                        )}
                        {t.subject && <span className="cell-sub">Can only ask for access</span>}
                      </span>
                      <span className="small soft apitokens-creator" title={creator(t)}>
                        {creator(t) || <span className="muted">Unknown</span>}
                      </span>
                      <span className="small muted">
                        {rel(t.last_used_at, now)}
                      </span>
                      <span className="small muted">
                        {t.expires_at === null ? 'Never' : expired ? `Expired ${rel(t.expires_at, now)}` : rel(t.expires_at, now)}
                      </span>
                      <span className="row end">
                        <RowMenu
                          label={`Actions for ${t.description || t.id}`}
                          actions={[
                            ...(expired ? [] : [{ label: 'Rotate secret', icon: RefreshCw, onSelect: () => setRotating(t) }]),
                            { label: 'Revoke', icon: Trash2, danger: true, onSelect: () => void revoke(t) },
                          ]}
                        />
                      </span>
                    </div>
                  )
                })}
              </div>
            ))}
          </div>
        </div>
      )}
      <CreateToken
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        network={network}
        networks={networks}
        serverScoped={serverScoped}
        callerNetworkId={me.data?.network_id ?? null}
        onCreated={tokens.reload}
      />
      <RotateToken token={rotating} mine={!!rotating && rotating.id === me.data?.token_id} onClose={() => setRotating(undefined)} onRotated={tokens.reload} />
    </div>
  )
}

// ---- Secret shown once

function SecretOnce({ title, token, lead, onDone }: { title: string; token: string; lead: string; onDone: () => void }) {
  const curl = `curl -H "Authorization: Bearer ${token}" ${location.origin}/v1/whoami`
  const [copied, setCopied] = useState(false)
  return (
    <div className="add-machine">
      <h2>{title}</h2>
      <p className="lead">{lead} It is shown only once: copy it now.</p>
      <div className="field">
        <label htmlFor="apitokens-secret">Token</label>
        <output id="apitokens-secret" className="secret mono apitokens-secret">
          {token}
        </output>
        <div>
          <CopyButton text={token} />
        </div>
      </div>
      <div className="field">
        <span className="apitokens-label">Try it</span>
        <button
          type="button"
          className="cmd-box"
          aria-label="Copy example curl command"
          onClick={() => {
            copyText(curl).then(
              () => {
                setCopied(true)
                setTimeout(() => setCopied(false), 1500)
              },
              () => undefined,
            )
          }}
        >
          <code>{curl}</code>
          <span className="cmd-hint">
            {copied ? <Check {...ICON} aria-hidden="true" /> : <Copy {...ICON} aria-hidden="true" />}
            {copied ? 'Copied' : 'Click to copy'}
          </span>
        </button>
      </div>
      <div className="dialog-actions">
        <button className="btn primary" onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  )
}

// ---- Create

const EXPIRY = [
  { value: '1d', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: '90d', label: '90 days' },
  { value: '365d', label: '1 year' },
  { value: '', label: 'Never' },
  { value: 'custom', label: 'Custom…' },
]

function CreateToken(props: {
  open: boolean
  onClose: () => void
  network: Network
  networks: Network[]
  /** Whether this browser's token is server-wide (undefined: not known yet). */
  serverScoped: boolean | undefined
  callerNetworkId: string | null
  onCreated: () => void
}) {
  const canServer = props.serverScoped !== false
  const defaultScope = canServer ? '' : props.callerNetworkId ?? props.network.id
  const [description, setDescription] = useState('')
  const [scope, setScope] = useState<string | undefined>()
  const [expiry, setExpiry] = useState('90d')
  const [custom, setCustom] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [secret, setSecret] = useState<string>()
  const [agent, setAgent] = useState(false)
  const [name, setName] = useState('')
  // An agent token always belongs to one network.
  const chosen = agent ? scope || props.callerNetworkId || props.network.id : scope ?? defaultScope
  const nets = canServer ? props.networks : props.networks.filter((n) => n.id === props.callerNetworkId)

  function close() {
    setDescription('')
    setAgent(false)
    setName('')
    setScope(undefined)
    setExpiry('90d')
    setCustom('')
    setError(undefined)
    setSecret(undefined)
    props.onClose()
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    const ttl = expiry === 'custom' ? custom.trim() : expiry
    if (expiry === 'custom' && !ttl) {
      setError('Enter how long the token is valid, like 12h or 14d.')
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      const res = await tokensApi.create({
        description: description.trim() || undefined,
        network: chosen || undefined,
        ttl: ttl || undefined,
        subject: agent ? `agent:${name.trim()}` : undefined,
      })
      setSecret(res.token)
      props.onCreated()
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  const scopeName = chosen ? props.networks.find((n) => n.id === chosen)?.name ?? chosen : ''
  return (
    <Modal open={props.open} onClose={close}>
      {secret ? (
        <SecretOnce
          title="API token created"
          token={secret}
          lead={agent ? `agent:${name.trim()} can ask for access in ${scopeName} with it, and nothing else.` : chosen ? `This token can manage ${scopeName} only.` : 'This token can manage every network on this server.'}
          onDone={close}
        />
      ) : (
        <form onSubmit={submit} className="add-machine">
          <h2>Create API token</h2>
          <div className="field">
            <label htmlFor="tok-for">Used by</label>
            <Select
              id="tok-for"
              value={agent ? 'agent' : 'admin'}
              onChange={(v) => setAgent(v === 'agent')}
              options={[
                { value: 'admin', label: 'Scripts and people that manage relnet' },
                { value: 'agent', label: 'An agent that may only ask for access' },
              ]}
            />
            {agent && <span className="hint">It cannot see or change anything else. Somebody approves what it asks for, or the policy does.</span>}
          </div>
          {agent && (
            <div className="field">
              <label htmlFor="tok-agent">Agent name</label>
              <input
                id="tok-agent"
                className="input"
                placeholder="deploy-bot"
                required
                maxLength={128}
                pattern="[A-Za-z0-9._@+\-]+"
                title="Letters, digits and . _ @ + -"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <span className="hint">Its requests and grants say agent:{name.trim() || 'deploy-bot'}.</span>
            </div>
          )}
          <div className="field">
            <label htmlFor="tok-desc">Description</label>
            <input
              id="tok-desc"
              className="input"
              placeholder="CI deploys"
              maxLength={200}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          {(!agent || nets.length > 1) && (
          <div className="field">
            <label htmlFor="tok-scope">Scope</label>
            <Select
              id="tok-scope"
              value={chosen}
              onChange={setScope}
              options={[
                ...(canServer && !agent ? [{ value: '', label: 'Server-wide (every network)' }] : []),
                ...nets.map((n) => ({ value: n.id, label: `Only ${n.name}` })),
              ]}
            />
            {!agent && (
              <span className="hint">
                {chosen
                  ? 'Can manage machines, keys, access and settings of this network only.'
                  : 'Full control of the server: every network, users and other tokens.'}
              </span>
            )}
          </div>
          )}
          <div className="field">
            <label htmlFor="tok-exp">Expires after</label>
            <div className="apitokens-expiry">
              <Select id="tok-exp" value={expiry} onChange={setExpiry} options={EXPIRY.map((x) => ({ value: x.value, label: x.label }))} />
              {expiry === 'custom' && (
                <input
                  className="input mono"
                  aria-label="Custom expiry"
                  placeholder="12h, 14d, 1d12h"
                  value={custom}
                  onChange={(e) => setCustom(e.target.value)}
                />
              )}
            </div>
            {expiry === '' && <span className="hint">A token that never expires stays valid until it is revoked.</span>}
          </div>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button className="btn primary" disabled={busy}>
              Create token
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}

// ---- Rotate

const GRACE = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
]

function RotateToken(props: { token: ApiToken | undefined; mine: boolean; onClose: () => void; onRotated: () => void }) {
  const [grace, setGrace] = useState('1h')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [secret, setSecret] = useState<string>()
  const t = props.token

  function close() {
    setGrace('1h')
    setError(undefined)
    setSecret(undefined)
    props.onClose()
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!t) return
    setBusy(true)
    setError(undefined)
    try {
      const res = await tokensApi.rotate(t.id, grace)
      // The dashboard keeps working past the grace period with the new secret.
      if (props.mine) auth.set(res.token)
      setSecret(res.token)
      props.onRotated()
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  const graceLabel = GRACE.find((g) => g.value === grace)?.label ?? grace
  return (
    <Modal open={!!t} onClose={close}>
      {t && secret ? (
        <SecretOnce
          title="Secret rotated"
          token={secret}
          lead={
            props.mine
              ? `This browser now uses the new secret. The old one keeps working for ${graceLabel}.`
              : `The old secret keeps working for ${graceLabel}; update your scripts before then.`
          }
          onDone={close}
        />
      ) : t ? (
        <form onSubmit={submit} className="add-machine">
          <h2>Rotate {t.description || t.id}</h2>
          <p className="lead">
            Creates a new secret for this token. Its scope and expiry stay the same.
            {props.mine && ' This browser uses this token and will switch to the new secret.'}
          </p>
          <div className="field">
            <label htmlFor="tok-grace">Old secret keeps working for</label>
            <Select id="tok-grace" value={grace} onChange={setGrace} options={GRACE.map((g) => ({ value: g.value, label: g.label }))} />
          </div>
          {error && <span className="error" role="alert">{error}</span>}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
            <button className="btn primary" disabled={busy}>
              Rotate secret
            </button>
          </div>
        </form>
      ) : null}
    </Modal>
  )
}
