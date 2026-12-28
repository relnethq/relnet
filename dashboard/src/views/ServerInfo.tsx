import { useState } from 'react'
import { ExternalLink, RefreshCw } from 'lucide-react'
import { all, api, ApiError, req, type Release, type RelayStatus, type User } from '../api'
import { Copyable, Empty, PageHeader } from '../components/ui'
import { releaseChanged, showUpdateCard } from '../components/UpdateCard'
import { errorText, notify } from '../components/dialogs'
import { useLoad } from '../hooks'
import { rel } from '../util'
import type { ViewProps } from './types'
import './ApiTokens.css'

// ---- API (api/openapi.yaml: Instance, Health, Whoami)

interface Instance {
  id: string
  /** `-cluster-url`; empty with SQLite. */
  url: string
  version: string
  schema: number
  started_at: string
  seen_at: string
  leader: boolean
  /** 0.8.0: `relay_mesh`…; `[]` for older instances, absent before 0.8.0. */
  capabilities?: string[]
  /** 0.8.0: this instance's relay at its last heartbeat. */
  relay?: { conns: number; links: number }
}

interface Health {
  status: 'ok' | 'db_unavailable'
  db: 'ok' | 'unavailable'
  instance_id: string
  leader: boolean
  version: string
}

interface Whoami {
  token_id: string
  network_id: string | null
  user: User | null
}

/** Turns API failures into sentences a person can act on. */
function explainInstancesError(err: unknown): never {
  if (err instanceof ApiError) {
    if (err.status === 403) throw new Error('Listing control instances needs a server-wide API token; this one is limited to a network.')
    if (err.status === 404 || err.status === 501)
      throw new Error("This server doesn't report its instances.")
  }
  throw err
}

/** Server-wide endpoints: server-wide tokens only. */
function explainServerError(what: string) {
  return (err: unknown): never => {
    if (err instanceof ApiError) {
      if (err.status === 403) throw new Error(`Seeing the ${what} needs a server-wide API token.`)
      if (err.status === 404 || err.status === 501) throw new Error(`This server doesn't report the ${what}.`)
    }
    throw err
  }
}

/**
 * GET /healthz: no authentication and not under /v1. 200 and 503 both carry
 * a Health document; anything else (e.g. the dev server's index.html when
 * /healthz is not proxied) means it cannot be reached from this origin.
 */
async function health(): Promise<Health> {
  let res: Response
  try {
    res = await fetch('/healthz', { headers: { Accept: 'application/json' }, cache: 'no-store' })
  } catch {
    throw new Error('The health check did not answer.')
  }
  const json = (res.headers.get('Content-Type') ?? '').includes('application/json') ? await res.json().catch(() => undefined) : undefined
  if (!json || typeof json.status !== 'string') {
    if (res.status === 404 || res.ok) throw new Error('The health check (/healthz) is not reachable from this address.')
    throw new Error(`The health check answered ${res.status} ${res.statusText}.`)
  }
  return json as Health
}

// ---- Page

const COLS = { gridTemplateColumns: 'minmax(0, 2.4fr) minmax(0, 0.8fr) 56px minmax(0, 0.9fr) minmax(0, 0.8fr) minmax(0, 0.8fr) 72px' }
const LINK_COLS = { gridTemplateColumns: 'minmax(0, 1.2fr) minmax(0, 1.2fr) minmax(0, 0.9fr) 72px minmax(0, 1.5fr)' }
const count = (n: number) => n.toLocaleString()

export function ServerInfo(props: ViewProps) {
  const { now, tick, networks } = props
  const hz = useLoad(health, [tick])
  const inst = useLoad(() => all<Instance>('/v1/server/instances').catch(explainInstancesError), [tick])
  const me = useLoad(() => req<Whoami>('GET', '/v1/whoami'), [])
  const release = useLoad<Release>(() => api.release().catch(explainServerError('release check')), [tick])
  const relay = useLoad<RelayStatus>(() => api.relay().catch(explainServerError('relay status')), [tick])

  function refresh() {
    hz.reload()
    inst.reload()
    release.reload()
    relay.reload()
  }

  const h = hz.data
  const healthy = h?.status === 'ok'
  const instances = (inst.data ?? []).slice().sort((a, b) => Number(b.leader) - Number(a.leader) || a.id.localeCompare(b.id))
  const base = location.origin
  const scopeNet = me.data?.network_id ? networks.find((n) => n.id === me.data!.network_id)?.name ?? me.data.network_id : undefined

  return (
    <div className="view">
      <PageHeader title="Server" description="The control server this dashboard talks to: its health, its instances and the API." />
      <div className="section-stack server-page">
        <ReleaseCard release={release.data} error={release.error} now={now} canUpdate={props.admin && !!me.data && !me.data.network_id} onChanged={() => { release.reload(); releaseChanged() }} />

        <section className="section" aria-labelledby="server-health">
          <div className="server-card-head">
            <h2 id="server-health">Health</h2>
            <button className="btn" onClick={refresh} disabled={hz.loading || inst.loading}>
              <RefreshCw size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Refresh
            </button>
          </div>
          {hz.error && !h ? (
            <p className="small muted" style={{ margin: 0 }}>
              {hz.error} Load balancers query it on the control server directly.
            </p>
          ) : !h ? (
            <p className="small muted" style={{ margin: 0 }}>
              Checking…
            </p>
          ) : (
            <dl className="kv">
              <dt>Status</dt>
              <dd>
                <span className="status" style={{ color: healthy ? 'var(--success-fg)' : 'var(--danger-fg)' }}>
                  {healthy ? 'Healthy' : 'Database unavailable'}
                </span>
              </dd>
              <dt>Database</dt>
              <dd>{h.db === 'ok' ? 'Answering' : 'Not answering'}</dd>
              <dt>Instance</dt>
              <dd className="mono">{h.instance_id}</dd>
              <dt>Role</dt>
              <dd>{h.leader ? <span className="tint indigo">Leader</span> : <span className="tint gray">Follower</span>}</dd>
              <dt>Version</dt>
              <dd className="mono">{h.version}</dd>
            </dl>
          )}
        </section>


        <section className="section" aria-labelledby="server-api">
          <div className="server-card-head">
            <h2 id="server-api">API</h2>
          </div>
          <dl className="kv">
            <dt>Base URL</dt>
            <dd>
              <span className="server-url">
                <Copyable text={base} label="base URL">
                  <span className="code server-url-text">{base}</span>
                </Copyable>
              </span>
            </dd>
            <dt>Reference</dt>
            <dd>
              <a href="/v1/openapi.yaml" target="_blank" rel="noreferrer">
                OpenAPI document (openapi.yaml){' '}
                <ExternalLink size={12} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" style={{ verticalAlign: -1 }} />
              </a>
            </dd>
            <dt>This browser</dt>
            <dd>
              {me.error ? (
                <span className="error" role="alert">{me.error}</span>
              ) : !me.data ? (
                <span className="muted">…</span>
              ) : (
                <>
                  {scopeNet ? <span className="tint gray">{scopeNet} only</span> : <span className="tint indigo">Server-wide</span>}{' '}
                  <span className="muted code">{me.data.token_id}</span>
                  {me.data.user && <span className="muted"> · {me.data.user.email}</span>}
                </>
              )}
            </dd>
          </dl>
          <p className="small muted" style={{ margin: 0 }}>
            Authenticate with <span className="code soft">Authorization: Bearer rlt_…</span>; manage tokens in Settings, API tokens.
          </p>
        </section>

        <section className="section" aria-labelledby="server-instances">
          <div className="server-card-head">
            <h2 id="server-instances">Control instances</h2>
            {inst.data && <span className="small muted">{`${instances.length} ${instances.length === 1 ? 'instance' : 'instances'}`}</span>}
          </div>
          <p className="small muted" style={{ margin: 0 }}>
            Instances sharing the database, seen in the last minute. The leader runs the sweeper and webhooks. With SQLite there is exactly one.
          </p>
          {inst.error && !inst.data ? (
            <Empty>{inst.error}</Empty>
          ) : !inst.data ? (
            <Empty>Loading…</Empty>
          ) : instances.length === 0 ? (
            <Empty>No instance reported in the last minute.</Empty>
          ) : (
            <div className="table-scroll server-tbl">
              <div style={{ minWidth: 640 }}>
                <div className="tbl-head" style={COLS}>
                  <span>Instance</span>
                  <span>Version</span>
                  <span>Schema</span>
                  <span>Relay</span>
                  <span>Started</span>
                  <span>Last seen</span>
                  <span>Role</span>
                </div>
                {instances.map((i) => (
                  <div key={i.id} className="tbl-row" style={COLS}>
                    <span className="cell-stack">
                      <span className="server-inst">
                        <span className="cell-name" title={i.id}>{i.id}</span>
                        {h?.instance_id === i.id && <span className="tint green">This page</span>}
                      </span>
                      <span className="cell-sub">{i.url || 'No cluster URL (single instance)'}</span>
                    </span>
                    <span className="small mono soft" title={i.version}>{i.version}</span>
                    <span className="small mono soft">{i.schema}</span>
                    <span className="cell-stack">
                      {i.relay ? (
                        <>
                          <span className="small soft">{`${i.relay.conns} ${i.relay.conns === 1 ? 'agent' : 'agents'}`}</span>
                          <span className="cell-sub">{`${i.relay.links} ${i.relay.links === 1 ? 'link' : 'links'} up`}</span>
                        </>
                      ) : (
                        <span className="small muted">—</span>
                      )}
                      {i.capabilities && !i.capabilities.includes('relay_mesh') && <span className="cell-sub">No relay mesh</span>}
                    </span>
                    <span className="small" style={{ color: 'var(--fg-muted)' }}>
                      {rel(i.started_at, now)}
                    </span>
                    <span className="small" style={{ color: 'var(--fg-muted)' }}>
                      {rel(i.seen_at, now)}
                    </span>
                    <span>{i.leader ? <span className="tint indigo">Leader</span> : <span className="tint gray">Follower</span>}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        <RelayCard relay={relay.data} error={relay.error} now={now} />
      </div>
    </div>
  )
}

/** GET /v1/server/release: this server's version and the latest relnet release. */
function ReleaseCard({ release: r, error, now, canUpdate, onChanged }: { release: Release | undefined; error: string | undefined; now: number; canUpdate: boolean; onChanged: () => void }) {
  const [saving, setSaving] = useState(false)
  async function search(on: boolean) {
    setSaving(true)
    try {
      await api.setUpdateCheck(on)
      onChanged()
    } catch (e) {
      notify('Could not change it', errorText(e))
    } finally {
      setSaving(false)
    }
  }
  return (
    <section className="section" aria-labelledby="server-release">
      <div className="server-card-head">
        <h2 id="server-release">Updates</h2>
        {r?.update_available &&
          (canUpdate ? (
            <button type="button" className="btn primary" onClick={showUpdateCard}>
              Update…
            </button>
          ) : (
            <span className="tint amber">Update available</span>
          ))}
      </div>
      {error && !r ? (
        <p className="small muted" style={{ margin: 0 }}>
          {error}
        </p>
      ) : !r ? (
        <p className="small muted" style={{ margin: 0 }}>
          Checking…
        </p>
      ) : (
        <>
          <dl className="kv">
            <dt>This server</dt>
            <dd className="mono">{r.current}</dd>
            <dt>Latest release</dt>
            <dd>
              {r.latest ? (
                r.url ? (
                  <a href={r.url} target="_blank" rel="noreferrer" className="mono">
                    {r.latest}{' '}
                    <ExternalLink size={12} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" style={{ verticalAlign: -1 }} />
                  </a>
                ) : (
                  <span className="mono">{r.latest}</span>
                )
              ) : (
                <span className="muted">Unknown</span>
              )}
            </dd>
            <dt>Checked</dt>
            <dd>{r.checked_at ? <span title={r.checked_at}>{rel(r.checked_at, now)}</span> : <span className="muted">Never</span>}</dd>
          </dl>
          {r.error && r.enabled && <p className="small muted" style={{ margin: 0 }}>Last check failed: {r.error}</p>}
          <label className="check">
            <input type="checkbox" checked={r.enabled} disabled={!canUpdate || !r.switchable || saving} onChange={(e) => void search(e.target.checked)} />
            Look for new versions
          </label>
          <p className="small muted" style={{ margin: 0 }}>
            {r.enabled || r.switchable
              ? 'Asks for the latest release once an hour. It sends this server\'s version, nothing about your network.'
              : `It cannot be turned on from here: ${r.error ?? 'not configured'}.`}
          </p>
          {r.enabled && !r.error && !r.update_available && r.latest && (
            <p className="small muted" style={{ margin: 0 }}>
              Up to date. Machines running an older release show “Update” in Machines.
            </p>
          )}
        </>
      )}
    </section>
  )
}

/** GET /v1/server/relay: how agents' packets are relayed, and the links between instances. */
function RelayCard({ relay, error, now }: { relay: RelayStatus | undefined; error: string | undefined; now: number }) {
  const links = (relay?.instances ?? []).flatMap((i) => i.links.map((l) => ({ from: i.id, ...l })))
  return (
    <section className="section" aria-labelledby="server-relay">
      <div className="server-card-head">
        <h2 id="server-relay">Relay</h2>
        {relay && (relay.mode === 'mesh' ? <span className="tint indigo">Mesh</span> : <span className="tint amber">Through the leader</span>)}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {!relay
          ? 'Agents that cannot reach each other directly send their traffic through the control server.'
          : relay.mode === 'mesh'
            ? 'Every instance relays the agents connected to it and forwards packets to the others over links between instances.'
            : 'Only the leader relays; the other instances pass relay traffic to it. This happens while some instance has no relay mesh.'}
      </p>
      {error && !relay ? (
        <Empty>{error}</Empty>
      ) : !relay ? (
        <Empty>Loading…</Empty>
      ) : links.length === 0 ? (
        <Empty>
          {relay.instances.length <= 1
            ? `One instance, no links needed. ${relay.instances[0] ? `${relay.instances[0].conns} ${relay.instances[0].conns === 1 ? 'agent' : 'agents'} connected to the relay.` : ''}`
            : 'No links between instances yet.'}
        </Empty>
      ) : (
        <div className="table-scroll server-tbl">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={LINK_COLS}>
              <span>From</span>
              <span>To</span>
              <span>Status</span>
              <span>RTT</span>
              <span>Packets (sent · received · dropped)</span>
            </div>
            {links.map((l) => (
              <div key={`${l.from} ${l.peer}`} className="tbl-row" style={LINK_COLS}>
                <span className="cell-name small mono" title={l.from}>{l.from}</span>
                <span className="cell-name small mono" title={l.peer}>{l.peer}</span>
                <span className="cell-stack">
                  <span className="status" style={{ color: l.up ? 'var(--success-fg)' : 'var(--danger-fg)' }}>
                    {l.up ? 'Up' : 'Down'}
                  </span>
                  {l.since && <span className="cell-sub">since {rel(l.since, now)}</span>}
                </span>
                <span className="small soft">{l.rtt_ms == null ? '—' : `${l.rtt_ms.toFixed(1)} ms`}</span>
                <span className="small mono soft">
                  {count(l.tx)} · {count(l.rx)} · <span style={{ color: l.drops ? 'var(--warning-fg)' : undefined }}>{count(l.drops)}</span>
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  )
}
