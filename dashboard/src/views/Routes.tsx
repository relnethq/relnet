import { useState } from 'react'
import { Check, CheckCheck, ExternalLink, Undo2, Users } from 'lucide-react'
import { all, ApiError, net, req, type Machine, type Route } from '../api'
import { useLoad } from '../hooks'
import { ask } from '../components/dialogs'
import { CountPill, Empty, Group, ListToolbar, PageHeader, RowMenu, SearchInput } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { useCan } from '../permissions'
import { rel } from '../util'
import type { ViewProps } from './types'
import './Routes.css'
import { Select } from '../components/Select'
import { CommandBox } from './AddMachine'
import { exitUsers, ExitNodeDialog, families, isExitPrefix, loadAcl } from './ExitNode'

// ---- API (M5 subnet routes and exit nodes; api/openapi.yaml "routes") ----

export type { NodeRoutes, Route } from '../api'

export const listRoutes = (n: string) => all<Route>(`${net(n)}/routes`)

/** Replaces the machine's approved prefixes (`[]` revokes all). 422 route_not_advertised. */
export const putMachineRoutes = (n: string, id: string, approved: string[]) =>
  req<Machine>('PUT', `${net(n)}/nodes/${encodeURIComponent(id)}/routes`, { approved })

/** A readable sentence for an error of the routes endpoints. */
export function routesError(e: unknown, what: string): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return `This token cannot ${what}: it is scoped to another network or lacks permission.`
    if (e.status === 501) return "This server doesn't support subnet routes."
    if (e.code === 'route_not_advertised') return `${e.message}. The machine stopped advertising it; reload and try again.`
    if (e.status === 404 && e.message === 'node not found') return 'This machine is no longer in the network. It was removed or expired.'
    if (e.status === 404 && e.message === 'network not found')
      return `Cannot ${what}: the network does not exist, or this API token is scoped to another network.`
    return e.message
  }
  return e instanceof Error ? e.message : String(e)
}

// ---- Page ----

/** One row: a subnet, or a machine as exit node (its 0.0.0.0/0 and ::/0 together). */
interface Item {
  key: string
  exit: boolean
  routes: Route[]
}

function itemsOf(routes: Route[]): Item[] {
  const out = new Map<string, Item>()
  for (const r of routes) {
    const exit = r.exit_node || isExitPrefix(r.prefix)
    const key = `${r.node_id} ${exit ? 'exit' : r.prefix}`
    const it = out.get(key)
    if (it) it.routes.push(r)
    else out.set(key, { key, exit, routes: [r] })
  }
  return [...out.values()]
}

const prefixes = (it: Item) => it.routes.map((r) => r.prefix)
const isPending = (it: Item) => it.routes.some((r) => !r.approved)
const isApproved = (it: Item) => it.routes.some((r) => r.approved)

type Filter = 'all' | 'pending' | 'approved' | 'exit' | 'ingress'

type Loaded = { routes: Route[] } | { notice: string }

const COLS = { gridTemplateColumns: 'minmax(0, 1.1fr) minmax(0, 1.2fr) minmax(140px, 1fr) minmax(0, 1fr) 32px' }

export function Routes(props: ViewProps) {
  const { network, now } = props
  const can = useCan()
  const canWrite = can('routes:write')
  const canPolicy = can('policy:read')
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string>()
  /** The exit node whose dialog is open; approve = also approve it. */
  const [exitDialog, setExitDialog] = useState<{ item: Item; approve: boolean }>()

  const load = useLoad<Loaded>(async () => {
    try {
      return { routes: await listRoutes(network.name) }
    } catch (e) {
      // A server without /routes answers 404 for the path.
      if (e instanceof ApiError && (e.status === 501 || (e.status === 404 && e.message.startsWith('route ')))) {
        return { notice: "This server doesn't list routes." }
      }
      // A network-scoped token sees other networks as missing (404 network not found).
      if (e instanceof ApiError && e.status === 404 && e.message === 'network not found') {
        return { notice: `Cannot read the routes of ${network.name}: the network no longer exists, or this API token is scoped to another network.` }
      }
      if (e instanceof ApiError && e.status === 403) {
        return { notice: `This API token cannot read the routes of ${network.name}: it is scoped to another network. ${e.message}` }
      }
      throw e
    }
  }, [network.name, props.tick])

  const routes = load.data && 'routes' in load.data ? load.data.routes : []
  const items = itemsOf(routes)
  const hasExit = items.some((it) => it.exit)
  // Who may use exit nodes; undefined = not known (no permission, an error).
  const users = useLoad(async () => (hasExit && canPolicy ? exitUsers((await loadAcl(network.name)).document) : undefined), [network.name, props.tick, hasExit, canPolicy])
  const byId = new Map(props.machines.map((m) => [m.id, m]))

  const q = query.trim().toLowerCase()
  const shown = items
    .filter((it) => {
      if (filter === 'pending') return isPending(it)
      if (filter === 'approved') return isApproved(it)
      if (filter === 'exit') return it.exit
      if (filter === 'ingress') return it.routes.some((r) => r.lan_ingress)
      return true
    })
    .filter((it) => !q || [...prefixes(it), it.routes[0].node, it.exit ? 'exit node' : '', byId.get(it.routes[0].node_id)?.ip ?? ''].some((x) => x.toLowerCase().includes(q)))
  const groups = [
    { label: 'Awaiting approval', rows: shown.filter(isPending) },
    { label: 'Approved', rows: shown.filter((it) => !isPending(it)) },
  ].filter((g) => g.rows.length)
  const pending = items.filter(isPending)

  /** Sets one machine's approved prefixes, recomputed from a fresh list so a concurrent change is not lost. */
  async function change(nodeId: string, edit: (approved: Set<string>, advertised: Set<string>) => void) {
    const fresh = await listRoutes(network.name)
    const mine = fresh.filter((r) => r.node_id === nodeId)
    const approved = new Set(mine.filter((r) => r.approved).map((r) => r.prefix))
    edit(approved, new Set(mine.map((r) => r.prefix)))
    await putMachineRoutes(network.name, nodeId, [...approved].sort())
  }

  async function run(fn: () => Promise<void>, what: string) {
    setBusy(true)
    setActionError(undefined)
    try {
      await fn()
    } catch (e) {
      setActionError(routesError(e, what))
    } finally {
      setBusy(false)
      load.reload()
      props.onChanged()
    }
  }

  const approveItem = (it: Item) => change(it.routes[0].node_id, (a, adv) => prefixes(it).forEach((p) => adv.has(p) && a.add(p)))

  async function approve(it: Item) {
    if (it.exit) return setExitDialog({ item: it, approve: true })
    const { prefix, node } = it.routes[0]
    const body = `Machines allowed to reach it will route that subnet through ${node}.`
    if (!(await ask({ title: `Approve ${prefix} on ${node}?`, body, action: 'Approve' }))) return
    void run(() => approveItem(it), 'approve routes')
  }

  async function revoke(it: Item) {
    const { prefix, node, node_id } = it.routes[0]
    const msg = it.exit
      ? 'Machines using it go back to their normal Internet connection.'
      : 'Another approved router takes over if there is one; otherwise the subnet becomes unreachable.'
    if (!(await ask({ title: it.exit ? `Revoke ${node} as an exit node?` : `Revoke ${prefix} on ${node}?`, body: msg, action: 'Revoke', danger: true }))) return
    void run(() => change(node_id, (a) => prefixes(it).forEach((p) => a.delete(p))), 'revoke routes')
  }

  async function approveAll() {
    const nodes = new Set(pending.map((it) => it.routes[0].node_id))
    const exits = pending.filter((it) => it.exit).length
    const title = `Approve ${pending.length} pending ${pending.length === 1 ? 'route' : 'routes'} on ${nodes.size} ${nodes.size === 1 ? 'machine' : 'machines'}?`
    const body = exits ? `This includes ${exits} exit ${exits === 1 ? 'node' : 'nodes'}. Who may use exit nodes does not change.` : undefined
    if (!(await ask({ title, body, action: 'Approve all' }))) return
    void run(async () => {
      const failed: string[] = []
      for (const it of pending) {
        try {
          // Only what the user saw pending and confirmed, if the machine still advertises it.
          await approveItem(it)
        } catch (e) {
          failed.push(`${it.routes[0].node}: ${routesError(e, 'approve routes')}`)
        }
      }
      if (failed.length) throw new Error(`Some routes were not approved. ${failed.join(' · ')}`)
    }, 'approve routes')
  }

  const notice = load.data && 'notice' in load.data ? load.data.notice : undefined

  return (
    <div className="view">
      <PageHeader
        title="Routes"
        description={`Subnets and exit nodes that machines in ${network.name} offer, and which ones are approved.`}
      />
      <ListToolbar
        action={
          canWrite && (
            <button className="btn primary" disabled={busy || pending.length === 0} onClick={approveAll}>
              <CheckCheck size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              Approve all pending
            </button>
          )
        }
      >
        <SearchInput label="Search routes" placeholder="Search by prefix or machine" value={query} onChange={setQuery} />
        <Select<Filter>
          variant="filter"
          label="Route status"
          value={filter}
          onChange={setFilter}
          options={[
            { value: 'all', label: 'All' },
            { value: 'pending', label: 'Awaiting approval' },
            { value: 'approved', label: 'Approved' },
            { value: 'exit', label: 'Exit nodes' },
            ...(routes.some((r) => r.lan_ingress) ? [{ value: 'ingress' as const, label: 'LAN ingress' }] : []),
          ]}
        />
      </ListToolbar>
      <CountPill n={shown.length} one="route" many="routes" />
      {actionError && (
        <div className="error routes-error" role="alert">
          {actionError}
        </div>
      )}

      {load.error && !load.data ? (
        <Empty>
          <span className="error" role="alert">Cannot load routes: {load.error}</span>
        </Empty>
      ) : notice ? (
        <Empty>{notice}</Empty>
      ) : !load.data ? (
        <Empty>Loading…</Empty>
      ) : routes.length === 0 ? (
        <EmptyState title="No routes yet">
          <p>Run one of these on a Linux machine of {network.name}, then approve the route here.</p>
          <div className="routes-empty">
            <div>
              <h3>Exit node</h3>
              <span className="small muted">Others can send their Internet traffic through it.</span>
              <CommandBox text="sudo relnet set -advertise-exit-node" disabled={false} />
            </div>
            <div>
              <h3>Subnet</h3>
              <span className="small muted">Others can reach its local network. Replace 10.0.0.0/24 with yours.</span>
              <CommandBox text="sudo relnet set -advertise-routes 10.0.0.0/24" disabled={false} />
            </div>
          </div>
        </EmptyState>
      ) : groups.length === 0 ? (
        <Empty>No routes match.</Empty>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={COLS}>
              <span>Prefix</span>
              <span>Machine</span>
              <span>Status</span>
              <span>Approved</span>
              <span />
            </div>
            {groups.map((g) => (
              <div key={g.label}>
                <Group label={g.label} count={g.rows.length} />
                {g.rows.map((it) => (
                  <RouteRow
                    key={it.key}
                    it={it}
                    machine={byId.get(it.routes[0].node_id)}
                    now={now}
                    unused={it.exit && users.data?.length === 0}
                    onOpen={() => props.onOpenMachine(it.routes[0].node_id)}
                    onApprove={() => approve(it)}
                    onRevoke={() => revoke(it)}
                    onUsers={() => setExitDialog({ item: it, approve: false })}
                  />
                ))}
              </div>
            ))}
          </div>
        </div>
      )}
      {exitDialog && (
        <ExitNodeDialog
          network={network.name}
          node={exitDialog.item.routes[0].node}
          machines={props.machines}
          approve={
            exitDialog.approve
              ? () =>
                  approveItem(exitDialog.item).catch((e: unknown) => {
                    throw new Error(routesError(e, 'approve routes'))
                  })
              : undefined
          }
          onClose={() => setExitDialog(undefined)}
          onDone={() => {
            setActionError(undefined)
            load.reload()
            users.reload()
            props.onChanged()
          }}
        />
      )}
    </div>
  )
}

function RouteRow(props: {
  it: Item
  machine: Machine | undefined
  now: number
  /** An exit node the policy lets nobody use. */
  unused: boolean
  onOpen: () => void
  onApprove: () => void
  onRevoke: () => void
  onUsers: () => void
}) {
  const { it, now } = props
  const { exit } = it
  const can = useCan()
  const approved = it.routes.filter((r) => r.approved)
  const missing = it.routes.filter((r) => !r.approved)
  // Half approved: the approved half says how it is doing.
  const r = approved[0] ?? it.routes[0]
  const lanIngress = it.routes.some((x) => x.lan_ingress)
  const seesMachine = can('machines:read')
  const actions = [
    ...(!can('routes:write')
      ? []
      : missing.length
        ? [{ label: exit ? 'Approve exit node' : 'Approve route', icon: Check, onSelect: props.onApprove }]
        : []),
    ...(exit && approved.length && can('policy:write') ? [{ label: 'Choose who may use it', icon: Users, onSelect: props.onUsers }] : []),
    ...(seesMachine ? [{ label: 'Open machine', icon: ExternalLink, onSelect: props.onOpen }] : []),
    ...(can('routes:write') && approved.length
      ? [{ label: exit ? 'Revoke exit node' : 'Revoke route', icon: Undo2, danger: true, onSelect: props.onRevoke }]
      : []),
  ]
  return (
    <div className="tbl-row" style={COLS}>
      <span className="cell-stack">
        {exit ? (
          <>
            <span className="cell-name">Exit node</span>
            <span className="cell-sub">Internet, {families(prefixes(it))}</span>
          </>
        ) : (
          <span className="cell-name mono">{r.prefix}</span>
        )}
        {(lanIngress || (!exit && snatLabel(props.machine))) && (
          <span className="tags" style={{ marginTop: 3 }}>
            {lanIngress && (
              <span className="tint indigo" title="Machines on this LAN may open connections to mesh machines, where the ACL allows it">
                LAN ingress
              </span>
            )}
            {!exit && snatLabel(props.machine)}
          </span>
        )}
      </span>
      <span className="cell-stack">
        {seesMachine ? (
          <button className="cell-link cell-name" onClick={props.onOpen}>
            {r.node}
          </button>
        ) : (
          <span className="cell-name">{r.node}</span>
        )}
        <span className="cell-sub">
          {props.machine ? `${props.machine.ip} · ` : ''}
          {r.online ? 'online' : 'offline'}
        </span>
      </span>
      <span className="routes-status">
        {approved.length && missing.length ? (
          <span className="cell-stack">
            <span className="tint amber" style={{ alignSelf: 'flex-start' }}>Partly approved</span>
            <span className="cell-sub">{families(missing.map((x) => x.prefix))} awaits approval</span>
          </span>
        ) : (
          <span className="cell-stack">
            <RouteStatus r={r} exit={exit} />
            {approved.length > 0 && props.unused && <span className="cell-sub">Nobody may use it yet</span>}
          </span>
        )}
      </span>
      <span className="cell-stack">
        {r.approved ? (
          <>
            <span className="small soft" title={r.approved_at ?? undefined}>
              {r.approved_at ? rel(r.approved_at, now) : 'Approved'}
            </span>
            {r.approved_by && <span className="cell-sub">by {approver(r.approved_by)}</span>}
          </>
        ) : (
          <span className="small muted" title={r.advertised_at}>
            Advertised {rel(r.advertised_at, now)}
          </span>
        )}
      </span>
      {actions.length > 0 && <RowMenu label={`Actions for ${exit ? 'exit node' : r.prefix} on ${r.node}`} actions={actions} />}
    </div>
  )
}

/** 0.9.0: a router started with -snat-subnet-routes=false keeps the real source address. */
function snatLabel(m: Machine | undefined) {
  if (m?.routes?.snat !== false) return null
  return (
    <span className="tint green" title="This router keeps the real source address instead of masquerading (-snat-subnet-routes=false)">
      Source IP kept
    </span>
  )
}

function RouteStatus({ r, exit }: { r: Route; exit: boolean }) {
  if (!r.approved) return <span className="tint amber">Awaiting approval</span>
  if (r.primary)
    return (
      <span className="status" style={{ color: 'var(--success-fg)' }} title={exit ? 'Approved and online: offered to clients' : 'Serves this prefix now'}>
        {exit ? 'Approved · serving' : 'Approved · primary'}
      </span>
    )
  if (!r.online)
    return (
      <span className="status" style={{ color: 'var(--fg-muted)' }} title="Approved, but the machine is offline">
        Approved · offline
      </span>
    )
  return (
    <span className="status" style={{ color: 'var(--warning-fg)' }} title="Approved; takes over if the primary router goes away">
      Approved · standby
    </span>
  )
}

/** `token:tok_x` → "API token tok_x", `auto:tag:router` → "auto-approver tag:router". */
function approver(by: string): string {
  if (by.startsWith('auto:')) return `auto-approver ${by.slice(5)}`
  if (by.startsWith('token:')) return `API token ${by.slice(6)}`
  return by
}
