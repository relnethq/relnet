import { useState } from 'react'
import { CircleArrowUp, ExternalLink, Plus, Search, Trash2 } from 'lucide-react'
import { api, type Machine, type Network } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { CountPill, Empty, Group, ListStatus, ListToolbar, PageHeader, RowMenu, type ListLoad } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { isOnline, machineKind, machineUpdate, osInfo, rel, type MachineKind } from '../util'
import { isExitPrefix } from './ExitNode'
import { Autocomplete, Select } from '../components/Select'
import { useCan } from '../permissions'
import { describeSuggestion, searchMachines, suggestQueries } from '../machineSearch'

const COLS = { gridTemplateColumns: 'minmax(0, 1.8fr) minmax(0, 1.4fr) minmax(0, 1.2fr) minmax(0, 0.8fr) 32px' }

const TINT: Record<MachineKind, string | undefined> = { Persistent: undefined, Ephemeral: 'amber', Access: 'indigo' }

type Kind = 'all' | 'update' | MachineKind

export function Machines(props: {
  network: Network
  machines: Machine[]
  load?: ListLoad
  now: number
  /** Text of the search box, kept in the URL: #/machines?q=managedby:ana@example.com */
  query: string
  onQuery: (q: string) => void
  onChanged: () => void
  onAdd: () => void
  onOpen: (id: string) => void
}) {
  const { machines, now, network, query } = props
  const canWrite = useCan()('machines:write')
  const [kind, setKind] = useState<Kind>('all')

  const shown = searchMachines(machines, query, now)
    .filter((m) => kind === 'all' || (kind === 'update' ? !!m.update_available : machineKind(m) === kind))
    .sort((a, b) => a.name.localeCompare(b.name))
  const groups = [
    { label: 'Online', rows: shown.filter((m) => isOnline(m, now)) },
    { label: 'Offline', rows: shown.filter((m) => !isOnline(m, now)) },
  ].filter((g) => g.rows.length)

  const outdated = machines.filter((m) => machineUpdate(m).possible)
  async function update(list: Machine[]) {
    if (list.length > 1 && !(await ask({ title: `Update ${list.length} machines?`, body: 'Each one restarts relnet, so its connections stop for a few seconds. One that does not come back returns to its previous version.', action: 'Update' }))) return
    const failed: string[] = []
    for (const m of list) {
      try {
        await api.updateAgent(network.name, m.id)
      } catch (e) {
        failed.push(`${m.name}: ${errorText(e)}`)
      }
    }
    props.onChanged()
    if (failed.length) notify('Some machines could not be updated', failed.join('. '))
  }

  async function remove(m: Machine) {
    if (!(await ask({ title: `Remove ${m.name} from ${network.name}?`, body: 'Its agent will shut down its interface.', action: 'Remove', danger: true }))) return
    try {
      await api.removeMachine(network.name, m.id)
      props.onChanged()
    } catch (e) {
      notify('Could not remove the machine', errorText(e))
    }
  }

  return (
    <div className="split">
      <section>
        <PageHeader
          title="Machines"
          description={`${canWrite ? 'Manage the machines' : 'The machines'} connected to ${network.name}.`}
        />
        <ListToolbar
          action={
            <>
              {canWrite && outdated.length > 0 && (
                <button className="btn" onClick={() => void update(outdated)}>
                  <CircleArrowUp size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                  Update {outdated.length === 1 ? outdated[0].name : `${outdated.length} machines`}
                </button>
              )}
              <button className="btn primary" onClick={props.onAdd}>
                <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Add machine
              </button>
            </>
          }
        >
            <div className="search wide">
              <Search size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
              <Autocomplete
                type="search"
                label="Search machines"
                placeholder="Search, or filter: managedby: tag: is:online"
                value={query}
                onChange={props.onQuery}
                options={suggestQueries(machines, query, now)}
                renderOption={(o) => {
                  const { text, hint } = describeSuggestion(o)
                  return (
                    <>
                      <span className="select-option-label">{text}</span>
                      {hint && <span className="small muted">{hint}</span>}
                    </>
                  )
                }}
              />
            </div>
            <Select<Kind>
              variant="filter"
              label="Machine type"
              value={kind}
              onChange={setKind}
              options={[
                { value: 'all', label: 'All' },
                { value: 'Persistent', label: 'Persistent' },
                { value: 'Ephemeral', label: 'Ephemeral' },
                { value: 'Access', label: 'Access' },
                ...(machines.some((m) => m.update_available) ? [{ value: 'update' as const, label: 'Update available' }] : []),
              ]}
            />
        </ListToolbar>
        <CountPill n={shown.length} one="machine" many="machines" />

        <ListStatus load={props.load} what="machines" />
        {props.load?.pending ? null : machines.length === 0 ? (
          <EmptyState
            scene="machines"
            title="No machines yet"
            action={
              <button className="btn primary" onClick={props.onAdd}>
                <Plus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
                Add machine
              </button>
            }
          >
            Add the first one to start {network.name}.
          </EmptyState>
        ) : (
          <div className="table-scroll">
            <div style={{ minWidth: 640 }}>
              <div className="tbl-head" style={COLS}>
                <span>Machine</span>
                <span>Address</span>
                <span>Version</span>
                <span>Last seen</span>
                <span />
              </div>
              {groups.map((g) => (
                <div key={g.label}>
                  <Group label={g.label} count={g.rows.length} />
                  {g.rows.map((m) => {
                    const tint = TINT[machineKind(m)]
                    const open = () => props.onOpen(m.id)
                    const badges = statusBadges(m)
                    return (
                      <div key={m.id} className="tbl-row clickable machines-row" style={COLS} onClick={open}>
                        <span className="cell-stack" style={{ gap: 5, padding: '12px 0' }}>
                          <button className="cell-link cell-name" onClick={(e) => (e.stopPropagation(), open())}>
                            {m.name}
                          </button>
                          {m.owner && <span className="small muted">{m.owner.replace(/^user:/, '')}</span>}
                          {(tint || m.tags.length > 0 || badges.length > 0) && (
                            <span className="tags">
                              {tint && <span className={`tint ${tint}`}>{machineKind(m)}</span>}
                              {badges}
                              {m.tags.map((t) => (
                                <span key={t} className="tag">
                                  tag:{t}
                                </span>
                              ))}
                            </span>
                          )}
                        </span>
                        <span className="cell-stack" style={{ minWidth: 0 }}>
                          <span className="mono small soft">{m.ip}</span>
                          {m.ip6 && (
                            <span className="mono small muted" title={m.ip6} style={{ overflowWrap: 'anywhere' }}>
                              {m.ip6}
                            </span>
                          )}
                        </span>
                        <span className="version-cell">
                          {m.agent_version || m.os ? (
                            <>
                              <span className="small" style={{ color: 'var(--fg)' }}>
                                {m.agent_version ?? '—'}
                                {machineUpdate(m).label && (
                                  <span className={`tint ${machineUpdate(m).busy ? 'indigo' : m.update?.state === 'failed' ? 'red' : 'amber'}`} style={{ marginLeft: 6 }} title={machineUpdate(m).why}>
                                    {machineUpdate(m).label}
                                  </span>
                                )}
                              </span>
                              <span className="small muted">{osInfo(m.os)?.name ?? ''}</span>
                            </>
                          ) : (
                            <span className="small muted">Not reported</span>
                          )}
                        </span>
                        <span>
                          {isOnline(m, now) ? (
                            <span className="status" style={{ color: 'var(--success-fg)' }}>
                              Online
                            </span>
                          ) : (
                            <span className="small muted">{rel(m.last_seen_at, now)}</span>
                          )}
                        </span>
                        <RowMenu
                          label={`Actions for ${m.name}`}
                          actions={[
                            { label: 'Open machine', icon: ExternalLink, onSelect: open },
                            ...(canWrite && machineUpdate(m).possible ? [{ label: 'Update relnet', icon: CircleArrowUp, onSelect: () => void update([m]) }] : []),
                            ...(canWrite ? [{ label: 'Remove machine', icon: Trash2, danger: true, onSelect: () => void remove(m) }] : []),
                          ]}
                        />
                      </div>
                    )
                  })}
                </div>
              ))}
              {groups.length === 0 && <Empty>No machines match.</Empty>}
            </div>
          </div>
        )}
      </section>
    </div>
  )
}

/** Like Tailscale's row badges: key expiry, exit node, subnet routes. */
function statusBadges(m: Machine) {
  const out = []
  if (m.key_status === 'expired') out.push(<span key="expired" className="tint red">Expired</span>)
  const advertised = m.routes?.advertised ?? []
  const approved = new Set(m.routes?.approved ?? [])
  if ([...approved].some(isExitPrefix)) out.push(<span key="exit" className="tint indigo">Exit node</span>)
  if ([...approved].some((p) => !isExitPrefix(p))) out.push(<span key="subnets" className="tint gray">Subnets</span>)
  if (advertised.some((p) => !approved.has(p))) out.push(<span key="pending" className="tint amber">Routes pending</span>)
  return out
}
