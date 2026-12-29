import { useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { api, installCommand } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { ICON, CountPill, Empty, ListToolbar, LoadError, Modal, PageHeader, RowMenu } from '../components/ui'
import { EmptyState } from '../components/EmptyState'
import { Select } from '../components/Select'
import { useLoad } from '../hooks'
import { isOnline, rel } from '../util'
import { AskAccess, AskButton, MyRequests } from './AccessRequests'
import { CommandBox } from './AddMachine'

// What every local account has, whatever its role (/v1/me): its own machines
// and the access grants that name it, or that it asks for.

const MACHINE_COLS = { gridTemplateColumns: 'minmax(0, 1.6fr) minmax(0, 1fr) minmax(0, 1fr) minmax(0, 0.9fr) 32px' }
const ACCESS_COLS = { gridTemplateColumns: '1.4fr 1.4fr 0.8fr 0.9fr' }

export function MyMachines({ tick, now }: { tick: number; now: number }) {
  const me = useLoad(api.me, [tick])
  const machines = useLoad(api.myMachines, [tick])
  const [adding, setAdding] = useState(false)
  const nets = me.data?.networks ?? []
  const netName = (id: string) => nets.find((n) => n.id === id)?.name ?? id

  async function remove(id: string, name: string) {
    if (!(await ask({ title: `Remove ${name}?`, body: 'It leaves the network; adding it again needs a new key.', action: 'Remove', danger: true }))) return
    try {
      await api.removeMyMachine(id)
      machines.reload()
    } catch (e) {
      notify('Could not remove the machine', errorText(e))
    }
  }

  return (
    <div className="view">
      <PageHeader
        title="My machines"
        description={nets.length || !me.data ? `Machines you added to ${nets.map((n) => n.name).join(', ') || 'the network'}.` : 'You are not in a network yet. Ask an admin.'}
      />
      <ListToolbar
        action={
          nets.length > 0 && (
            <button className="btn primary" onClick={() => setAdding(true)}>
              <Plus {...ICON} aria-hidden="true" />
              Add machine
            </button>
          )
        }
      >
        <CountPill n={machines.data?.length ?? 0} one="machine" many="machines" />
      </ListToolbar>
      {machines.error ? (
        <Empty>{machines.error}</Empty>
      ) : !machines.data ? (
        <Empty>Loading…</Empty>
      ) : machines.data.length === 0 ? (
        <EmptyState
          scene="machines"
          title="No machines yet"
          action={
            nets.length > 0 && (
              <button className="btn primary" onClick={() => setAdding(true)}>
                <Plus {...ICON} aria-hidden="true" />
                Add machine
              </button>
            )
          }
        >
          {nets.length > 0 && 'Add one to reach the network from it.'}
        </EmptyState>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 640 }}>
            <div className="tbl-head" style={MACHINE_COLS}>
              <span>Machine</span>
              <span>Address</span>
              <span>Network</span>
              <span>Last seen</span>
              <span />
            </div>
            {machines.data.map((m) => (
              <div key={m.id} className="tbl-row" style={MACHINE_COLS}>
                <span className="cell-stack">
                  <span className="cell-name">{m.name}</span>
                  <span className="cell-sub">{m.fqdn}</span>
                </span>
                <span className="mono small">{m.ip}</span>
                <span className="small">{netName(m.network_id)}</span>
                {isOnline(m, now) ? (
                  <span className="status ok">
                    Online
                  </span>
                ) : (
                  <span className="small muted">{rel(m.last_seen_at, now)}</span>
                )}
                <RowMenu label={`Actions for ${m.name}`} actions={[{ label: 'Remove machine', icon: Trash2, danger: true, onSelect: () => void remove(m.id, m.name) }]} />
              </div>
            ))}
          </div>
        </div>
      )}
      <Modal open={adding} onClose={() => setAdding(false)}>
        <AddMyMachine networks={nets.map((n) => n.name)} onClose={() => setAdding(false)} onCreated={machines.reload} />
      </Modal>
    </div>
  )
}

export function MyAccess({ tick, now }: { tick: number; now: number }) {
  const me = useLoad(api.me, [tick])
  const access = useLoad(api.myAccess, [tick])
  const requests = useLoad(api.myAccessRequests, [tick])
  const [asking, setAsking] = useState(false)
  const nets = me.data?.networks ?? []
  const asked = requests.data ?? []
  const askButton = nets.length > 0 && <AskButton onClick={() => setAsking(true)} />
  function reload() {
    access.reload()
    requests.reload()
  }
  return (
    <div className="view">
      <PageHeader title="My access" description="Active access grants that name you or one of your machines, and the access you asked for." />
      <div className="my-grants">
      <ListToolbar action={askButton}>
        <CountPill n={access.data?.length ?? 0} one="grant" many="grants" />
      </ListToolbar>
      {access.error ? (
        <LoadError error={`Could not load your access: ${access.error}`} onRetry={access.reload} />
      ) : !access.data || (!requests.data && !requests.error) ? (
        <Empty>Loading…</Empty>
      ) : access.data.length === 0 && asked.length > 0 ? (
        <Empty>You have no temporary access right now.</Empty>
      ) : access.data.length === 0 ? (
        <EmptyState scene="access" title="No access yet" action={askButton}>
          Temporary access that someone gives you, or that you ask for, shows up here.
        </EmptyState>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 600 }}>
            <div className="tbl-head" style={ACCESS_COLS}>
              <span>From</span>
              <span>To</span>
              <span>Ports</span>
              <span>Expires</span>
            </div>
            {access.data.map((a) => (
              <div key={a.id} className="tbl-row" style={ACCESS_COLS}>
                <span className="mono small">{a.subject}</span>
                <span className="mono small">{a.target}</span>
                <span className="small">{a.ports.length ? a.ports.join(', ') : 'all'}</span>
                <span className="small soft">{rel(a.expires_at, now)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
      </div>
      {requests.error && <LoadError error={`Could not load your requests: ${requests.error}`} onRetry={requests.reload} />}
      {asked.length > 0 && <MyRequests requests={asked} now={now} onChanged={reload} />}
      <Modal open={asking} onClose={() => setAsking(false)}>
        <AskAccess networks={nets} onClose={() => setAsking(false)} onCreated={reload} />
      </Modal>
    </div>
  )
}

/** A personal, single-use auth key valid one hour: the machine it adds is the person's. */
function AddMyMachine(props: { networks: string[]; onClose: () => void; onCreated: () => void }) {
  const [network, setNetwork] = useState(props.networks[0] ?? '')
  const [key, setKey] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (key) return props.onClose()
    setBusy(true)
    setError(undefined)
    try {
      setKey((await api.createMyAuthKey(network)).key)
      props.onCreated()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const cmd = installCommand()
  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Add machine</h2>
      <p className="lead">
        {key
          ? 'Run this on the machine within the next hour. The key works once and is shown only now.'
          : 'Generate a one-time key, then run the command it gives you on the machine.'}
      </p>
      {props.networks.length > 1 && (
        <div className="field">
          <label htmlFor="my-net">Network</label>
          <Select id="my-net" value={network} disabled={!!key} onChange={setNetwork} options={props.networks.map((n) => ({ value: n, label: n }))} />
        </div>
      )}
      <CommandBox text={cmd} disabled={!key} />
      {key && <span className="hint">It asks for this key:</span>}
      {key && <CommandBox text={key} disabled={false} />}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        {!key && (
          <button type="button" className="btn" onClick={props.onClose}>
            Cancel
          </button>
        )}
        <button className="btn primary" disabled={busy}>
          {key ? 'Done' : busy ? 'Generating…' : 'Generate key'}
        </button>
      </div>
    </form>
  )
}
