import type { Machine, Network, RelnetEvent } from '../api'

/**
 * What App hands every page. Pages load their own data with useLoad and
 * reload it when `tick` changes (a new event arrived for this network).
 */
export interface ViewProps {
  network: Network
  networks: Network[]
  /** For what only admins may do (delete the network, change webhooks); the rest goes by permission (useCan). */
  admin: boolean
  machines: Machine[]
  events: RelnetEvent[]
  now: number
  tick: number
  /** Reload the shared lists (networks, machines, access, keys, users). */
  onChanged: () => void
  onOpenMachine: (id: string) => void
  /** Switch the selected network (after creating one, or deleting this one: pass ''). */
  onSelectNetwork: (name: string) => void
}
