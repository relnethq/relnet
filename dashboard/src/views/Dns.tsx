import { useRef, useState } from 'react'
import { Globe, Pencil, Plus, Split, Trash2 } from 'lucide-react'
import { ApiError, net, request, type Machine, type Network } from '../api'
import { useLoad } from '../hooks'
import { useCan } from '../permissions'
import { ask } from '../components/dialogs'
import { Copyable, Empty, Modal, PageHeader, RowMenu, SearchInput } from '../components/ui'
import type { ViewProps } from './types'
import './Dns.css'
import { Select } from '../components/Select'

// ---- API (GET/PUT /v1/networks/{network}/dns, schema DnsConfig) ----

/** A name under the DNS suffix pointing at a machine: served as a CNAME. */
interface DnsAlias {
  name: string
  /** `node:<machine name>` */
  target: string
}

/** Split DNS (0.8.0): a domain resolved by servers behind a subnet router. */
interface DnsUpstream {
  domain: string
  servers: string[]
}

/** In responses `search` and `tag_names` are always present. In PUT, absent = unchanged. */
interface DnsConfig {
  aliases: DnsAlias[]
  search?: boolean
  tag_names?: boolean
  /** 0.8.0; absent on older servers. PUT replaces the list. */
  upstreams?: DnsUpstream[]
  exit_dns?: boolean
  /** 0.12.0: the network's own domain, and DNS for the whole network. Absent on older servers. */
  domain?: string
  enabled?: boolean
  /** Read-only: the domain before the last change, while it still answers. */
  old_domain?: string | null
  old_domain_until?: string | null
}

/** The API has no ETag on this resource: PUT replaces the alias list, so every write starts from a fresh GET. */
const getDns = async (n: string) => (await request<DnsConfig>('GET', `${net(n)}/dns`)).data
const putDns = async (n: string, body: DnsConfig) => (await request<DnsConfig>('PUT', `${net(n)}/dns`, { body })).data

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const MAX_ALIASES = 256
/** The records get a search box from this many on. */
const SEARCH_FROM = 8
const MAX_UPSTREAMS = 32
const COLS = { gridTemplateColumns: 'minmax(220px, 1.6fr) 90px minmax(200px, 1.4fr) 44px' }
const UP_COLS = { gridTemplateColumns: 'minmax(220px, 1.6fr) minmax(200px, 1.4fr) 44px' }
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const looksIP = (x: string) => IPV4.test(x) || (x.includes(':') && /^[0-9a-f:.]+$/i.test(x))
const ICON14 = { size: 14, strokeWidth: 1.75, absoluteStrokeWidth: true } as const

type Loaded = { ok: true; cfg: DnsConfig } | { ok: false; err: ApiError | Error }

const targetName = (t: string) => t.replace(/^node:/, '')

/** A readable message for any API failure, including the per-field `errors` of 422 validation_failed. */
function describe(e: unknown, network: string): string {
  if (!(e instanceof ApiError)) return e instanceof Error ? e.message : String(e)
  if (e.status === 403) return `This token is not allowed to manage DNS for ${network} (it may be scoped to another network or lack admin rights).`
  if (e.status === 404 && (e.code !== 'not_found' || e.message.startsWith('route ')))
    return "This server doesn't support DNS settings."
  if (e.status === 404 && e.message === 'network not found')
    return `Network ${network} was not found, or this token is scoped to another network.`
  if (e.status === 501) return 'DNS is not supported by this control server.'
  const errs: { field?: string; message: string }[] | undefined = e.body?.errors
  if (Array.isArray(errs) && errs.length) return errs.map((x) => x.message).join('; ')
  return e.message
}

/** Keyed by network so drafts, the open dialog and the loaded config never leak into another network. */
export function Dns(props: ViewProps) {
  return <DnsPage key={props.network.name} {...props} />
}

function DnsPage(props: ViewProps) {
  const { machines, networks, tick } = props
  const can = useCan()
  const canWrite = can('dns:write')
  const seesMachines = can('machines:read')
  const { data, loading, reload } = useLoad<Loaded>(
    () =>
      getDns(props.network.name).then(
        (cfg) => ({ ok: true as const, cfg }),
        (err: ApiError | Error) => ({ ok: false as const, err }),
      ),
    [props.network.name, tick],
  )

  const [query, setQuery] = useState('')
  const [editing, setEditing] = useState<DnsAlias | 'new' | null>(null)
  const [editingUp, setEditingUp] = useState<DnsUpstream | 'new' | null>(null)
  const [renaming, setRenaming] = useState(false)
  const [actionError, setActionError] = useState<string>()
  // The last config that loaded, so a failed live reload shows a banner instead of blanking the page.
  const lastGood = useRef<DnsConfig>(undefined)
  if (data?.ok) lastGood.current = data.cfg
  // After a rename the DNS document is ahead of the network this page was given.
  const suffix = lastGood.current?.domain ?? props.network.dns_suffix
  const network = { ...props.network, dns_suffix: suffix }
  const netDomain = `${network.name}.${suffix}`

  /** Re-read the document, apply the change and write it back whole. */
  async function write(change: (fresh: DnsConfig) => DnsConfig): Promise<DnsConfig> {
    const fresh = await getDns(network.name)
    const out = await putDns(network.name, change(fresh))
    reload()
    return out
  }

  async function removeAlias(a: DnsAlias) {
    if (!(await ask({ title: `Delete ${a.name}.${suffix}?`, body: 'Machines stop resolving this record.', action: 'Delete', danger: true }))) return
    setActionError(undefined)
    try {
      await write((f) => ({ aliases: f.aliases.filter((x) => x.name !== a.name) }))
    } catch (e) {
      setActionError(describe(e, network.name))
    }
  }

  async function removeUpstream(u: DnsUpstream) {
    if (!(await ask({ title: `Stop resolving ${u.domain}?`, body: `It no longer goes through ${u.servers.join(', ')}. Machines go back to their own DNS for it.`, action: 'Stop resolving', danger: true }))) return
    setActionError(undefined)
    try {
      await write((f) => ({ aliases: f.aliases, upstreams: (f.upstreams ?? []).filter((x) => x.domain !== u.domain) }))
    } catch (e) {
      setActionError(describe(e, network.name))
    }
  }

  async function removeAll() {
    if (!(await ask({ title: `Delete every DNS record of ${network.name}?`, body: 'Machine names keep working.', action: 'Delete all', danger: true }))) return
    setActionError(undefined)
    try {
      await write(() => ({ aliases: [] }))
    } catch (e) {
      setActionError(describe(e, network.name))
    }
  }

  async function setMagicDns(on: boolean) {
    if (
      !on &&
      !(await ask({
        title: 'Disable MagicDNS?',
        body: `Names under ${suffix}, your DNS records, split DNS and DNS through exit nodes stop on every machine of ${network.name}. Machines stay connected and reachable by IP address. Your settings here are kept.`,
        action: 'Disable MagicDNS',
        danger: true,
      }))
    )
      return
    setActionError(undefined)
    try {
      await write((f) => ({ aliases: f.aliases, enabled: on }))
    } catch (e) {
      setActionError(describe(e, network.name))
    }
  }

  const header = <PageHeader title="DNS" description={`Manage the names of the machines in ${network.name}.`} />

  if (!data) {
    return (
      <div className="view">
        {header}
        <Empty>{loading ? 'Loading DNS…' : 'No data.'}</Empty>
      </div>
    )
  }
  if (!data.ok && !lastGood.current) {
    return (
      <div className="view">
        {header}
        <Empty>
          <span className="error" role="alert" style={{ fontSize: 13 }}>
            {describe(data.err, network.name)}
          </span>
        </Empty>
      </div>
    )
  }

  const cfg = data.ok ? data.cfg : lastGood.current!
  const reloadError = data.ok ? undefined : describe(data.err, network.name)
  const byName = new Map(machines.map((m) => [m.name, m]))
  const q = query.trim().toLowerCase()
  const shown = cfg.aliases
    .filter((a) => !q || [a.name, `${a.name}.${suffix}`, targetName(a.target)].some((x) => x.toLowerCase().includes(q)))
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name))
  const full = cfg.aliases.length >= MAX_ALIASES

  const off = cfg.enabled === false
  const example = machines[0]?.name

  return (
    <div className="view">
      {header}
      <div className="dns-page">
        {off && (
          <p className="dns-notice" role="status">
            MagicDNS is off in this network: no machine resolves the names on this page. You can still change them.
          </p>
        )}
        {reloadError && (
          <p className="error dns-message" role="alert">
            Could not refresh DNS: {reloadError}
          </p>
        )}
        {actionError && (
          <p className="error dns-message" role="alert">
            {actionError}
          </p>
        )}

        <Section id="dns-domain" title="Network domain" lead="Every machine gets a name under this domain automatically.">
          <div className="dns-value">
            <Copyable text={suffix} label="network domain">
              <span className="mono dns-value-text">{suffix}</span>
            </Copyable>
          </div>
          <p className="dns-lead">
            {seesMachines && example ? (
              <>
                For example, <span className="mono">{example}.{suffix}</span>, or <span className="mono">{example}.{netDomain}</span> with the
                network’s name.
              </>
            ) : (
              <>
                Names look like <span className="mono">&lt;name&gt;.{suffix}</span>, or <span className="mono">&lt;name&gt;.{netDomain}</span> with
                the network’s name.
              </>
            )}{' '}
            A machine only resolves the machines it is allowed to reach.
          </p>
          {cfg.old_domain && cfg.old_domain_until && (
            <p className="dns-lead">
              The previous domain, <span className="mono">{cfg.old_domain}</span>, keeps working until {day(cfg.old_domain_until)}.
            </p>
          )}
          {canWrite && cfg.domain !== undefined && (
            <div>
              <button className="btn" onClick={() => setRenaming(true)}>
                Rename…
              </button>
            </div>
          )}
        </Section>

        <Section
          id="dns-records"
          title="DNS records"
          lead="Give a machine another name."
          action={
            canWrite && (
              <button
                className="btn"
                onClick={() => setEditing('new')}
                disabled={full}
                title={full ? `At most ${MAX_ALIASES} records per network` : undefined}
              >
                <Plus {...ICON14} aria-hidden="true" />
                Add record
              </button>
            )
          }
        >
          {cfg.aliases.length > SEARCH_FROM && (
            <SearchInput label="Search DNS records" placeholder="Search by name or machine" value={query} onChange={setQuery} />
          )}
          {shown.length === 0 ? (
            <p className="dns-empty">{cfg.aliases.length ? 'No records match.' : 'No records yet.'}</p>
          ) : (
            <div className="table-scroll">
              <div style={{ minWidth: 640 }}>
                <div className="tbl-head" style={COLS}>
                  <span>Name</span>
                  <span>Type</span>
                  <span>Points to</span>
                  <span />
                </div>
                {shown.map((a) => {
                  const m = byName.get(targetName(a.target))
                  return (
                    <div key={a.name} className="tbl-row" style={COLS}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        <span className="avatar" style={{ background: 'var(--fill-muted)', color: 'var(--fg-soft)' }}>
                          <Globe {...ICON14} aria-hidden="true" />
                        </span>
                        <span className="cell-stack">
                          <span className="cell-name mono">
                            {a.name}.{suffix}
                          </span>
                          <span className="cell-sub mono">
                            {a.name}.{netDomain}
                          </span>
                        </span>
                      </span>
                      <span>
                        <span className="tint gray" title="Served as a CNAME to the machine's name">
                          CNAME
                        </span>
                      </span>
                      <span style={{ minWidth: 0 }}>
                        {m ? (
                          <button className="dns-target" onClick={() => props.onOpenMachine(m.id)} aria-label={`Open machine ${m.name}`}>
                            <span className="cell-name mono">{m.fqdn}</span>
                            <span className="cell-sub mono">{m.ip}</span>
                          </button>
                        ) : (
                          <span className="cell-stack">
                            <span className="cell-name mono">
                              {targetName(a.target)}.{suffix}
                            </span>
                            {seesMachines && <span className="cell-sub dns-missing">Machine not in this network</span>}
                          </span>
                        )}
                      </span>
                      <span style={{ display: 'flex', justifyContent: 'flex-end' }}>
                        {canWrite && (
                          <RowMenu
                            label={`Actions for ${a.name}.${suffix}`}
                            actions={[
                              { label: 'Edit record', icon: Pencil, onSelect: () => setEditing(a) },
                              { label: 'Delete record', icon: Trash2, onSelect: () => void removeAlias(a), danger: true },
                            ]}
                          />
                        )}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
          {canWrite && cfg.aliases.length > 1 && (
            <div>
              <button className="btn danger" onClick={() => void removeAll()}>
                Delete all {cfg.aliases.length} records…
              </button>
            </div>
          )}
        </Section>

        {cfg.upstreams !== undefined && (
          <SplitDns
            upstreams={cfg.upstreams}
            onAdd={() => setEditingUp('new')}
            onEdit={setEditingUp}
            onRemove={(u) => void removeUpstream(u)}
          />
        )}

        {cfg.search === undefined || cfg.tag_names === undefined ? (
          <Section id="dns-old" title="Search domain and tag names" lead="This server doesn't support these settings." />
        ) : (
          <>
            <FlagSection
              id="dns-search"
              title="Search domain"
              lead={
                <>
                  Lets machines use short names: <span className="mono">{example ?? 'db'}</span> instead of{' '}
                  <span className="mono">
                    {example ?? 'db'}.{suffix}
                  </span>
                  .
                </>
              }
              value={cfg.search}
              network={network.name}
              save={(v) => write((f) => ({ aliases: f.aliases, search: v }))}
            />
            <FlagSection
              id="dns-tags"
              title="Tag names"
              lead={
                <>
                  <span className="mono">&lt;tag&gt;.tag.{suffix}</span> answers with the machines that have that tag, up to 32, in random order.
                </>
              }
              value={cfg.tag_names}
              network={network.name}
              save={(v) => write((f) => ({ aliases: f.aliases, tag_names: v }))}
            >
              {networks.some((n) => n.name === 'tag') && (
                <p className="dns-lead dns-missing">A network named “tag” exists, so machines in it skip tag names.</p>
              )}
              {seesMachines && cfg.tag_names && <TagExample machines={machines} suffix={suffix} />}
            </FlagSection>
            {cfg.exit_dns !== undefined && (
              <FlagSection
                id="dns-exit"
                title="DNS through exit nodes"
                lead="Machines that use an exit node also send it their DNS queries, so the local network does not see them."
                value={cfg.exit_dns}
                network={network.name}
                save={(v) => write((f) => ({ aliases: f.aliases, exit_dns: v }))}
              />
            )}
          </>
        )}

        {cfg.enabled !== undefined && (
          <Section
            id="dns-magic"
            title="MagicDNS"
            lead="Machines resolve the names on this page without any setup. Turning it off gives them back their own DNS."
          >
            {canWrite ? (
              <div>
                <button className={off ? 'btn primary' : 'btn'} onClick={() => void setMagicDns(off)}>
                  {off ? 'Enable MagicDNS' : 'Disable MagicDNS…'}
                </button>
              </div>
            ) : (
              <State on={!off} />
            )}
          </Section>
        )}
      </div>

      {renaming && (
        <RenameDialog
          network={network.name}
          domain={suffix}
          old={cfg.old_domain ?? undefined}
          onClose={() => setRenaming(false)}
          save={(domain) => write((f) => ({ aliases: f.aliases, domain }))}
        />
      )}

      {editingUp && cfg.upstreams && (
        <UpstreamDialog
          key={editingUp === 'new' ? 'new' : editingUp.domain}
          network={network}
          upstreams={cfg.upstreams}
          editing={editingUp === 'new' ? null : editingUp}
          onClose={() => setEditingUp(null)}
          save={(u, prev) =>
            write((f) => {
              const list = f.upstreams ?? []
              if (u.domain !== prev?.domain && list.some((x) => x.domain === u.domain)) throw new Error(`${u.domain} is already listed.`)
              return { aliases: f.aliases, upstreams: [...list.filter((x) => x.domain !== (prev?.domain ?? u.domain)), u] }
            })
          }
        />
      )}

      {editing && (
        <RecordDialog
          key={editing === 'new' ? 'new' : editing.name}
          network={network}
          machines={machines}
          networks={networks}
          aliases={cfg.aliases}
          editing={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          save={(alias, prev) =>
            write((f) => {
              const rest = f.aliases.filter((x) => x.name !== (prev?.name ?? alias.name))
              if (alias.name !== prev?.name && f.aliases.some((x) => x.name === alias.name)) {
                throw new Error(`${alias.name}.${suffix} already exists.`)
              }
              return { aliases: [...rest, alias] }
            })
          }
        />
      )}
    </div>
  )
}

const day = (iso: string) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })

/** One setting of the page: title, one line about it, its control. */
function Section(props: { id: string; title: React.ReactNode; lead: React.ReactNode; action?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <section className="dns-section" aria-labelledby={props.id}>
      <div className="dns-section-head">
        <div>
          <h2 id={props.id}>{props.title}</h2>
          <p className="dns-lead">{props.lead}</p>
        </div>
        {props.action}
      </div>
      {props.children}
    </section>
  )
}

const State = ({ on }: { on: boolean }) => <span className={`dns-state${on ? ' on' : ''}`}>{on ? 'On' : 'Off'}</span>

function TagExample({ machines, suffix }: { machines: Machine[]; suffix: string }) {
  const tag = machines.flatMap((m) => m.tags)[0]
  if (!tag) return <p className="dns-lead">No machine has a tag yet.</p>
  const ips = machines.filter((m) => m.tags.includes(tag)).map((m) => m.ip)
  return (
    <p className="dns-lead">
      Now <span className="mono">{`${tag}.tag.${suffix}`}</span> answers{' '}
      <span className="mono">{ips.slice(0, 3).join(', ') + (ips.length > 3 ? ', …' : '')}</span>.
    </p>
  )
}

function FlagSection(props: {
  id: string
  title: string
  lead: React.ReactNode
  value: boolean
  network: string
  save: (v: boolean) => Promise<unknown>
  children?: React.ReactNode
}) {
  const canWrite = useCan()('dns:write')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function toggle() {
    setBusy(true)
    setError(undefined)
    try {
      await props.save(!props.value)
    } catch (e) {
      setError(describe(e, props.network))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Section id={props.id} title={props.title} lead={props.lead}>
      {props.children}
      <div className="dns-flag">
        <State on={props.value} />
        {canWrite && (
          <button className="btn" disabled={busy} onClick={() => void toggle()} aria-describedby={props.id}>
            {busy ? 'Saving…' : props.value ? 'Turn off' : 'Turn on'}
          </button>
        )}
      </div>
      {error && (
        <span className="error" role="alert">
          {error}
        </span>
      )}
    </Section>
  )
}

function RenameDialog(props: { network: string; domain: string; old?: string; onClose: () => void; save: (domain: string) => Promise<unknown> }) {
  const [value, setValue] = useState(props.domain)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const d = value.trim().toLowerCase().replace(/\.$/, '')
  const invalid = !d ? 'Enter a domain.' : !DOMAIN.test(d) ? 'Use lowercase letters, digits and hyphens, like relnet or net.example.com.' : undefined

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setTouched(true)
    if (invalid) return
    if (d === props.domain) return props.onClose()
    setBusy(true)
    setError(undefined)
    try {
      await props.save(d)
      props.onClose()
    } catch (err) {
      // The server names the field apart: "must not end in a number…".
      setError(describe(err, props.network).replace(/^(must|is) /, 'The domain $1 '))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open onClose={props.onClose}>
      <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }} noValidate>
        <h2>Rename network domain</h2>
        <p className="small muted" style={{ margin: 0 }}>
          Every machine’s name changes to the new domain. <span className="mono">{props.domain}</span> keeps working for 30 days, so you have
          time to update scripts and bookmarks.
          {props.old && props.old !== d && (
            <>
              {' '}
              <span className="mono">{props.old}</span>, the one before it, stops working now.
            </>
          )}
        </p>
        <div className="field">
          <label htmlFor="dns-new-domain">New domain</label>
          <input
            id="dns-new-domain"
            className="input mono"
            autoFocus
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            aria-invalid={touched && !!invalid}
            aria-describedby="dns-new-domain-hint"
          />
          <span id="dns-new-domain-hint" className={touched && invalid ? 'error' : 'small muted'}>
            {touched && invalid ? invalid : 'A word of your own, like relnet, or a name under a domain you own, like net.example.com.'}
          </span>
        </div>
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
            {busy ? 'Renaming…' : 'Rename'}
          </button>
        </div>
      </form>
    </Modal>
  )
}

function RecordDialog(props: {
  network: Network
  machines: Machine[]
  networks: Network[]
  aliases: DnsAlias[]
  editing: DnsAlias | null
  onClose: () => void
  save: (alias: DnsAlias, prev: DnsAlias | null) => Promise<unknown>
}) {
  const { network, machines, aliases, editing } = props
  const suffix = network.dns_suffix
  const [name, setName] = useState(editing?.name ?? '')
  const [target, setTarget] = useState(editing ? targetName(editing.target) : '')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const n = name.trim().toLowerCase()
  const sortedMachines = machines.slice().sort((a, b) => a.name.localeCompare(b.name))
  const seesMachines = useCan()('machines:read')
  const targetKnown = machines.some((m) => m.name === target)

  let nameError: string | undefined
  if (!n) nameError = 'Enter a name.'
  else if (!LABEL.test(n)) nameError = 'Use lowercase letters, digits and hyphens (one DNS label, no dots, up to 63 characters).'
  else if (machines.some((m) => m.name === n)) nameError = `A machine is already called ${n}.`
  else if (aliases.some((a) => a.name === n && a.name !== editing?.name)) nameError = `${n}.${suffix} already exists.`
  // Accepted by the server, but the name shadows another part of the zone.
  let nameWarning: string | undefined
  if (!nameError && n === 'tag') nameWarning = `tag.${suffix} is where tag names live (<tag>.tag.${suffix}); a record here can hide them.`
  else if (!nameError && props.networks.some((x) => x.name === n))
    nameWarning = `${n}.${suffix} is also the domain of the ${n} network; a record here can confuse its machines' lookups.`
  let targetError: string | undefined
  if (!target) targetError = !seesMachines ? 'Enter the name of a machine.' : machines.length ? 'Choose a machine.' : 'This network has no machines yet: add one first.'
  else if (target === n) targetError = 'A record cannot point at itself.'

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setTouched(true)
    if (nameError || targetError) return
    setBusy(true)
    setError(undefined)
    try {
      await props.save({ name: n, target: `node:${target}` }, editing)
      props.onClose()
    } catch (err) {
      setError(describe(err, network.name))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open onClose={props.onClose}>
      <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }} noValidate>
        <h2>{editing ? `Edit ${editing.name}.${suffix}` : 'Add DNS record'}</h2>
        <p className="small muted" style={{ margin: 0 }}>
          A record is another name for a machine. Machines that can reach it resolve the name as a CNAME to the machine’s own name.
        </p>
        <div className="field">
          <label htmlFor="dns-name">Name</label>
          <div className="dns-suffix-input">
            <input
              id="dns-name"
              className="input mono"
              placeholder="pg"
              autoFocus
              autoComplete="off"
              spellCheck={false}
              value={name}
              aria-invalid={touched && !!nameError}
              aria-describedby="dns-name-hint"
              onChange={(e) => setName(e.target.value)}
            />
            <span className="dns-suffix">.{suffix}</span>
          </div>
          <span id="dns-name-hint" className={touched && nameError ? 'error' : 'small muted'}>
            {touched && nameError ? nameError : `Also answers as ${n || '<name>'}.${network.name}.${suffix}.`}
          </span>
          {nameWarning && <span className="small dns-missing">{nameWarning}</span>}
        </div>
        <div className="field">
          <label htmlFor="dns-target">Points to machine</label>
          {seesMachines ? (
            <Select
              id="dns-target"
              value={target}
              invalid={touched && !!targetError}
              onChange={setTarget}
              placeholder="Choose a machine…"
              options={[
                ...(!targetKnown && target ? [{ value: target, label: `${target} (not in this network)` }] : []),
                ...sortedMachines.map((m) => ({ value: m.name, label: `${m.name} · ${m.ip}` })),
              ]}
            />
          ) : (
            <input id="dns-target" className="input mono" placeholder="db" autoComplete="off" spellCheck={false} value={target} aria-invalid={touched && !!targetError} onChange={(e) => setTarget(e.target.value.trim().toLowerCase())} />
          )}
          {(touched || (seesMachines && !machines.length)) && targetError && <span className="error" role="alert">{targetError}</span>}
        </div>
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
            {busy ? 'Saving…' : editing ? 'Save record' : 'Add record'}
          </button>
        </div>
      </form>
    </Modal>
  )
}

function SplitDns(props: { upstreams: DnsUpstream[]; onAdd: () => void; onEdit: (u: DnsUpstream) => void; onRemove: (u: DnsUpstream) => void }) {
  const list = props.upstreams.slice().sort((a, b) => a.domain.localeCompare(b.domain))
  const full = list.length >= MAX_UPSTREAMS
  const canWrite = useCan()('dns:write')
  return (
    <Section
      id="dns-split"
      title="Split DNS"
      lead="Send a domain, like an office one, to DNS servers behind a subnet router. Only machines allowed to reach the server on port 53 use it."
      action={
        canWrite && (
          <button className="btn" onClick={props.onAdd} disabled={full} title={full ? `At most ${MAX_UPSTREAMS} domains` : undefined}>
            <Plus {...ICON14} aria-hidden="true" />
            Add domain
          </button>
        )
      }
    >
      {list.length === 0 ? (
        <p className="dns-empty">No domains yet. Machines resolve every other name with their own DNS.</p>
      ) : (
        <div className="table-scroll">
          <div style={{ minWidth: 560 }}>
            <div className="tbl-head" style={UP_COLS}>
              <span>Domain</span>
              <span>Servers</span>
              <span />
            </div>
            {list.map((u) => (
              <div key={u.domain} className="tbl-row" style={UP_COLS}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <span className="avatar" style={{ background: 'var(--fill-muted)', color: 'var(--fg-soft)' }}>
                    <Split {...ICON14} aria-hidden="true" />
                  </span>
                  <span className="cell-name mono">{u.domain}</span>
                </span>
                <span className="mono small soft">{u.servers.join(', ')}</span>
                <span style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  {canWrite && (
                    <RowMenu
                      label={`Actions for ${u.domain}`}
                      actions={[
                        { label: 'Edit domain', icon: Pencil, onSelect: () => props.onEdit(u) },
                        { label: 'Remove domain', icon: Trash2, onSelect: () => props.onRemove(u), danger: true },
                      ]}
                    />
                  )}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </Section>
  )
}

function UpstreamDialog(props: {
  network: Network
  upstreams: DnsUpstream[]
  editing: DnsUpstream | null
  onClose: () => void
  save: (u: DnsUpstream, prev: DnsUpstream | null) => Promise<unknown>
}) {
  const { network, editing } = props
  const suffix = network.dns_suffix
  const [domain, setDomain] = useState(editing?.domain ?? '')
  const [servers, setServers] = useState(editing?.servers.join(', ') ?? '')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const d = domain.trim().toLowerCase().replace(/\.$/, '')
  const ips = servers.split(/[\s,]+/).filter(Boolean)
  let domainError: string | undefined
  if (!d) domainError = 'Enter a domain.'
  else if (!DOMAIN.test(d)) domainError = 'Use a domain like corp.example.com.'
  else if (d === suffix || d.endsWith(`.${suffix}`) || suffix.endsWith(`.${d}`)) domainError = `Mesh names (${suffix}) are always answered by relnet.`
  else if (props.upstreams.some((u) => u.domain === d && u.domain !== editing?.domain)) domainError = `${d} is already listed.`
  let serversError: string | undefined
  if (!ips.length) serversError = 'Enter at least one server address.'
  else if (ips.length > 4) serversError = 'At most 4 servers.'
  else if (ips.some((x) => !looksIP(x))) serversError = 'Use IP addresses (IPv4 or IPv6), port 53.'

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setTouched(true)
    if (domainError || serversError) return
    setBusy(true)
    setError(undefined)
    try {
      await props.save({ domain: d, servers: ips }, editing)
      props.onClose()
    } catch (err) {
      setError(describe(err, network.name))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open onClose={props.onClose}>
      <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }} noValidate>
        <h2>{editing ? `Edit ${editing.domain}` : 'Add split DNS domain'}</h2>
        <p className="small muted" style={{ margin: 0 }}>
          Names under this domain are resolved by these servers, reached through the subnet router that serves their addresses. The router
          needs a relnet agent with DNS forwarding (0.8 or later).
        </p>
        <div className="field">
          <label htmlFor="up-domain">Domain</label>
          <input
            id="up-domain"
            className="input mono"
            placeholder="corp.example.com"
            autoFocus
            autoComplete="off"
            spellCheck={false}
            value={domain}
            aria-invalid={touched && !!domainError}
            onChange={(e) => setDomain(e.target.value)}
          />
          {touched && domainError && <span className="error" role="alert">{domainError}</span>}
        </div>
        <div className="field">
          <label htmlFor="up-servers">DNS servers</label>
          <input
            id="up-servers"
            className="input mono"
            placeholder="10.0.0.53, 10.0.0.54"
            autoComplete="off"
            spellCheck={false}
            value={servers}
            aria-invalid={touched && !!serversError}
            onChange={(e) => setServers(e.target.value)}
          />
          <span className={touched && serversError ? 'error' : 'small muted'}>
            {touched && serversError ? serversError : 'Up to 4, comma separated. Inside an approved subnet route, never a mesh address.'}
          </span>
        </div>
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
            {busy ? 'Saving…' : editing ? 'Save domain' : 'Add domain'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
