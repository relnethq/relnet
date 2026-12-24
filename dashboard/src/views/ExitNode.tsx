import { useState } from 'react'
import { api, ApiError, net, request, type Machine } from '../api'
import { errorText } from '../components/dialogs'
import { Select } from '../components/Select'
import { Copyable, Modal } from '../components/ui'
import { useLoad } from '../hooks'
import { useCan } from '../permissions'
import type { Acl, AclDocument, AclRule } from './Policy'

/** What an ACL rule names to let its sources use exit nodes (all of them). */
const INTERNET = 'autogroup:internet'
const RULE_ID = 'exit-node-users'

export const isExitPrefix = (p: string) => p === '0.0.0.0/0' || p === '::/0'

/** "IPv4 and IPv6", "IPv4": what these exit prefixes carry. */
export const families = (prefixes: string[]) =>
  ['0.0.0.0/0', '::/0']
    .filter((p) => prefixes.includes(p))
    .map((p) => (p === '::/0' ? 'IPv6' : 'IPv4'))
    .join(' and ')

export const loadAcl = (network: string) => request<Acl>('GET', `${net(network)}/acl`).then((r) => r.data)

/** Who the policy lets use exit nodes: the sources of its autogroup:internet rules. */
export const exitUsers = (doc: AclDocument): string[] => [
  ...new Set((doc.rules ?? []).filter((r) => r.dst.includes(INTERNET)).flatMap((r) => r.src)),
]

/** The document with one more rule (or our rule with more sources); the rest is untouched. */
function withExitUsers(doc: AclDocument, src: string[]): AclDocument {
  const rules = doc.rules ?? []
  const ours = rules.findIndex((r) => r.id?.startsWith(RULE_ID) && r.all_ports && r.dst.length === 1 && r.dst[0] === INTERNET)
  if (ours >= 0) return { ...doc, rules: rules.map((r, i) => (i === ours ? { ...r, src: [...new Set([...r.src, ...src])] } : r)) }
  let id = RULE_ID
  for (let n = 2; rules.some((r) => r.id === id); n++) id = `${RULE_ID}-${n}`
  const rule: AclRule = { id, description: 'Who may send their Internet traffic through exit nodes', src, dst: [INTERNET], all_ports: true }
  return { ...doc, rules: [...rules, rule] }
}

/** Saves the rule on the version just read; if somebody saved meanwhile, once more on theirs. */
async function allowExit(network: string, src: string[]) {
  for (let retry = false; ; retry = true) {
    const acl = await loadAcl(network)
    const has = exitUsers(acl.document)
    const missing = src.filter((s) => !has.includes(s))
    if (missing.length === 0) return
    try {
      await request<Acl>('PUT', `${net(network)}/acl`, { body: withExitUsers(acl.document, missing), headers: { 'If-Match': `"v${acl.version}"` } })
      return
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 412) || retry) throw e
    }
  }
}

function policyError(e: unknown): string {
  if (e instanceof ApiError && e.status === 412) return 'Somebody else is changing the policy. Try again.'
  if (e instanceof ApiError && e.code === 'acl_test_failed')
    return 'The policy was not changed: one of its tests says these machines must not reach the Internet through an exit node. Change that test in Policy first.'
  return `The policy was not changed: ${errorText(e)}`
}

type Who = 'keep' | 'everyone' | 'people' | 'tags' | 'machines'

/**
 * Approves a machine as exit node and, for people who may write the policy,
 * asks who may use it. Without `approve` it only asks who.
 */
export function ExitNodeDialog(props: {
  network: string
  /** The exit node's name. */
  node: string
  machines: Machine[]
  approve?: () => Promise<void>
  onClose: () => void
  onDone: () => void
}) {
  const can = useCan()
  const canPolicy = can('policy:write')
  const canUsers = can('users:read')
  const [choice, setChoice] = useState<Who | ''>('')
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const policy = useLoad(async () => {
    if (!canPolicy) return null
    const [acl, users] = await Promise.all([loadAcl(props.network), canUsers ? api.users().catch(() => []) : []])
    return { doc: acl.document, users: users.map((u) => `user:${u.email}`) }
  }, [props.network])
  const doc = policy.data?.doc
  const already = doc ? exitUsers(doc) : []
  // With somebody allowed already, approving changes nothing else unless asked to.
  const who = choice || (props.approve && already.length ? 'keep' : '')

  const choices: Record<'people' | 'tags' | 'machines', string[]> = {
    people: [...Object.keys(doc?.groups ?? {}), ...(policy.data?.users ?? []), ...props.machines.flatMap((m) => (m.owner?.startsWith('user:') ? [m.owner] : []))],
    tags: [...props.machines.flatMap((m) => m.tags.map((t) => `tag:${t}`)), ...Object.keys(doc?.tag_owners ?? {})],
    machines: props.machines.filter((m) => m.name !== props.node).map((m) => `node:${m.name}`),
  }
  const list = who === 'people' || who === 'tags' || who === 'machines' ? [...new Set(choices[who])].sort() : null
  const src = who === 'everyone' ? ['*'] : [...picked]
  const ready = !canPolicy || (!!doc && (who === 'keep' || who === 'everyone' || (!!list && picked.size > 0)))

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      // The policy first: if it is refused, nothing has changed yet.
      if (canPolicy && who !== 'keep') {
        try {
          await allowExit(props.network, src)
        } catch (err) {
          throw new Error(policyError(err))
        }
      }
      await props.approve?.()
      props.onDone()
      props.onClose()
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  const command = `sudo relnet set -exit-node ${props.node}`
  return (
    <Modal open onClose={props.onClose}>
      <form onSubmit={submit} className="exit-form">
        <h2>{props.approve ? `Approve ${props.node} as an exit node?` : 'Who may use exit nodes?'}</h2>
        <p className="dialog-text">
          {props.approve
            ? `Machines that use it send all their Internet traffic through ${props.node} and show up there with its address.`
            : `They can send all their Internet traffic through ${props.node}.`}
        </p>
        {canPolicy ? (
          <>
            <div className="field">
              <label htmlFor="exit-who">Who may use it</label>
              <Select<Who | ''>
                id="exit-who"
                value={who}
                disabled={busy || !doc}
                placeholder={policy.error ? 'Cannot load the policy' : doc ? 'Choose…' : 'Loading…'}
                onChange={(w) => {
                  setChoice(w)
                  setPicked(new Set())
                }}
                options={[
                  ...(props.approve ? [{ value: 'keep' as const, label: already.length ? 'Only those who already may' : 'Nobody yet' }] : []),
                  { value: 'everyone', label: 'Every machine' },
                  { value: 'people', label: 'Some people' },
                  { value: 'tags', label: 'Machines with a tag' },
                  { value: 'machines', label: 'Some machines' },
                ]}
              />
              {policy.error && <span className="error" role="alert">{policy.error}</span>}
              {already.length > 0 && <span className="hint">Already allowed: {already.map(sourceName).join(', ')}.</span>}
            </div>
            {list && (
              <div className="exit-choices" role="group" aria-label="Who may use it">
                {list.length === 0 && <span className="small muted">{who === 'tags' ? 'No machine has tags.' : who === 'people' ? 'Nobody to choose yet.' : 'There are no other machines.'}</span>}
                {list.map((s) => (
                  <label key={s} className="check">
                    <input
                      type="checkbox"
                      checked={picked.has(s)}
                      disabled={busy}
                      onChange={(e) => {
                        const next = new Set(picked)
                        if (e.target.checked) next.add(s)
                        else next.delete(s)
                        setPicked(next)
                      }}
                    />
                    <span>{who === 'tags' ? s : sourceName(s)}</span>
                  </label>
                ))}
              </div>
            )}
            {who !== '' && (
              <p className="hint exit-note">
                {who === 'keep'
                  ? already.length
                    ? 'The policy stays as it is.'
                    : 'It is approved, but no machine can use it until you choose who.'
                  : `${who === 'people' ? 'This covers their own machines, not tagged ones. ' : ''}Adds a rule to the policy. It covers every exit node of ${props.network}.`}
              </p>
            )}
          </>
        ) : (
          props.approve && <p className="hint exit-note">Only machines the policy lets reach the Internet through exit nodes can use it.</p>
        )}
        {who !== 'keep' && (
          <p className="hint exit-note">
            Then, on the machine that will use it:
            <br />
            <Copyable text={command} label="command">
              <code>{command}</code>
            </Copyable>
          </p>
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
          <button className="btn primary" disabled={busy || !ready}>
            {busy ? 'Saving…' : props.approve ? 'Approve' : 'Save'}
          </button>
        </div>
      </form>
    </Modal>
  )
}

/** A policy source as people read it. */
function sourceName(s: string): string {
  if (s === '*') return 'every machine'
  return s.replace(/^(user|node|group):/, '')
}
