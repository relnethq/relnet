import { useEffect, useRef, useState } from 'react'
import { Copy, Check } from 'lucide-react'
import { api, installCommand, type Network, type User } from '../api'
import { ICON, Modal } from '../components/ui'
import { copyText, parseTags } from '../util'
import { installScript, machineNameError, plainHttp, shellQuote } from '../shell'
import { useCan } from '../permissions'
import { DurationInput, ONE_HOUR, ttlOf } from '../components/Duration'

type Kind = 'server' | 'client'

const KINDS: { id: Kind; label: string }[] = [
  { id: 'server', label: 'Linux server' },
  { id: 'client', label: 'Client device' },
]

/**
 * "Add machine": prints the command to run on it. A server joins with an auth
 * key (tags, reusable, ephemeral); a client device is a person's: it joins
 * by signing in when the server has SSO, else with a one-time personal key.
 * A server's key needs auth_keys:write; a personal one, only an account.
 */
export function AddMachine(props: { open: boolean; onClose: () => void; network: Network; user: User | null; onCreated: () => void }) {
  const can = useCan()
  const canServer = can('auth_keys:write')
  const canInvite = can('users:write')
  const [picked, setKind] = useState<Kind>('server')
  const kind = canServer ? picked : 'client'
  const [name, setName] = useState('')
  const [tags, setTags] = useState('')
  const [ttl, setTtl] = useState(ONE_HOUR)
  const [reusable, setReusable] = useState(false)
  const [ephemeral, setEphemeral] = useState(false)
  const [key, setKey] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [sso, setSso] = useState(false)
  useEffect(() => {
    if (!props.open) return
    api.setupStatus().then((s) => setSso(!!s.sso), () => setSso(false))
  }, [props.open])
  // The command appears at the end of a dialog that may scroll: bring it into view.
  const form = useRef<HTMLFormElement>(null)
  useEffect(() => {
    if (key) form.current?.scrollIntoView({ block: 'end' })
  }, [key])
  const server = kind === 'server'
  const login = !server && sso
  // Only local accounts have personal keys; an API token makes a plain one.
  const personal = !!props.user?.role

  function close() {
    setKind('server')
    setName('')
    setTags('')
    setTtl(ONE_HOUR)
    setReusable(false)
    setEphemeral(false)
    setKey(undefined)
    setError(undefined)
    props.onClose()
  }

  async function generate(e: React.FormEvent) {
    e.preventDefault()
    if (login || key) return close()
    if (nameError) return
    setBusy(true)
    setError(undefined)
    const description = name.trim() ? `Add ${name.trim()}` : 'Added from the dashboard'
    try {
      const res = server
        ? await api.createAuthKey(props.network.name, { description, tags: parseTags(tags), ttl: ttlOf(ttl), reusable, ephemeral })
        : personal
          ? await api.createMyAuthKey(props.network.name)
          : await api.createAuthKey(props.network.name, { description, ttl: '1h' })
      setKey(res.key)
      props.onCreated()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const t = parseTags(tags)
  const cmd = login
    ? [
        `${installScript(location.origin, '--agent')} &&`,
        'sudo relnet up',
        `-control ${location.origin}`,
        plainHttp(location.origin) && '-insecure',
        name.trim() && `-name ${shellQuote(name.trim())}`,
        '-login',
        `-network ${shellQuote(props.network.name)}`,
        t.length > 0 && `-tags ${shellQuote(t.join(','))}`,
      ]
        .filter(Boolean)
        .join(' ')
    : installCommand(name)
  const locked = !!key
  const nameError = machineNameError(name)

  return (
    <Modal open={props.open} onClose={close}>
      <form ref={form} onSubmit={generate} className="add-machine">
        <h2>Add machine</h2>

        {canServer && (
          <div className="segmented" role="tablist" aria-label="What to add">
            {KINDS.map((k) => (
              <button key={k.id} type="button" role="tab" aria-selected={kind === k.id} disabled={locked && k.id !== kind} onClick={() => (setKind(k.id), setError(undefined))}>
                {k.label}
              </button>
            ))}
          </div>
        )}

        <p className="lead">
          {login
            ? 'For a Mac or Linux computer someone uses. The command prints a link and a code; whoever signs in confirms the same code and owns the machine.'
            : server
              ? 'For servers and anything without a person behind it. Generate a key to get the command to run on the server.'
              : 'For a Mac or Linux computer someone uses. Generate a one-time key to get the command to run on it.'}
        </p>

        {login && <CommandBox text={cmd} disabled={false} />}

        <div className="field">
          <label htmlFor="am-name">Name</label>
          <input
            id="am-name"
            className="input"
            placeholder="Chosen by the server"
            value={name}
            disabled={locked}
            aria-invalid={!!nameError}
            aria-describedby="am-name-hint"
            onChange={(e) => setName(e.target.value)}
          />
          {nameError ? (
            <span id="am-name-hint" className="error" role="alert">
              {nameError}
            </span>
          ) : (
            <span id="am-name-hint" className="hint">
              Also its DNS name: {name.trim() || 'name'}.{props.network.dns_suffix}
            </span>
          )}
        </div>

        {(server || login) && (
          <div className="field">
            <label htmlFor="am-tags">Tags</label>
            <input id="am-tags" className="input" placeholder="db, prod" value={tags} disabled={locked} onChange={(e) => setTags(e.target.value)} />
            <span className="hint">{server ? 'Every machine added with this key gets them.' : 'Asked for at sign-in; the person must own them.'}</span>
          </div>
        )}

        {server && (
          <>
            <div className="field">
              <label htmlFor="am-ttl">Key expires after</label>
              <DurationInput id="am-ttl" value={ttl} disabled={locked} onChange={setTtl} />
              <span className="hint">Up to 90 days. Machines already added stay after the key expires.</span>
            </div>
            <label className="check">
              <input type="checkbox" checked={reusable} disabled={locked} onChange={(e) => setReusable(e.target.checked)} />
              Reusable: add more than one machine with it
            </label>
            <label className="check">
              <input type="checkbox" checked={ephemeral} disabled={locked} onChange={(e) => setEphemeral(e.target.checked)} />
              Ephemeral: remove the machine when its agent stops
            </label>
          </>
        )}

        {!server && !login && personal && <span className="hint">The machine will be yours.{canInvite && " To add someone else's, invite them in Users: they add their own."}</span>}
        {error && <span className="error" role="alert">{error}</span>}

        {key && (
          <div className="field">
            <span style={{ fontWeight: 600 }}>{server ? 'Run this on the server' : 'Run this on the computer within the next hour'}</span>
            <CommandBox text={cmd} disabled={false} />
            <span className="hint">It installs relnet and asks for this key (shown only once):</span>
            <CommandBox text={key} disabled={false} />
          </div>
        )}

        <div className="dialog-actions">
          {!locked && !login && (
            <button type="button" className="btn" onClick={close}>
              Cancel
            </button>
          )}
          <button className="btn primary" disabled={busy || (!key && !!nameError)}>
            {!login && !key ? (busy ? 'Generating…' : 'Generate key') : 'Done'}
          </button>
        </div>
      </form>
    </Modal>
  )
}

export function CommandBox({ text, disabled }: { text: string; disabled: boolean }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      className="cmd-box"
      disabled={disabled}
      onClick={() => {
        copyText(text).then(
          () => {
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          },
          () => undefined,
        )
      }}
    >
      <code>{text}</code>
      <span className="cmd-hint">
        {copied ? <Check {...ICON} aria-hidden="true" /> : <Copy {...ICON} aria-hidden="true" />}
        {disabled ? 'Generate the key to copy' : copied ? 'Copied' : 'Click to copy'}
      </span>
    </button>
  )
}
