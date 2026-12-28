import { useCallback, useEffect, useRef, useState } from 'react'
import { Download, Minus } from 'lucide-react'
import { api, type Release } from '../api'
import { cardKey, cardOf } from '../updateCard'
import { errorText } from './dialogs'
import { CloseIcon, CopyButton } from './ui'
import './UpdateCard.css'

const CLOSED_KEY = 'relnet.update.closed'
const SHOW = 'relnet:show-update'
const COMMAND = 'curl -fsSL https://relnet.dev/install | sh'

const CHANGED = 'relnet:release-changed'

/** Opens the card again after closing it (Settings, Server). */
export const showUpdateCard = () => window.dispatchEvent(new Event(SHOW))
/** The search for new versions was turned on or off: ask again now. */
export const releaseChanged = () => window.dispatchEvent(new Event(CHANGED))

/**
 * The card in the corner when this server runs an old version: update, how it
 * goes, and how it ended. Only for admins of the whole server.
 */
export function UpdateCard({ poll, onPending }: { poll: number; /** Whether there is a version to install, also with the card closed. */ onPending: (pending: boolean) => void }) {
  const [release, setRelease] = useState<Release>()
  const [lost, setLost] = useState(false) // no answer: it is restarting
  const [watching, setWatching] = useState(false)
  const [small, setSmall] = useState(false)
  const [closed, setClosed] = useState(() => localStorage.getItem(CLOSED_KEY))
  const [ordering, setOrdering] = useState(false)
  const [error, setError] = useState<string>()
  const seq = useRef(0)

  const take = useCallback((r: Release) => {
    seq.current++ // an older answer still on its way does not count
    setRelease(r)
    setLost(false)
  }, [])
  const load = useCallback(() => {
    const mine = ++seq.current
    return api.release().then(
      (r) => mine === seq.current && take(r),
      () => mine === seq.current && setLost(true),
    )
  }, [take])

  const card = cardOf(release, watching)
  const working = card.kind === 'working'
  useEffect(() => void load(), [load, poll])
  const pending = !!release?.update_available
  useEffect(() => onPending(pending), [onPending, pending])
  useEffect(() => {
    if (!working) return
    setWatching(true)
    const t = setInterval(() => void load(), 1500)
    return () => clearInterval(t)
  }, [working, load])
  useEffect(() => {
    const show = () => {
      localStorage.removeItem(CLOSED_KEY)
      setClosed(null)
      setSmall(false)
      void load()
    }
    const changed = () => void load()
    window.addEventListener(SHOW, show)
    window.addEventListener(CHANGED, changed)
    return () => {
      window.removeEventListener(SHOW, show)
      window.removeEventListener(CHANGED, changed)
    }
  }, [load])

  async function update() {
    setOrdering(true)
    setError(undefined)
    try {
      take(await api.updateServer())
      setWatching(true)
    } catch (e) {
      setError(errorText(e))
      void load()
    } finally {
      setOrdering(false)
    }
  }

  const key = cardKey(card, release?.self_update?.at)
  function close() {
    if (card.kind === 'done') return setWatching(false)
    localStorage.setItem(CLOSED_KEY, key)
    setClosed(key)
  }

  if (card.kind === 'none' || closed === key) return null

  const measured = working && card.step === 'downloading' ? card.percent : undefined
  if (working && small) {
    return (
      <button type="button" className="update-pill" onClick={() => setSmall(false)} aria-label={`Show the update to relnet ${card.version}`}>
        <Download size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
        {measured !== undefined ? `${measured}%` : 'Updating…'}
      </button>
    )
  }

  const title = { available: 'Update available', working: working && card.step === 'installing' ? 'Installing update' : 'Downloading update', done: 'Update installed', failed: 'The update failed' }[card.kind]
  const notes = release?.url && card.kind !== 'failed' && (
    <a className="update-notes" href={release.url} target="_blank" rel="noreferrer">
      Release notes
    </a>
  )
  return (
    <section className="update-card" aria-labelledby="update-title">
      {working ? (
        <button type="button" className="icon-btn update-corner" onClick={() => setSmall(true)} aria-label="Minimize">
          <Minus size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" />
        </button>
      ) : (
        <button type="button" className="icon-btn update-corner" onClick={close} aria-label="Close">
          <CloseIcon />
        </button>
      )}
      <h2 id="update-title" role="status">{title}</h2>

      {card.kind === 'available' && (
        <>
          <p>relnet {card.version} is ready.</p>
          <p className="small muted">
            {card.command
              ? 'Run this on the server. It keeps your data and takes a few seconds.'
              : 'Direct connections between machines keep working. The panel and relayed connections stop for a few seconds.'}
          </p>
          {notes}
          {card.command ? (
            <div className="update-command">
              <code>{COMMAND}</code>
              <CopyButton text={COMMAND} />
            </div>
          ) : (
            <button type="button" className="btn primary" onClick={() => void update()} disabled={ordering}>
              Update
            </button>
          )}
        </>
      )}

      {working && (
        <>
          <p>relnet {card.version} is being {card.step === 'installing' ? 'installed' : 'downloaded'}.</p>
          {notes}
          <div
            className={`update-bar${measured === undefined ? ' busy' : ''}`}
            role="progressbar"
            aria-label="Update progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={measured}
          >
            <span style={measured === undefined ? undefined : { width: `${measured}%` }} />
          </div>
          <p className="small muted">
            {measured !== undefined ? `Downloading… ${measured}%` : card.step === 'starting' ? 'Starting…' : lost ? 'Restarting the server…' : 'Installing…'}
          </p>
        </>
      )}

      {card.kind === 'done' && (
        <>
          <p>This server now runs relnet {card.version}.</p>
          {notes}
          <button type="button" className="btn primary" onClick={() => location.reload()}>
            Reload the panel
          </button>
        </>
      )}

      {card.kind === 'failed' && (
        <>
          <p>This server still runs relnet {release!.current}.</p>
          <p className="small muted update-error">{card.error}</p>
          <button type="button" className="btn primary" onClick={() => void update()} disabled={ordering}>
            Try again
          </button>
        </>
      )}
      {error && <span className="error" role="alert">{error}</span>}
    </section>
  )
}
