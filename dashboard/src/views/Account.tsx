import { Circle, CircleCheck, Eye, EyeOff, KeyRound } from 'lucide-react'
import { useState } from 'react'
import { api, type MySession, type User } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { Empty, Modal, PageHeader } from '../components/ui'
import { useLoad } from '../hooks'
import { dateOf, dateTimeOf, rel } from '../util'
import { message } from './Auth'
import { Method, TwoFactor } from './TwoFactor'
import './Account.css'

/** The signed-in person's own account: who they are, how they sign in and their sessions. */
export function Account({ user, now, onSignOut, onChanged }: { user: User; now: number; onSignOut: () => void; onChanged: () => void }) {
  return (
    <div className="view">
      <PageHeader title="Account" description="Your details, how you sign in, and where you are signed in." />
      <div className="section-stack">
        <section className="section" aria-labelledby="acc-profile">
          <h2 id="acc-profile">Profile</h2>
          <dl className="kv">
            {user.name && (
              <>
                <dt>Name</dt>
                <dd>{user.name}</dd>
              </>
            )}
            <dt>Email</dt>
            <dd>{user.email}</dd>
            <dt>Role</dt>
            <dd>{user.role_name || user.role}</dd>
            <dt>Joined</dt>
            <dd>{dateOf(user.created_at)}</dd>
          </dl>
        </section>
        <SignInMethods user={user} onSignOut={onSignOut} onChanged={onChanged} />
        <Sessions now={now} />
      </div>
    </div>
  )
}

/** "Chrome on macOS" from a User-Agent; undefined when it is not a known browser. */
function device(ua: string | null): string | undefined {
  if (!ua) return undefined
  // Order matters: Edge and Opera also say Chrome, and Chrome says Safari.
  const browser = ([['Edg', 'Edge'], ['OPR/', 'Opera'], ['Firefox/', 'Firefox'], ['FxiOS', 'Firefox'], ['CriOS', 'Chrome'], ['Chrome/', 'Chrome'], ['Safari/', 'Safari']] as const).find(([k]) => ua.includes(k))?.[1]
  const os = ([['iPhone', 'iPhone'], ['iPad', 'iPad'], ['Android', 'Android'], ['Windows', 'Windows'], ['Mac OS X', 'macOS'], ['CrOS', 'ChromeOS'], ['Linux', 'Linux']] as const).find(([k]) => ua.includes(k))?.[1]
  return browser && os ? `${browser} on ${os}` : browser ?? os
}

function Sessions({ now }: { now: number }) {
  const sessions = useLoad(api.mySessions, [])
  const others = (sessions.data ?? []).filter((s) => !s.current)
  // This one first: it is the one they recognise.
  const rows = [...(sessions.data ?? []).filter((s) => s.current), ...others]

  async function end(title: string, body: string, run: () => Promise<void>) {
    if (!(await ask({ title, body, action: 'Sign out', danger: true }))) return
    try {
      await run()
    } catch (e) {
      notify('Could not end the session', errorText(e))
    }
    sessions.reload()
  }
  const name = (s: MySession) => device(s.user_agent) ?? 'Unknown device'

  return (
    <section className="section" aria-labelledby="acc-sessions">
      <div className="account-head">
        <h2 id="acc-sessions">Sessions</h2>
        {others.length > 0 && (
          <button className="btn" onClick={() => void end('Sign out everywhere else?', 'Every session but this one ends.', api.endOtherSessions)}>
            Sign out other sessions
          </button>
        )}
      </div>
      {sessions.error ? (
        <Empty>{sessions.error}</Empty>
      ) : !sessions.data ? (
        <Empty>Loading…</Empty>
      ) : (
        <ul className="account-sessions">
          {rows.map((s) => (
            <li key={s.id}>
              <span className="cell-stack">
                <span className="cell-name" title={s.user_agent ?? undefined}>
                  {name(s)} {s.current && <span className="tint green">This session</span>}
                </span>
                <span className="small muted" title={`Opened ${dateTimeOf(s.created_at)}`}>
                  {[s.ip, `opened ${rel(s.created_at, now)}`, s.last_used_at && !s.current && `last used ${rel(s.last_used_at, now)}`].filter(Boolean).join(' · ')}
                </span>
              </span>
              {!s.current && (
                <button className="btn" aria-label={`Sign out ${name(s)}`} onClick={() => void end(`Sign out ${name(s)}?`, 'That device has to sign in again.', () => api.endSession(s.id))}>
                  Sign out
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

/** How the person signs in: one row per method, each with its own dialog. */
function SignInMethods({ user, onSignOut, onChanged }: { user: User; onSignOut: () => void; onChanged: () => void }) {
  const [open, setOpen] = useState(false)
  return (
    <section className="section" aria-labelledby="acc-signin">
      <h2 id="acc-signin">Sign-in methods</h2>
      <div className="methods">
        <Method icon={KeyRound} name="Password" detail={`Sign in with ${user.email} and a password.`}>
          <button className="btn" onClick={() => setOpen(true)}>
            Change password
          </button>
        </Method>
        <TwoFactor on={!!user.totp_enabled} onChanged={onChanged} />
      </div>
      <Modal open={open} onClose={() => setOpen(false)}>
        {open && <ChangePassword email={user.email} onClose={() => setOpen(false)} onSignOut={onSignOut} />}
      </Modal>
    </section>
  )
}

const MIN_PASSWORD = 10

function ChangePassword({ email, onClose, onSignOut }: { email: string; onClose: () => void; onSignOut: () => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const long = next.length >= MIN_PASSWORD
  const Mark = long ? CircleCheck : Circle

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      await api.changePassword(current, next)
      onSignOut()
      notify('Password changed', 'Sign in with the new one.')
    } catch (err) {
      setError(message(err))
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Change password</h2>
      <p className="lead">You will be signed out everywhere, here too, and sign in with the new one.</p>
      {/* For password managers: which account this is. */}
      <input type="email" autoComplete="username" value={email} readOnly hidden />
      <div className="field">
        <label htmlFor="acc-current">Current password</label>
        <PasswordInput id="acc-current" autoComplete="current-password" autoFocus value={current} onChange={setCurrent} />
      </div>
      <div className="field">
        <label htmlFor="acc-new">New password</label>
        <PasswordInput id="acc-new" autoComplete="new-password" describedBy="acc-rule" value={next} onChange={setNext} />
        <span id="acc-rule" className={`hint password-rule${long ? ' met' : ''}`}>
          <Mark size={14} strokeWidth={1.75} aria-hidden="true" />
          At least {MIN_PASSWORD} characters
        </span>
      </div>
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy || !current || !long}>
          {busy ? 'Changing…' : 'Change password'}
        </button>
      </div>
    </form>
  )
}

/** A password with a button to see it: what lets the form ask for the new one only once. */
function PasswordInput(props: {
  id: string
  autoComplete: 'current-password' | 'new-password'
  autoFocus?: boolean
  describedBy?: string
  value: string
  onChange: (v: string) => void
}) {
  const [shown, setShown] = useState(false)
  const Icon = shown ? EyeOff : Eye
  return (
    <div className="password-input">
      <input
        id={props.id}
        className="input"
        type={shown ? 'text' : 'password'}
        autoComplete={props.autoComplete}
        autoCapitalize="none"
        spellCheck={false}
        autoFocus={props.autoFocus}
        aria-describedby={props.describedBy}
        required
        maxLength={256}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
      />
      <button type="button" className="icon-btn" aria-label={shown ? 'Hide password' : 'Show password'} aria-controls={props.id} onClick={() => setShown(!shown)}>
        <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
      </button>
    </div>
  )
}
