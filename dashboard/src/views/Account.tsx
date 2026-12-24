import { useState } from 'react'
import { api, type MySession, type User } from '../api'
import { ask, errorText, notify } from '../components/dialogs'
import { Empty, PageHeader } from '../components/ui'
import { useLoad } from '../hooks'
import { dateOf, dateTimeOf, rel } from '../util'
import { message } from './Auth'
import { TwoFactor } from './TwoFactor'
import './Account.css'

/** The signed-in person's own account: who they are, their sessions, two-factor and their password. */
export function Account({ user, now, onSignOut, onChanged }: { user: User; now: number; onSignOut: () => void; onChanged: () => void }) {
  return (
    <div className="view">
      <PageHeader title="Account" description="Your details, where you are signed in, and how you sign in." />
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
        <Sessions now={now} />
        <TwoFactor on={!!user.totp_enabled} onChanged={onChanged} />
        <Password email={user.email} onSignOut={onSignOut} />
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

function Password({ email, onSignOut }: { email: string; onSignOut: () => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (next !== repeat) return setError('The new passwords are not the same.')
    if (!(await ask({ title: 'Change your password?', body: 'You will be signed out everywhere, here too, and sign in with the new one.', action: 'Change password' }))) return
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
  const field = (id: string, label: string, value: string, set: (v: string) => void, autoComplete: string, hint?: string) => (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} className="input" type="password" autoComplete={autoComplete} required minLength={autoComplete === 'new-password' ? 10 : undefined} maxLength={256} value={value} onChange={(e) => set(e.target.value)} />
      {hint && <span className="hint">{hint}</span>}
    </div>
  )

  return (
    <section className="section" aria-labelledby="acc-password">
      <h2 id="acc-password">Password</h2>
      <form className="account-form" onSubmit={submit}>
        {/* For password managers: which account this is. */}
        <input type="email" autoComplete="username" value={email} readOnly hidden />
        {field('acc-current', 'Current password', current, setCurrent, 'current-password')}
        {field('acc-new', 'New password', next, setNext, 'new-password', 'At least 10 characters.')}
        {field('acc-repeat', 'Repeat the new password', repeat, setRepeat, 'new-password')}
        {error && <span className="error" role="alert">{error}</span>}
        <div>
          <button className="btn primary" disabled={busy || !current || !next || !repeat}>
            {busy ? 'Changing…' : 'Change password'}
          </button>
        </div>
      </form>
    </section>
  )
}
