import { useEffect, useState, type ReactNode } from 'react'
import { api, ApiError, auth, type Session } from '../api'
import { KeyRound, Mail } from 'lucide-react'
import { ICON, LoginGlyph, Logo } from '../components/ui'

/** The message of an API error, with the first field error of a 422. */
export function message(err: unknown): string {
  if (err instanceof ApiError) {
    const fields = err.body?.errors as { field?: string; message?: string }[] | undefined
    if (fields?.length) return fields.map((f) => (f.field ? `${f.field}: ${f.message}` : f.message)).join('. ')
    if (err.status === 429) return 'Too many attempts. Wait a moment and try again.'
    return err.message
  }
  return err instanceof Error ? err.message : String(err)
}

/** The full-screen split layout of everything before the dashboard. */
export function AuthLayout({ children, foot }: { children: ReactNode; foot?: ReactNode }) {
  return (
    <div className="login">
      <div className="login-side">
        <span className="login-brand">
          <Logo size={28} />
          relnet
        </span>
        <div className="login-main">{children}</div>
        {foot && <p className="login-foot">{foot}</p>}
      </div>
      <div className="login-art">
        <LoginGlyph />
        <span className="login-host" title="The relnet server you are signing in to">
          {location.host}
        </span>
        <div className="login-hero">
          <h2>
            A private network for your machines and agents.
          </h2>
          <p>Self-hosted, built on WireGuard.</p>
        </div>
      </div>
    </div>
  )
}

/** Email, name (optional) and a new password: the setup and invitation forms. */
function AccountFields(props: {
  email: string
  setEmail: (v: string) => void
  name: string
  setName: (v: string) => void
  password: string
  setPassword: (v: string) => void
  /** The email is the invitation's: shown, not editable. */
  emailFixed?: boolean
}) {
  return (
    <>
      <div className="field">
        <label htmlFor="acc-name">Name</label>
        <input id="acc-name" className="input" autoComplete="name" value={props.name} onChange={(e) => props.setName(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor="acc-email">Email</label>
        <input
          id="acc-email"
          className="input"
          type="email"
          autoComplete="username"
          required
          readOnly={props.emailFixed}
          value={props.email}
          onChange={(e) => props.setEmail(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="acc-password">Password</label>
        <input
          id="acc-password"
          className="input"
          type="password"
          autoComplete="new-password"
          required
          minLength={10}
          value={props.password}
          onChange={(e) => props.setPassword(e.target.value)}
        />
        <span className="hint">At least 10 characters.</span>
      </div>
    </>
  )
}

/** Sign in with email and password, or (for scripts and old setups) an API token. */
export function SignIn({ onSignedIn }: { onSignedIn: () => void }) {
  const [mode, setMode] = useState<'password' | 'token'>('password')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [token, setToken] = useState('')
  // Set once the password was right and the account has two-factor on.
  const [askCode, setAskCode] = useState(false)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [needsSetup, setNeedsSetup] = useState(false)

  useEffect(() => {
    api.setupStatus().then((s) => setNeedsSetup(s.needs_setup), () => {})
  }, [])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      if (mode === 'password') {
        auth.clear()
        await api.signIn(email.trim(), password, askCode ? code : undefined)
      } else {
        auth.set(token.trim())
        await api.whoami()
      }
      onSignedIn()
    } catch (err) {
      if (mode === 'token') auth.clear()
      if (err instanceof ApiError && err.code === 'totp_required') {
        setAskCode(true)
        return
      }
      setError(err instanceof ApiError && err.status === 401 && mode === 'token' ? 'That token is not valid.' : message(err))
    } finally {
      setBusy(false)
    }
  }

  if (askCode) {
    return (
      <AuthLayout
        foot={
          <>
            Lost your phone and your recovery codes? An admin can reset two-factor for you, or run{' '}
            <span className="code">relnet control reset-2fa &lt;email&gt;</span> on the server.
          </>
        }
      >
        <form onSubmit={submit}>
          <h1>Two-factor code</h1>
          <p className="lead">Type the 6-digit code from your authenticator app, or a recovery code.</p>
          <div className="field">
            <label htmlFor="code">Code</label>
            <input
              id="code"
              className="input code"
              autoComplete="one-time-code"
              required
              autoFocus
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </div>
          {error && <span className="error" role="alert">{error}</span>}
          <button className="btn primary" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setAskCode(false)
              setCode('')
              setPassword('')
              setError(undefined)
            }}
          >
            Back
          </button>
        </form>
      </AuthLayout>
    )
  }

  return (
    <AuthLayout
      foot={
        <>
          Forgot your password? Ask an admin for a link to set a new one. If you are the only admin, run{' '}
          <span className="code">relnet control reset-password &lt;email&gt;</span> on the server.
        </>
      }
    >
      <form onSubmit={submit}>
        <h1>Sign in</h1>
        {needsSetup ? (
          <p className="lead">
            This server has no admin account yet. Open the setup link that <span className="code">relnet control</span> printed when it
            started, or get a new one with <span className="code">relnet control setup-url</span>.
          </p>
        ) : (
          <p className="lead">{mode === 'password' ? 'Use the email and password of your relnet account.' : 'Paste an API token to manage your networks.'}</p>
        )}
        {mode === 'password' ? (
          <>
            <div className="field">
              <label htmlFor="email">Email</label>
              <input
                id="email"
                className="input"
                type="email"
                autoComplete="username"
                required
                autoFocus
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="password">Password</label>
              <input
                id="password"
                className="input"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </>
        ) : (
          <div className="field">
            <label htmlFor="token">API token</label>
            <input id="token" className="input code" placeholder="rlt_…" required autoFocus value={token} onChange={(e) => setToken(e.target.value)} />
          </div>
        )}
        {error && <span className="error" role="alert">{error}</span>}
        <button className="btn primary" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <div className="login-or">or</div>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setMode(mode === 'password' ? 'token' : 'password')
            setError(undefined)
          }}
        >
          {mode === 'password' ? <KeyRound {...ICON} aria-hidden="true" /> : <Mail {...ICON} aria-hidden="true" />}
          {mode === 'password' ? 'Continue with an API token' : 'Continue with email and password'}
        </button>
      </form>
    </AuthLayout>
  )
}

/** /setup#code=…: the first admin account, with the code relnet control printed. */
export function Setup({ onDone }: { onDone: (s: Session) => void }) {
  const [code, setCode] = useState(() => new URLSearchParams(location.hash.slice(1)).get('code') ?? '')
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [done, setDone] = useState<boolean>()

  useEffect(() => {
    api.setupStatus().then((s) => setDone(!s.needs_setup), (e) => setError(message(e)))
  }, [])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      auth.clear()
      onDone(await api.setup({ code: code.trim(), email: email.trim(), name: name.trim(), password }))
    } catch (err) {
      if (err instanceof ApiError && err.code === 'setup_done') setDone(true)
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  if (done) {
    return (
      <AuthLayout>
        <form onSubmit={(e) => (e.preventDefault(), location.assign('/'))}>
          <h1>Already set up</h1>
          <p className="lead">This server already has an admin account. Sign in with it.</p>
          <button className="btn primary">Go to sign in</button>
        </form>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout>
      <form onSubmit={submit}>
        <h1>Set up relnet</h1>
        <p className="lead">Create the admin account of this server. Later accounts join through invitation links.</p>
        {!new URLSearchParams(location.hash.slice(1)).get('code') && (
          <div className="field">
            <label htmlFor="setup-code">Setup code</label>
            <input id="setup-code" className="input code" required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
            <span className="hint">
              Printed by <span className="code">relnet control</span> at start, or by <span className="code">relnet control setup-url</span>.
            </span>
          </div>
        )}
        <AccountFields {...{ email, setEmail, name, setName, password, setPassword }} />
        {error && <span className="error" role="alert">{error}</span>}
        <button className="btn primary" disabled={busy || done === undefined}>
          {busy ? 'Creating…' : 'Create admin account'}
        </button>
      </form>
    </AuthLayout>
  )
}

/** /invite#<secret>: a new account in the invitation's network. */
export function AcceptInvite({ onDone }: { onDone: (s: Session) => void }) {
  const secret = decodeURIComponent(location.hash.slice(1))
  const [invite, setInvite] = useState<{ network: string; email?: string; expires: string }>()
  const [invalid, setInvalid] = useState<string>()
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  useEffect(() => {
    if (!secret) return setInvalid('This link has no invitation in it. Ask for a new one.')
    api.lookupInvite(secret).then(
      (r) => {
        setInvite({ network: r.network.name, email: r.email ?? undefined, expires: r.expires_at })
        if (r.email) setEmail(r.email)
      },
      (e) => setInvalid(message(e)),
    )
  }, [secret])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      auth.clear()
      onDone(await api.acceptInvite({ secret, email: email.trim(), name: name.trim(), password }))
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  if (invalid) {
    return (
      <AuthLayout>
        <form onSubmit={(e) => (e.preventDefault(), location.assign('/'))}>
          <h1>Invitation not valid</h1>
          <p className="lead">{invalid}</p>
          <button className="btn primary">Go to sign in</button>
        </form>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout>
      <form onSubmit={submit}>
        <h1>{invite ? `Join ${invite.network}` : 'Join relnet'}</h1>
        <p className="lead">
          {invite
            ? `You were invited to add your machines to the ${invite.network} network. Create your account.`
            : 'Checking the invitation…'}
        </p>
        <AccountFields {...{ email, setEmail, name, setName, password, setPassword }} emailFixed={!!invite?.email} />
        {error && <span className="error" role="alert">{error}</span>}
        <button className="btn primary" disabled={busy || !invite}>
          {busy ? 'Creating…' : 'Create account'}
        </button>
      </form>
    </AuthLayout>
  )
}

/** /reset#<secret>: an admin's link for somebody who forgot their password. */
export function ResetPassword({ onDone }: { onDone: () => void }) {
  const secret = decodeURIComponent(location.hash.slice(1))
  const [email, setEmail] = useState<string>()
  const [invalid, setInvalid] = useState<string>()
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [done, setDone] = useState(false)

  useEffect(() => {
    if (!secret) return setInvalid('This link is not complete. Ask an admin for a new one.')
    api.lookupPasswordReset(secret).then(
      (r) => setEmail(r.email),
      (e) => setInvalid(message(e)),
    )
  }, [secret])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (password !== repeat) return setError('The passwords are not the same.')
    setBusy(true)
    setError(undefined)
    try {
      await api.acceptPasswordReset(secret, password)
      auth.clear()
      setDone(true)
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  if (invalid || done) {
    return (
      <AuthLayout>
        <form onSubmit={(e) => (e.preventDefault(), onDone())}>
          <h1>{done ? 'Password changed' : 'Link not valid'}</h1>
          <p className="lead">{done ? 'You were signed out everywhere. Sign in with the new password.' : invalid}</p>
          <button className="btn primary">Go to sign in</button>
        </form>
      </AuthLayout>
    )
  }
  const field = (id: string, label: string, value: string, set: (v: string) => void, hint?: string) => (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} className="input" type="password" autoComplete="new-password" required minLength={10} maxLength={256} value={value} onChange={(e) => set(e.target.value)} />
      {hint && <span className="hint">{hint}</span>}
    </div>
  )
  return (
    <AuthLayout>
      <form onSubmit={submit}>
        <h1>New password</h1>
        <p className="lead">{email ? `For ${email}.` : 'Checking the link…'}</p>
        <input type="email" autoComplete="username" value={email ?? ''} readOnly hidden />
        {field('reset-new', 'New password', password, setPassword, 'At least 10 characters.')}
        {field('reset-repeat', 'Repeat the new password', repeat, setRepeat)}
        {error && <span className="error" role="alert">{error}</span>}
        <button className="btn primary" disabled={busy || !email}>
          {busy ? 'Saving…' : 'Set password'}
        </button>
      </form>
    </AuthLayout>
  )
}
