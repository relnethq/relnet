import { ShieldCheck, type LucideIcon } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { encode } from 'uqr'
import { api } from '../api'
import { Modal } from '../components/ui'
import { CommandBox } from './AddMachine'
import { message } from './Auth'

/** Two-factor sign-in of the signed-in person: a row of Account's sign-in methods, and its dialogs. */
export function TwoFactor({ on, onChanged }: { on: boolean; onChanged: () => void }) {
  // What the dialog does is fixed when it opens: `on` changes under it.
  const [dialog, setDialog] = useState<'on' | 'off'>()
  const close = () => {
    setDialog(undefined)
    onChanged()
  }
  return (
    <>
      <Method
        icon={ShieldCheck}
        name="Two-factor authentication"
        detail={on ? 'On. Signing in asks for a code from your authenticator app.' : 'Off. Ask for a code from your phone when you sign in.'}
      >
        <button className="btn" onClick={() => setDialog(on ? 'off' : 'on')}>
          {on ? 'Turn off' : 'Set up'}
        </button>
      </Method>
      <Modal open={!!dialog} onClose={close}>
        {dialog === 'on' && <EnableTotp onClose={close} />}
        {dialog === 'off' && <DisableTotp onClose={close} />}
      </Modal>
    </>
  )
}

/** A row of Account's sign-in methods: icon, name, state and its button. */
export function Method({ icon: Icon, name, detail, children }: { icon: LucideIcon; name: string; detail: string; children: ReactNode }) {
  return (
    <div className="method" role="group" aria-label={name}>
      <span className="avatar method-icon">
        <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
      </span>
      <span className="cell-stack">
        <span className="cell-name">{name}</span>
        <span className="cell-sub">{detail}</span>
      </span>
      {children}
    </div>
  )
}

function PasswordField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="field">
      <label htmlFor="totp-password">Current password</label>
      <input
        id="totp-password"
        className="input"
        type="password"
        autoComplete="current-password"
        required
        autoFocus
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  )
}

/** Password, then the QR code and a first code, then the recovery codes. */
function EnableTotp({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [setup, setSetup] = useState<{ secret: string; uri: string }>()
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState<string[]>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (recovery) return onClose()
    setBusy(true)
    setError(undefined)
    try {
      if (!setup) setSetup(await api.startTotp(password))
      else setRecovery((await api.confirmTotp(code)).recovery_codes)
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="add-machine">
      <h2>{recovery ? 'Save your recovery codes' : 'Set up two-factor authentication'}</h2>
      {recovery ? (
        <>
          <p className="lead">
            Two-factor authentication is on. If you lose your phone, each of these codes signs you in once. They are shown only now: keep
            them somewhere safe.
          </p>
          <CommandBox text={recovery.join('\n')} disabled={false} />
        </>
      ) : setup ? (
        <>
          <p className="lead">Scan this with an authenticator app, then type the 6-digit code it shows.</p>
          <QrCode text={setup.uri} />
          <span className="hint">
            Cannot scan it? Type this key into the app: <span className="code totp-secret">{setup.secret.match(/.{1,4}/g)!.join(' ')}</span>
          </span>
          <div className="field">
            <label htmlFor="totp-code">Code</label>
            <input
              id="totp-code"
              className="input code"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              required
              autoFocus
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </div>
        </>
      ) : (
        <>
          <p className="lead">You need an authenticator app on your phone, such as Google Authenticator, 1Password or Aegis.</p>
          <PasswordField value={password} onChange={setPassword} />
        </>
      )}
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        {!recovery && (
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        )}
        <button className="btn primary" disabled={busy}>
          {recovery ? 'I saved them' : busy ? 'Checking…' : setup ? 'Turn on' : 'Continue'}
        </button>
      </div>
    </form>
  )
}

function DisableTotp({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try {
      await api.disableTotp(password, code)
      onClose()
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="add-machine">
      <h2>Turn off two-factor authentication</h2>
      <p className="lead">Your password alone will be enough to sign in. Your recovery codes stop working.</p>
      <PasswordField value={password} onChange={setPassword} />
      <div className="field">
        <label htmlFor="totp-code">Code</label>
        <input
          id="totp-code"
          className="input code"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
        <span className="hint">From your authenticator app, or a recovery code.</span>
      </div>
      {error && <span className="error" role="alert">{error}</span>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn danger-solid" disabled={busy}>
          {busy ? 'Turning off…' : 'Turn off'}
        </button>
      </div>
    </form>
  )
}

/** Always dark on white, whatever the theme: many scanners need it. */
function QrCode({ text }: { text: string }) {
  const { size, path } = useMemo(() => {
    const { size, data } = encode(text, { border: 3 })
    return { size, path: data.flatMap((row, y) => row.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : ''))).join('') }
  }, [text])
  return (
    <svg className="totp-qr" viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges" role="img" aria-label="QR code for your authenticator app">
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  )
}
