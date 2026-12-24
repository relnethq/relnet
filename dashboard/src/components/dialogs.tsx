import { useEffect, useState } from 'react'
import { Modal } from './ui'

interface Request {
  title: string
  body?: string
  /** Label of the button that goes ahead. */
  action: string
  danger?: boolean
  /** Only a message: one button, nothing to cancel. */
  notice?: boolean
}

type Pending = Request & { resolve: (ok: boolean) => void }

let show: ((p: Pending) => void) | undefined

const open = (r: Request) => new Promise<boolean>((resolve) => (show ? show({ ...r, resolve }) : resolve(false)))

/** Ask before doing something. False when cancelled, also with Escape. */
export const ask = (r: Omit<Request, 'notice'>) => open(r)

/** Tell the user something, usually that an action failed. */
export const notify = (title: string, body?: string) => void open({ title, body, action: 'Close', notice: true })

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** Renders the dialogs of ask() and notify(). Mounted once, next to App. */
export function Dialogs() {
  const [pending, setPending] = useState<Pending>()

  useEffect(() => {
    show = (next) =>
      setPending((old) => {
        old?.resolve(false)
        return next
      })
    return () => {
      show = undefined
    }
  }, [])

  function settle(ok: boolean) {
    pending?.resolve(ok)
    setPending(undefined)
  }

  // Going to another page cancels: the question was about the page left behind.
  useEffect(() => {
    if (!pending) return
    const cancel = () => settle(false)
    window.addEventListener('hashchange', cancel)
    return () => window.removeEventListener('hashchange', cancel)
  })

  return (
    <Modal open={!!pending} onClose={() => settle(false)}>
      {pending && (
        <>
          <h2>{pending.title}</h2>
          {pending.body && <p className="dialog-text">{pending.body}</p>}
          <div className="dialog-actions">
            {/* First in the DOM, so it gets the focus: Enter never deletes by accident. */}
            {!pending.notice && (
              <button type="button" className="btn" onClick={() => settle(false)}>
                Cancel
              </button>
            )}
            <button type="button" className={pending.danger ? 'btn danger-solid' : 'btn primary'} onClick={() => settle(true)}>
              {pending.action}
            </button>
          </div>
        </>
      )}
    </Modal>
  )
}
