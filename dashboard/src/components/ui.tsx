import { createContext, useContext, useEffect, useRef, useState, type CSSProperties, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react'
import { ArrowRight, Check, ChevronDown, ChevronRight, Copy, MoreHorizontal, Search, X, type LucideIcon } from 'lucide-react'
import { copyText } from '../util'

/** Icon defaults: thin, rounded strokes at 16px, like the rest of the UI. */
export const ICON = { size: 16, strokeWidth: 1.75, absoluteStrokeWidth: true } as const

/** relnet's mark, "trazo y punto": a stroke and a node in a rounded tile.
 *  Tile in --primary, glyph in --primary-fg, so it follows the theme
 *  (black on light, #ededed on dark). Below 24 px the glyph is thicker so
 *  it still reads (same as docs/brand/logo/favicon-*.svg). */
export function Logo({ size = 20 }: { size?: number }) {
  const small = size < 24
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true" style={{ flex: 'none' }}>
      <rect width="100" height="100" rx={small ? 20 : 22} fill="var(--primary)" />
      {small ? (
        <>
          <rect x="22" y="18" width="26" height="64" rx="13" fill="var(--primary-fg)" />
          <circle cx="68" cy="33" r="14" fill="var(--primary-fg)" />
        </>
      ) : (
        <>
          <rect x="26" y="22" width="22" height="58" rx="11" fill="var(--primary-fg)" />
          <circle cx="67" cy="33" r="11" fill="var(--primary-fg)" />
        </>
      )}
    </svg>
  )
}

/** Right-hand panel of the login page: the logo's glyph (stroke and dot),
 *  very large and cropped by the panel's edge, a shade off the background. */
export function LoginGlyph() {
  return (
    <svg className="login-glyph" viewBox="26 22 52 58" aria-hidden="true">
      <rect x="26" y="22" width="22" height="58" rx="11" />
      <circle cx="67" cy="33" r="11" />
    </svg>
  )
}

export function Chevron({ dir = 'down' }: { dir?: 'down' | 'right' }) {
  const Icon = dir === 'down' ? ChevronDown : ChevronRight
  return <Icon {...ICON} color="var(--fg-muted)" aria-hidden="true" />
}

export function Arrow() {
  return <ArrowRight {...ICON} color="var(--fg-muted)" aria-hidden="true" />
}

export function CloseIcon() {
  return <X {...ICON} aria-hidden="true" />
}

export function Modal({ open, onClose, children }: { open: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) d.showModal()
    if (!open && d.open) d.close()
  }, [open])
  return (
    // Escape fires cancel and then close: listening to close alone calls onClose once.
    // The event comes late: skip it if the dialog has been opened again meanwhile.
    <dialog ref={ref} onClose={(e) => !e.currentTarget.open && onClose()}>
      {open && <div className="dialog-body">{children}</div>}
    </dialog>
  )
}

export function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="btn"
      onClick={() => {
        copyText(text).then(
          () => {
            setDone(true)
            setTimeout(() => setDone(false), 1500)
          },
          () => undefined,
        )
      }}
    >
      {done ? 'Copied' : 'Copy'}
    </button>
  )
}

/** A value with a small copy icon next to it (detail rows). */
export function Copyable({ text, label, children }: { text: string; label: string; children?: ReactNode }) {
  const [done, setDone] = useState(false)
  return (
    <span className="copyable">
      {children ?? text}
      <button
        type="button"
        className="copy-icon"
        title={done ? 'Copied' : `Copy ${label}`}
        aria-label={done ? 'Copied' : `Copy ${label}`}
        onClick={() => {
          copyText(text).then(
            () => {
              setDone(true)
              setTimeout(() => setDone(false), 1500)
            },
            () => undefined,
          )
        }}
      >
        {done ? <Check {...ICON} aria-hidden="true" /> : <Copy {...ICON} aria-hidden="true" />}
      </button>
    </span>
  )
}

/** An on/off setting that applies at once. `label` is the id of its title. */
export function Switch(props: { on: boolean; onChange: (on: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button type="button" role="switch" className="switch" aria-checked={props.on} aria-labelledby={props.label} disabled={props.disabled} onClick={() => props.onChange(!props.on)}>
      {props.on ? 'On' : 'Off'}
      <span className="switch-track" aria-hidden="true" />
    </button>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>
}

/** Why something did not load, announced, with a way to try again. */
export function LoadError({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="notice danger load-error" role="alert">
      <span>{error}</span>
      {onRetry && (
        <button type="button" className="btn" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  )
}

/** A list fetched by the shell: `pending` until its first answer arrives. */
export type ListLoad = { pending: boolean; error?: string; retry: () => void }

/**
 * Goes where a list starts: "Loading…" until it first arrives, and its error
 * (with Retry) if it fails. Callers hide the list (and its empty state)
 * while `load.pending`, so "No machines yet" never shows for a list that has
 * not arrived.
 */
export function ListStatus({ load, what }: { load?: ListLoad; what: string }) {
  if (load?.error) return <LoadError error={`Could not load the ${what}: ${load.error}`} onRetry={load.retry} />
  if (load?.pending) return <Empty>Loading…</Empty>
  return null
}

export function SearchInput(props: { value: string; onChange: (v: string) => void; placeholder: string; label: string }) {
  return (
    <div className="search">
      <Search {...ICON} aria-hidden="true" />
      <input
        className="input"
        type="search"
        aria-label={props.label}
        placeholder={props.placeholder}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
      />
    </div>
  )
}

/** Header band of a group of rows: "Online 4". */
export function Group({ label, count }: { label: string; count: number }) {
  return (
    <div className="tbl-group">
      {label} <span className="count">{count}</span>
    </div>
  )
}

export interface MenuAction {
  label: string
  icon: LucideIcon
  onSelect: () => void
  danger?: boolean
}

/** The "···" button at the end of a row, with its dropdown. The menu is
 *  position: fixed so .table-scroll does not clip it; it opens upwards when
 *  there is no room below, and closes on scroll or resize. */
export function RowMenu({ label, actions }: { label: string; actions: MenuAction[] }) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<CSSProperties>({})
  const ref = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)

  function toggle() {
    const r = ref.current?.querySelector('.menu-btn')?.getBoundingClientRect()
    if (!open && r) {
      // Items + padding + border; an item is as tall as every control (--h).
      const item = parseInt(getComputedStyle(document.documentElement).getPropertyValue('--h'))
      const height = actions.length * item + 10
      const below = window.innerHeight - r.bottom - 8
      const up = below < height + 4 && r.top > below
      setPos({
        right: document.documentElement.clientWidth - r.right,
        ...(up ? { bottom: window.innerHeight - r.top + 4 } : { top: r.bottom + 4 }),
      })
    }
    setOpen(!open)
  }

  useEffect(() => {
    if (!open) return
    // Opened (by mouse or keyboard): the first item takes the focus.
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus()
    const dismiss = () => setOpen(false)
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent) {
        if (e.key !== 'Escape') return
        setOpen(false)
        button.current?.focus()
      } else if (!ref.current?.contains(e.target as Node)) setOpen(false)
    }
    // Focus leaving the menu (Tab) closes it.
    const blur = (e: FocusEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', close)
    document.addEventListener('focusin', blur)
    document.addEventListener('scroll', dismiss, true)
    window.addEventListener('resize', dismiss)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', close)
      document.removeEventListener('focusin', blur)
      document.removeEventListener('scroll', dismiss, true)
      window.removeEventListener('resize', dismiss)
    }
  }, [open])

  // Arrow keys, Home and End move between the items, as role="menu" promises.
  function onMenuKey(e: ReactKeyboardEvent) {
    const items = [...(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])]
    const i = items.indexOf(document.activeElement as HTMLElement)
    const next = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: items.length - 1 }[e.key]
    if (next === undefined || items.length === 0) return
    e.preventDefault()
    items[(next + items.length) % items.length].focus()
  }
  return (
    <div className="menu-wrap" ref={ref} onClick={(e) => e.stopPropagation()}>
      <button ref={button} className="menu-btn" aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={toggle}>
        <MoreHorizontal {...ICON} aria-hidden="true" />
      </button>
      {open && (
        <div ref={menu} className="menu row-menu" role="menu" aria-label={label} style={pos} onKeyDown={onMenuKey}>
          {actions.map((a) => (
            <button
              key={a.label}
              role="menuitem"
              tabIndex={-1}
              className={`menu-item${a.danger ? ' danger' : ''}`}
              onClick={() => {
                setOpen(false)
                // Back on the button first, so a dialog the action opens returns the focus there.
                button.current?.focus()
                a.onSelect()
              }}
            >
              <a.icon {...ICON} aria-hidden="true" />
              {a.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** The tabs of the current section, shown under the page title (set by the shell). */
export type PageTab = { id: string; label: string; on: boolean; dot?: boolean; waiting?: number; onSelect: () => void }
/** Next to a label: a new relnet version is waiting there. */
export const UpdateDot = () => <span className="update-dot" role="img" aria-label="Update available" title="Update available" />
/** Next to a label: how many access requests nobody has answered. */
export const WaitingCount = ({ n }: { n: number }) => (
  <span className="nav-count" role="img" aria-label={`${n} waiting for approval`} title={`${n} waiting for approval`}>
    {n}
  </span>
)
export const PageTabs = createContext<PageTab[]>([])

/** Page title block: title, one line of description, then the section's tabs. */
export function PageHeader(props: { title: string; description: ReactNode }) {
  const tabs = useContext(PageTabs)
  return (
    <div className={`page-head${tabs.length > 1 ? ' with-tabs' : ''}`}>
      <div>
        <h1>{props.title}</h1>
        <p>{props.description}</p>
      </div>
      {tabs.length > 1 && (
        <div className="page-tabs" role="tablist">
          {tabs.map((t) => (
            <button key={t.id} role="tab" aria-selected={t.on} className={`page-tab${t.on ? ' on' : ''}`} onClick={t.onSelect}>
              {t.label}
              {t.dot && <UpdateDot />}
              {!!t.waiting && <WaitingCount n={t.waiting} />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** The row under every page header: search and filters, then the page's actions on the right. */
export function ListToolbar(props: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="list-toolbar">
      <div>{props.children}</div>
      {props.action && <div className="toolbar-actions">{props.action}</div>}
    </div>
  )
}

export function CountPill({ n, one, many }: { n: number; one: string; many: string }) {
  // Zero says nothing the empty page below does not.
  if (n === 0) return null
  return <span className="count-pill">{`${n} ${n === 1 ? one : many}`}</span>
}
