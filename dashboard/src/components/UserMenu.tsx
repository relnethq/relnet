import { useEffect, useRef, useState } from 'react'
import { Check, ChevronRight } from 'lucide-react'
import { ICON } from './ui'

const THEME_KEY = 'relnet.theme'
type Theme = 'system' | 'light' | 'dark'
const THEMES: { id: Theme; label: string }[] = [
  { id: 'system', label: 'System' },
  { id: 'light', label: 'Light' },
  { id: 'dark', label: 'Dark' },
]

function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem(THEME_KEY) as Theme) || 'system')
  useEffect(() => {
    if (theme === 'system') {
      delete document.documentElement.dataset.theme
      localStorage.removeItem(THEME_KEY)
    } else {
      document.documentElement.dataset.theme = theme
      localStorage.setItem(THEME_KEY, theme)
    }
  }, [theme])
  return [theme, setTheme] as const
}

/** Who is signed in; pressing it opens their menu: account, appearance, log out. */
export function UserMenu(props: {
  name: string
  detail?: string
  /** Local accounts only: tokens and SSO people have nothing to change here. */
  onAccount?: () => void
  onSignOut: () => void
}) {
  const [open, setOpen] = useState(false)
  const [appearance, setAppearance] = useState(false)
  const [theme, setTheme] = useTheme()
  const ref = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)

  const close = () => {
    setOpen(false)
    setAppearance(false)
  }

  useEffect(() => {
    if (!open) return
    const down = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) close()
    }
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      close()
      trigger.current?.focus()
    }
    document.addEventListener('mousedown', down)
    document.addEventListener('keydown', key)
    return () => {
      document.removeEventListener('mousedown', down)
      document.removeEventListener('keydown', key)
    }
  }, [open])

  return (
    <div className="user-menu" ref={ref}>
      {open && (
        <div className="menu" role="menu" aria-label="Your account">
          {props.onAccount && (
            <button
              role="menuitem"
              className="menu-item"
              onMouseEnter={() => setAppearance(false)}
              onClick={() => {
                close()
                props.onAccount!()
              }}
            >
              Account
            </button>
          )}
          <div className="submenu-wrap" onMouseEnter={() => setAppearance(true)} onMouseLeave={() => setAppearance(false)}>
            <button role="menuitem" className="menu-item" aria-haspopup="menu" aria-expanded={appearance} onClick={() => setAppearance(true)}>
              Appearance
              <ChevronRight {...ICON} aria-hidden="true" />
            </button>
            {appearance && (
              <div className="submenu">
                <div className="menu" role="menu" aria-label="Appearance">
                  {THEMES.map((t) => (
                    <button key={t.id} role="menuitemradio" aria-checked={theme === t.id} className="menu-item" onClick={() => setTheme(t.id)}>
                      {t.label}
                      {theme === t.id && <Check {...ICON} aria-hidden="true" />}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="menu-sep" role="separator" />
          <button role="menuitem" className="menu-item danger" onClick={props.onSignOut}>
            Log out
          </button>
        </div>
      )}
      <button ref={trigger} className="user-btn" aria-haspopup="menu" aria-expanded={open} onClick={() => (open ? close() : setOpen(true))}>
        <span className="side-avatar">{props.name[0].toUpperCase()}</span>
        <span className="cell-stack">
          <span className="cell-name">{props.name}</span>
          {props.detail && <span className="cell-sub">{props.detail}</span>}
        </span>
      </button>
    </div>
  )
}
