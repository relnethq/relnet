import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react'
import { Check, ChevronDown } from 'lucide-react'

export interface SelectOption<T extends string = string> {
  value: T
  label: ReactNode
  /** Shown instead of label in the closed button (e.g. a shorter text). */
  short?: ReactNode
  disabled?: boolean
}

/**
 * Our own dropdown, in place of the native <select>: a button that looks like
 * .input and a listbox styled like the row menus. Keyboard: arrows, Home/End,
 * Enter/Space to pick, Escape to close, a letter jumps to the next match.
 * The list is position: fixed, so scrolling containers and dialogs do not clip it.
 */
export function Select<T extends string>(props: {
  value: T
  options: SelectOption<T>[]
  onChange: (v: T) => void
  id?: string
  /** Accessible name when there is no <label htmlFor={id}>. */
  label?: string
  placeholder?: ReactNode
  disabled?: boolean
  invalid?: boolean
  /** "filter": the toolbar look (rounder, lighter background). */
  variant?: 'filter'
  className?: string
}) {
  const { options, value } = props
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(-1)
  const [pos, setPos] = useState<CSSProperties>({})
  const btn = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const listId = useId()
  const selectedIndex = options.findIndex((o) => o.value === value)
  const selected = options[selectedIndex]

  function place() {
    const r = btn.current?.getBoundingClientRect()
    if (!r) return
    const below = window.innerHeight - r.bottom - 8
    const above = r.top - 8
    const up = below < 200 && above > below
    setPos({
      left: r.left,
      minWidth: r.width,
      maxWidth: Math.max(r.width, window.innerWidth - r.left - 8),
      maxHeight: Math.min(320, up ? above - 4 : below - 4),
      ...(up ? { bottom: window.innerHeight - r.top + 4 } : { top: r.bottom + 4 }),
    })
  }

  function show() {
    if (props.disabled) return
    place()
    setActive(selectedIndex >= 0 ? selectedIndex : next(-1, 1))
    setOpen(true)
  }

  function close(focus = true) {
    setOpen(false)
    if (focus) btn.current?.focus()
  }

  function pick(i: number) {
    const o = options[i]
    if (!o || o.disabled) return
    if (o.value !== value) props.onChange(o.value)
    close()
  }

  function next(from: number, step: 1 | -1) {
    for (let i = from + step; i >= 0 && i < options.length; i += step) if (!options[i].disabled) return i
    return from
  }

  function typeahead(key: string) {
    const k = key.toLowerCase()
    const text = (o: SelectOption<T>) => (typeof o.label === 'string' ? o.label : String(o.value)).toLowerCase()
    const start = open ? active : selectedIndex
    for (let n = 1; n <= options.length; n++) {
      const i = (start + n + options.length) % options.length
      if (!options[i].disabled && text(options[i]).startsWith(k)) return i
    }
    return -1
  }

  function onKey(e: KeyboardEvent) {
    if (props.disabled) return
    const k = e.key
    if (!open) {
      if (k === 'ArrowDown' || k === 'ArrowUp' || k === 'Enter' || k === ' ') {
        e.preventDefault()
        show()
      } else if (k.length === 1 && /\S/.test(k)) {
        const i = typeahead(k)
        if (i >= 0 && options[i].value !== value) props.onChange(options[i].value)
      }
      return
    }
    if (k === 'Escape' || k === 'Tab') {
      if (k === 'Escape') e.preventDefault()
      close(k === 'Escape')
    } else if (k === 'ArrowDown') {
      e.preventDefault()
      setActive((a) => next(a, 1))
    } else if (k === 'ArrowUp') {
      e.preventDefault()
      setActive((a) => next(a, -1))
    } else if (k === 'Home') {
      e.preventDefault()
      setActive(next(-1, 1))
    } else if (k === 'End') {
      e.preventDefault()
      setActive(next(options.length, -1))
    } else if (k === 'Enter' || k === ' ') {
      e.preventDefault()
      pick(active)
    } else if (k.length === 1 && /\S/.test(k)) {
      const i = typeahead(k)
      if (i >= 0) setActive(i)
    }
  }

  // Outside click closes; scrolling or resizing anything but the list closes too
  // (the list is fixed and would drift away from its button).
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node
      if (!btn.current?.contains(t) && !list.current?.contains(t)) close(false)
    }
    const onScroll = (e: Event) => {
      if (!list.current?.contains(e.target as Node)) close(false)
    }
    const onResize = () => close(false)
    document.addEventListener('mousedown', onDown)
    document.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onResize)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onResize)
    }
  }, [open])

  useLayoutEffect(() => {
    if (open && active >= 0) list.current?.querySelector<HTMLElement>(`[data-i="${active}"]`)?.scrollIntoView({ block: 'nearest' })
  }, [open, active])

  const cls = ['input', 'select-btn', props.variant === 'filter' && 'filter', props.className].filter(Boolean).join(' ')
  return (
    <>
      <button
        ref={btn}
        type="button"
        id={props.id}
        className={cls}
        role="combobox"
        aria-label={props.label}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && active >= 0 ? `${listId}-${active}` : undefined}
        aria-invalid={props.invalid || undefined}
        disabled={props.disabled}
        onClick={() => (open ? close() : show())}
        onKeyDown={onKey}
      >
        <span className={`select-value${selected ? '' : ' muted'}`}>{selected ? (selected.short ?? selected.label) : (props.placeholder ?? 'Choose…')}</span>
        <ChevronDown size={14} strokeWidth={1.75} absoluteStrokeWidth aria-hidden="true" className="select-chevron" />
      </button>
      {open && (
        <div ref={list} id={listId} className="menu select-list" role="listbox" aria-label={props.label} style={pos}>
          {options.map((o, i) => (
            <div
              key={o.value}
              id={`${listId}-${i}`}
              data-i={i}
              role="option"
              aria-selected={o.value === value}
              aria-disabled={o.disabled || undefined}
              className={`menu-item select-option${i === active ? ' active' : ''}${o.disabled ? ' disabled' : ''}`}
              onMouseEnter={() => !o.disabled && setActive(i)}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(i)}
            >
              <span className="select-option-label">{o.label}</span>
              {o.value === value && <Check size={14} strokeWidth={2} aria-hidden="true" className="select-check" />}
            </div>
          ))}
        </div>
      )}
    </>
  )
}

/**
 * A text input with our own suggestion list, in place of <input list> +
 * <datalist>. Free text is still allowed; the list filters by what is typed.
 */
export function Autocomplete(props: {
  id?: string
  value: string
  onChange: (v: string) => void
  options: string[]
  placeholder?: string
  required?: boolean
  disabled?: boolean
  title?: string
  className?: string
  type?: 'search'
  /** Accessible name when there is no <label htmlFor={id}>. */
  label?: string
  renderOption?: (o: string) => ReactNode
}) {
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(-1)
  const [pos, setPos] = useState<CSSProperties>({})
  const input = useRef<HTMLInputElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const listId = useId()
  const q = props.value.trim().toLowerCase()
  const shown = props.options.filter((o) => !q || (o.toLowerCase().includes(q) && o.toLowerCase() !== q)).slice(0, 50)
  const visible = open && shown.length > 0

  function place() {
    const r = input.current?.getBoundingClientRect()
    if (!r) return
    const below = window.innerHeight - r.bottom - 8
    const above = r.top - 8
    const up = below < 200 && above > below
    setPos({
      left: r.left,
      width: r.width,
      maxHeight: Math.min(280, up ? above - 4 : below - 4),
      ...(up ? { bottom: window.innerHeight - r.top + 4 } : { top: r.bottom + 4 }),
    })
  }

  function show() {
    place()
    setOpen(true)
  }

  function pick(v: string) {
    props.onChange(v)
    setOpen(v.endsWith(':')) // a filter key: go on to its values
    setActive(-1)
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (!visible) return show()
      const step = e.key === 'ArrowDown' ? 1 : -1
      setActive((a) => Math.max(0, Math.min(shown.length - 1, a + step)))
    } else if (e.key === 'Enter' && visible && active >= 0) {
      e.preventDefault() // pick, do not submit the form
      pick(shown[active])
    } else if (e.key === 'Escape' && visible) {
      e.preventDefault()
      e.stopPropagation() // close the list, not the dialog
      setOpen(false)
    } else if (e.key === 'Tab') {
      setOpen(false)
    }
  }

  useEffect(() => {
    if (!visible) return
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node
      if (!input.current?.contains(t) && !list.current?.contains(t)) setOpen(false)
    }
    const onScroll = (e: Event) => {
      if (!list.current?.contains(e.target as Node)) setOpen(false)
    }
    const onResize = () => setOpen(false)
    document.addEventListener('mousedown', onDown)
    document.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onResize)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onResize)
    }
  }, [visible])

  useLayoutEffect(() => {
    if (visible && active >= 0) list.current?.querySelector<HTMLElement>(`[data-i="${active}"]`)?.scrollIntoView({ block: 'nearest' })
  }, [visible, active])

  return (
    <>
      <input
        ref={input}
        id={props.id}
        type={props.type}
        aria-label={props.label}
        className={props.className ?? 'input'}
        role="combobox"
        autoComplete="off"
        aria-autocomplete="list"
        aria-expanded={visible}
        aria-controls={visible ? listId : undefined}
        aria-activedescendant={visible && active >= 0 ? `${listId}-${active}` : undefined}
        placeholder={props.placeholder}
        required={props.required}
        disabled={props.disabled}
        title={props.title}
        value={props.value}
        onChange={(e) => {
          props.onChange(e.target.value)
          setActive(-1)
          show()
        }}
        onClick={show} // not on focus: a dialog focuses its first field when it opens
        onKeyDown={onKey}
      />
      {visible && (
        <div ref={list} id={listId} className="menu select-list" role="listbox" style={pos}>
          {shown.map((o, i) => (
            <div
              key={o}
              id={`${listId}-${i}`}
              data-i={i}
              role="option"
              aria-selected={i === active}
              className={`menu-item select-option mono${i === active ? ' active' : ''}`}
              onMouseEnter={() => setActive(i)}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(o)}
            >
              {props.renderOption?.(o) ?? <span className="select-option-label">{o}</span>}
            </div>
          ))}
        </div>
      )}
    </>
  )
}
