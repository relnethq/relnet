import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Eye, FileDiff, Pencil, FileInput, RotateCcw, Save, ShieldCheck, Sparkles, X, XCircle } from 'lucide-react'
import { ApiError, net, req, request } from '../api'
import { ask } from '../components/dialogs'
import { ICON, CopyButton, CountPill, Empty, ListToolbar, PageHeader, RowMenu } from '../components/ui'
import { useLoad } from '../hooks'
import { useCan } from '../permissions'
import { autoApprovals } from '../requests'
import { rel } from '../util'
import type { ViewProps } from './types'
import './Policy.css'
import { Select } from '../components/Select'
import { PolicyDiff } from './PolicyDiff'

// ---- API types (api/openapi.yaml: Acl, AclDocument, AclValidation…) ----

export interface AclRule {
  id?: string
  description?: string
  src: string[]
  dst: string[]
  ports?: number[]
  all_ports?: boolean
}
/** Access requests approved as soon as they are made (0.13.0). */
interface AclAccessApprover {
  src: string[]
  dst: string[]
  ports: number[]
  max_ttl: string
}
interface AclTest {
  from: string
  to: string
  port: number
  expect: 'allow' | 'deny'
}
export interface AclDocument {
  groups?: Record<string, string[]>
  hosts?: Record<string, string>
  auto_approvers?: { routes?: Record<string, string[]>; exit_node?: string[]; access?: AclAccessApprover[] }
  tag_owners?: Record<string, string[]>
  members?: string[]
  rules?: AclRule[]
  tests?: AclTest[]
}
interface Warning {
  code: string
  message: string
}
export interface Acl {
  version: number
  document: AclDocument
  author: string
  created_at: string | null
  warnings: Warning[]
}
interface AclPair {
  from_node: string
  to_node: string
  all: boolean
  ports: number[]
}
interface AclValidation {
  valid: boolean
  errors: { path: string; message: string }[]
  tests: { index: number; passed: boolean; got: 'allow' | 'deny' }[]
  diff: { added: AclPair[]; removed: AclPair[] }
  isolated_nodes: string[]
  warnings?: Warning[]
}

const LINE_H = 20

const TEMPLATE = `{
  "groups": {
    "group:admins": ["user:alice@example.com"],
    "group:devs": ["user:bob@example.com"]
  },
  "tag_owners": {
    "tag:server": ["group:admins"]
  },
  "members": ["group:admins", "group:devs"],
  "rules": [
    {
      "id": "admins-all",
      "description": "Admins reach every machine",
      "src": ["group:admins"],
      "dst": ["*"],
      "all_ports": true
    },
    {
      "id": "devs-ssh",
      "description": "Developers reach servers over SSH and HTTPS",
      "src": ["group:devs"],
      "dst": ["tag:server"],
      "ports": [22, 443]
    }
  ],
  "tests": [
    { "from": "user:bob@example.com", "to": "tag:server", "port": 22, "expect": "allow" },
    { "from": "user:bob@example.com", "to": "tag:server", "port": 5432, "expect": "deny" }
  ]
}
`

const SELECTORS: [string, ReactNode][] = [
  ['*', 'Every regular machine.'],
  ['tag:<tag>', 'Machines with that tag.'],
  ['node:<name>', 'One machine, by its name.'],
  ['user:<email>', "That person's untagged SSO machines."],
  ['group:<name>', 'People in a group. Only in src, members and tag_owners.'],
  ['agent:<name>', 'Software with an agent token. Only in src of auto_approvers.access.'],
  ['host:<name>', 'A prefix named in hosts, behind a subnet router. In src: machines of that LAN (the router needs LAN ingress).'],
  ['10.0.0.0/8', 'A CIDR behind a subnet router (IPv6 too in dst). In src: LAN machines opening connections into the mesh.'],
  ['src LAN → dst LAN', "Site to site: from one router's LAN to another's, one direction per rule, IPv4."],
  ['autogroup:internet', 'dst only: the internet through exit nodes.'],
]

// Drafts survive leaving the page or switching networks (until reload).
const drafts = new Map<string, { text: string; base: Base }>()

interface Base {
  /** The network this base (and the draft built on it) belongs to. */
  network: string
  version: number
  text: string
}

type Result =
  | { kind: 'parse'; message: string; offset: number | null }
  | { kind: 'validate' | 'save' | 'rollback'; ok: boolean; title: string; detail?: string; validation?: AclValidation; tests: AclTest[]; warnings?: Warning[] }
  | { kind: 'error'; message: string }

const pretty = (d: AclDocument) => JSON.stringify(d, null, 2) + '\n'

function author(a: string): string {
  if (!a) return '—'
  if (a.startsWith('user:')) return a.slice(5)
  if (a.startsWith('token:')) return `API token ${a.slice(6)}`
  return a
}

function message(e: unknown): string {
  if (e instanceof ApiError && e.code && ERROR_HINT[e.code]) return `${e.message}. ${ERROR_HINT[e.code]}`
  return e instanceof Error ? e.message : String(e)
}

/** A readable reason for a failed load (scoped token, server without ACLs…). */
function explain(e: unknown, network: string): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return `This API token can't manage the policy of ${network}. A network-scoped token only reaches its own network.`
    if (e.status === 404 && e.code !== 'not_found') return "This server doesn't offer ACL policies."
    if (e.status === 404) return `${e.message}. The network may have been deleted, or this server doesn't offer ACL policies.`
    if (e.status === 501) return "This server doesn't support ACL policies."
  }
  return message(e)
}

/** Parses JSON, or tells where it broke. */
function parse(text: string): { doc: AclDocument } | { message: string; offset: number | null } {
  try {
    const doc = JSON.parse(text)
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { message: 'The policy must be a JSON object { … }.', offset: 0 }
    return { doc }
  } catch (e) {
    const msg = message(e)
    const lc = /line (\d+) column (\d+)/.exec(msg)
    let offset: number | null = null
    if (lc) offset = offsetOf(text, +lc[1], +lc[2])
    else {
      const p = /position (\d+)/.exec(msg)
      if (p) offset = +p[1]
    }
    return { message: msg.replace(/^JSON\.parse: /, ''), offset }
  }
}

function offsetOf(text: string, line: number, col: number): number {
  let off = 0
  for (let l = 1; l < line; l++) {
    const nl = text.indexOf('\n', off)
    if (nl < 0) break
    off = nl + 1
  }
  return off + col - 1
}

const lineOf = (text: string, offset: number) => text.slice(0, offset).split('\n').length

/**
 * Where each value of a (valid) JSON text starts, keyed by the server's
 * validation paths: `rules[1].dst[0]`, `groups.group:eng[0]`.
 */
function locate(text: string): Map<string, number> {
  const out = new Map<string, number>()
  let i = 0
  const ws = () => {
    while (i < text.length && /\s/.test(text[i])) i++
  }
  const str = (): string => {
    const s = i++
    while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1
    i++
    return JSON.parse(text.slice(s, i))
  }
  const val = (path: string) => {
    ws()
    if (!out.has(path)) out.set(path, i)
    const c = text[i]
    if (c === '{') {
      i++
      ws()
      if (text[i] === '}') return void i++
      for (;;) {
        ws()
        const at = i
        const k = str()
        const p = path ? `${path}.${k}` : k
        out.set(p, at)
        ws()
        i++ // ':'
        val(p)
        ws()
        if (text[i++] !== ',') return
      }
    }
    if (c === '[') {
      i++
      ws()
      if (text[i] === ']') return void i++
      for (let n = 0; ; n++) {
        val(`${path}[${n}]`)
        ws()
        if (text[i++] !== ',') return
      }
    }
    if (c === '"') return void str()
    while (i < text.length && !/[\s,\]}]/.test(text[i])) i++
  }
  try {
    val('')
  } catch {
    /* half-typed text: keep what was found */
  }
  return out
}

/** Offset of a validation error in the text, or of its nearest parent. */
function find(text: string, map: Map<string, number>, path: string, msg: string): number | null {
  if (!path) {
    const f = /unknown field "([^"]+)"/.exec(msg)
    if (f) {
      const at = text.indexOf(`"${f[1]}"`)
      if (at >= 0) return at
    }
    return null
  }
  let p = path
  while (p) {
    const at = map.get(p)
    if (at !== undefined) return at
    const cut = p.replace(/(\[\d+\]|\.[^.[\]]*)$/, '')
    if (cut === p) break
    p = cut
  }
  return null
}

const ports = (p: AclPair) => (p.all ? 'all ports' : p.ports.join(', '))

/** The tests of a (possibly half-valid) document, for labelling test results. */
const testsOf = (d: AclDocument | null | undefined): AclTest[] => (Array.isArray(d?.tests) ? d.tests : [])

export function Policy(props: ViewProps) {
  const { network, now } = props
  const canWrite = useCan()('policy:write')
  const path = `${net(network.name)}/acl`

  const [current, setCurrent] = useState<Acl | null>(null)
  const [loadErr, setLoadErr] = useState<string>()
  const [base, setBase] = useState<Base | null>(null)
  const [draft, setDraft] = useState('')
  const [viewing, setViewing] = useState<{ version: number; acl?: Acl; error?: string } | null>(null)
  const [result, setResult] = useState<Result | null>(null)
  const [busy, setBusy] = useState<null | 'validate' | 'save' | 'rollback'>(null)
  const [saved, setSaved] = useState(0)
  const [mode, setTab] = useState<'edit' | 'diff'>('edit')
  // A reader has no changes of their own to preview, only old versions to compare.
  const tab = canWrite || viewing ? mode : 'edit'
  const pendingJump = useRef<number | null>(null)
  const ta = useRef<HTMLTextAreaElement>(null)
  const gutter = useRef<HTMLDivElement>(null)
  const escaped = useRef(false)
  const resultBox = useRef<HTMLDivElement>(null)
  // The network on screen: answers for a network we already left are dropped.
  const netRef = useRef(network.name)
  netRef.current = network.name

  const dirty = !!base && draft !== base.text
  const dirtyRef = useRef(dirty)
  dirtyRef.current = dirty

  const versions = useLoad(() => req<{ data: Acl[] }>('GET', `${path}/versions`).then((r) => r.data), [path, props.tick, saved])

  function adopt(acl: Acl, name = network.name) {
    const text = pretty(acl.document)
    setBase({ network: name, version: acl.version, text })
    setDraft(text)
  }

  async function fetchCurrent(adoptIfClean: boolean) {
    const name = network.name
    try {
      const { data } = await request<Acl>('GET', path)
      if (netRef.current !== name) return null
      setCurrent(data)
      setLoadErr(undefined)
      if (adoptIfClean && !dirtyRef.current) adopt(data, name)
      return data
    } catch (e) {
      if (netRef.current !== name) return null
      setLoadErr(explain(e, name))
      return null
    }
  }

  // New network: restore its draft, if any, then load the policy in force.
  useEffect(() => {
    const kept = drafts.get(network.name)
    escaped.current = false
    setCurrent(null)
    setLoadErr(undefined)
    setViewing(null)
    setResult(null)
    setBase(kept?.base ?? null)
    setDraft(kept?.text ?? '')
    dirtyRef.current = !!kept && kept.text !== kept.base.text
    void fetchCurrent(true)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network.name])

  // Live events (acl.updated…): follow the server unless there are edits.
  const firstTick = useRef(true)
  useEffect(() => {
    if (firstTick.current) {
      firstTick.current = false
      return
    }
    void fetchCurrent(true)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.tick])

  useEffect(() => {
    // Only a base of this network: right after a switch the state still holds the previous one.
    if (base && base.network === network.name) drafts.set(network.name, { text: draft, base })
  }, [network.name, draft, base])

  const parsed = useMemo(() => parse(draft), [draft])
  const doc = 'doc' in parsed ? parsed.doc : null
  const stale = !!current && !!base && current.version !== base.version

  // Lines with a problem, for the gutter.
  const badLines = useMemo(() => {
    const out = new Set<number>()
    if (!result || viewing) return out
    if (result.kind === 'parse' && result.offset !== null) out.add(lineOf(draft, result.offset))
    if ((result.kind === 'validate' || result.kind === 'save' || result.kind === 'rollback') && result.validation) {
      const map = locate(draft)
      for (const e of result.validation.errors) {
        const at = find(draft, map, e.path, e.message)
        if (at !== null) out.add(lineOf(draft, at))
      }
      for (const t of result.validation.tests) {
        if (t.passed) continue
        const at = map.get(`tests[${t.index}]`)
        if (at !== undefined) out.add(lineOf(draft, at))
      }
    }
    return out
  }, [result, draft, viewing])

  function jump(offset: number | null) {
    if (offset === null || viewing) return
    // The editor is not mounted while the diff is shown: switch back first.
    if (tab !== 'edit') {
      pendingJump.current = offset
      setTab('edit')
      return
    }
    const el = ta.current
    if (!el) return
    const start = draft.lastIndexOf('\n', offset - 1) + 1
    const nl = draft.indexOf('\n', offset)
    el.focus()
    el.setSelectionRange(start, nl < 0 ? draft.length : nl)
    el.scrollTop = Math.max(0, (lineOf(draft, offset) - 5) * LINE_H)
  }

  useEffect(() => {
    if (tab !== 'edit' || pendingJump.current === null) return
    const at = pendingJump.current
    pendingJump.current = null
    jump(at)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  function jumpPath(p: string, msg = '') {
    jump(find(draft, locate(draft), p, msg))
  }

  /** Edits through the browser so undo (⌘Z) keeps working. */
  function insert(text: string) {
    const el = ta.current
    if (!el) return
    el.focus()
    const done = text ? document.execCommand('insertText', false, text) : document.execCommand('delete')
    if (!done) {
      const { selectionStart: s, selectionEnd: e } = el
      setDraft(draft.slice(0, s) + text + draft.slice(e))
      requestAnimationFrame(() => el.setSelectionRange(s + text.length, s + text.length))
    }
  }

  function onKey(e: KeyboardEvent<HTMLTextAreaElement>) {
    const el = e.currentTarget
    const mod = e.metaKey || e.ctrlKey
    if (mod && e.key === 'Enter') {
      e.preventDefault()
      void validate()
      return
    }
    if (!canWrite) return
    if (mod && e.key === 's') {
      e.preventDefault()
      void save()
      return
    }
    if (e.key === 'Escape') {
      escaped.current = true
      return
    }
    if (e.key === 'Tab' && !escaped.current && !mod && !e.altKey) {
      e.preventDefault()
      const start = draft.lastIndexOf('\n', el.selectionStart - 1) + 1
      if (e.shiftKey) {
        const n = draft.startsWith('  ', start) ? 2 : draft.startsWith(' ', start) ? 1 : 0
        if (n) {
          el.setSelectionRange(start, start + n)
          insert('')
        }
      } else insert('  ')
      return
    }
    if (e.key === 'Enter' && !e.shiftKey && !mod) {
      const line = draft.slice(draft.lastIndexOf('\n', el.selectionStart - 1) + 1, el.selectionStart)
      let indent = /^ */.exec(line)![0]
      if (/[[{]\s*$/.test(line)) indent += '  '
      e.preventDefault()
      insert('\n' + indent)
      return
    }
    escaped.current = false
  }

  function snapshotTests(): AclTest[] {
    return testsOf(doc)
  }

  function checkParse(): AclDocument | null {
    if ('doc' in parsed) return parsed.doc
    setResult({ kind: 'parse', message: parsed.message, offset: parsed.offset })
    jump(parsed.offset)
    return null
  }

  // The result shows below the editor, usually off screen: bring it into view.
  useEffect(() => {
    const el = resultBox.current
    if (!result || !el) return
    const fits = el.offsetHeight < window.innerHeight - 48
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    el.scrollIntoView({ block: fits ? 'nearest' : 'start', behavior: still ? 'auto' : 'smooth' })
  }, [result])

  async function validate() {
    if (viewing || busy) return
    const d = checkParse()
    if (!d) return
    setBusy('validate')
    try {
      const v = await req<AclValidation>('POST', `${path}/validate`, d)
      if (netRef.current !== network.name) return
      setResult({
        kind: 'validate',
        ok: v.valid,
        title: v.valid ? 'Valid. Every test passes.' : v.errors.length ? 'Not valid' : 'Some tests fail',
        validation: v,
        tests: testsOf(d),
        warnings: v.warnings,
      })
    } catch (e) {
      setResult({ kind: 'error', message: explain(e, network.name) })
    } finally {
      setBusy(null)
    }
  }

  async function save() {
    if (!canWrite || viewing || busy || !base || !dirty || stale) return
    const d = checkParse()
    if (!d) return
    setBusy('save')
    try {
      const { data } = await request<Acl>('PUT', path, { body: d, headers: { 'If-Match': `"v${base.version}"` } })
      if (netRef.current !== network.name) return
      const same = data.version === base.version
      setCurrent(data)
      adopt(data)
      setSaved((n) => n + 1)
      props.onChanged()
      setResult({
        kind: 'save',
        ok: true,
        title: same ? `No changes: the document is identical to v${data.version}.` : `Saved as v${data.version}. Every machine's map was updated.`,
        tests: [],
        warnings: data.warnings,
      })
    } catch (e) {
      if (netRef.current !== network.name) return
      if (e instanceof ApiError && e.status === 412) {
        // Someone else saved: the banner above the editor offers to load it.
        await fetchCurrent(false)
        setSaved((n) => n + 1)
        setResult(null)
        return
      }
      if (e instanceof ApiError && e.status === 422 && e.body?.validation) {
        setResult({
          kind: 'save',
          ok: false,
          title: e.code === 'acl_test_failed' ? 'Not saved: some tests fail' : 'Not saved: the policy is not valid',
          detail: message(e),
          validation: e.body.validation,
          tests: snapshotTests(),
        })
        return
      }
      setResult({ kind: 'error', message: explain(e, network.name) })
    } finally {
      setBusy(null)
    }
  }

  async function view(version: number | null) {
    setResult(null)
    if (version === null) return setViewing(null)
    setViewing({ version })
    try {
      const acl = await req<Acl>('GET', `${path}/versions/${version}`)
      setViewing((v) => (v?.version === version ? { version, acl } : v))
    } catch (e) {
      setViewing((v) => (v?.version === version ? { version, error: explain(e, network.name) } : v))
    }
  }

  async function openInEditor(acl: Acl) {
    if (!base) return
    if (dirty && !(await ask({ title: 'Replace your unsaved changes?', body: `The editor loads the document of v${acl.version}.`, action: 'Replace', danger: true }))) return
    setViewing(null)
    setResult(null)
    setDraft(pretty(acl.document))
  }

  async function rollback(version: number, versionTests?: AclTest[]) {
    if (!current || busy) return
    const lost = dirty ? ' Your unsaved changes in the editor will be discarded.' : ''
    if (!(await ask({ title: `Roll back ${network.name} to v${version}?`, body: `This saves its document as v${current.version + 1}; its tests run again.${lost}`, action: 'Roll back', danger: true }))) return
    setBusy('rollback')
    try {
      const acl = await req<Acl>('POST', `${path}/rollback`, { version })
      if (netRef.current !== network.name) return
      setCurrent(acl)
      adopt(acl)
      setViewing(null)
      setSaved((n) => n + 1)
      props.onChanged()
      setResult({ kind: 'rollback', ok: true, title: `Rolled back: v${acl.version} has the document of v${version}.`, tests: [], warnings: acl.warnings })
    } catch (e) {
      if (netRef.current !== network.name) return
      if (e instanceof ApiError && e.status === 422 && e.body?.validation) {
        const tests = versionTests ?? testsOf(viewing?.version === version ? viewing.acl?.document : undefined)
        setResult({ kind: 'rollback', ok: false, title: `Not rolled back: v${version} no longer passes`, detail: e.message, validation: e.body.validation, tests })
      } else setResult({ kind: 'error', message: explain(e, network.name) })
    } finally {
      setBusy(null)
    }
  }

  async function discard() {
    if (!current || !(await ask({ title: 'Discard your unsaved changes?', action: 'Discard', danger: true }))) return
    adopt(current)
    setResult(null)
  }

  if (loadErr && !current) {
    return (
      <div className="view">
        <PageHeader title="Policy" description={`The access control policy of ${network.name}.`} />
        <Empty>{loadErr}</Empty>
      </div>
    )
  }

  const list = versions.data ?? []
  const text = viewing ? (viewing.acl ? pretty(viewing.acl.document) : '') : draft
  const lines = text.split('\n').length
  const shownDoc = viewing ? viewing.acl?.document : (doc ?? current?.document)
  const ruleCount = Array.isArray(shownDoc?.rules) ? shownDoc.rules.length : 0
  const approvals = autoApprovals(shownDoc)
  const empty = !!current && current.version === 0
  const loading = !base

  return (
    <div className="view">
      <PageHeader
        title="Policy"
        description={`Who can reach what in ${network.name}, who may enroll machines by SSO and who owns each tag.`}
      />

      {network.policy === 'open' && (
        <div className="notice warn policy-banner" role="note">
          <AlertTriangle {...ICON} aria-hidden="true" />
          <span>
            <strong>Rules are not enforced.</strong> {network.name} is an open network, so every machine already reaches every
            other. Rules are stored and tested, and apply once the network's policy is <em>grants</em>. Members and tag owners
            do apply.
          </span>
        </div>
      )}

      <ListToolbar
        action={
          viewing ? (
            <>
              {canWrite && viewing.acl && (
                <button className="btn" onClick={() => openInEditor(viewing.acl!)}>
                  <FileInput {...ICON} aria-hidden="true" />
                  Open in editor
                </button>
              )}
              {canWrite && current && viewing.version !== current.version && (
                <button className="btn primary" disabled={!!busy} onClick={() => void rollback(viewing.version, testsOf(viewing.acl?.document))}>
                  <RotateCcw {...ICON} aria-hidden="true" />
                  {busy === 'rollback' ? 'Rolling back…' : `Roll back to v${viewing.version}`}
                </button>
              )}
            </>
          ) : (
            <>
              {dirty && (
                <button className="btn" onClick={discard}>
                  Discard
                </button>
              )}
              <button className="btn" disabled={loading || !!busy} onClick={() => void validate()} title="Validate (⌘↵)">
                <ShieldCheck {...ICON} aria-hidden="true" />
                {busy === 'validate' ? 'Validating…' : 'Validate'}
              </button>
              {canWrite && (
                <button className="btn primary" disabled={loading || !dirty || stale || !!busy} onClick={() => void save()} title="Save (⌘S)">
                  <Save {...ICON} aria-hidden="true" />
                  {busy === 'save' ? 'Saving…' : 'Save'}
                </button>
              )}
            </>
          )
        }
      >
        <Select
          variant="filter"
          className="policy-version-select"
          label="Version shown"
          value={viewing ? String(viewing.version) : 'draft'}
          onChange={(v) => void view(v === 'draft' ? null : Number(v))}
          options={[
            { value: 'draft', label: dirty ? 'Editor (unsaved changes)' : canWrite ? 'Editor' : 'Policy in force' },
            ...list.map((v) => ({
              value: String(v.version),
              label: `v${v.version}${v.version === current?.version ? ' (current)' : ''} · ${author(v.author)} · ${rel(v.created_at, now)}`,
            })),
          ]}
        />
        {viewing ? (
          <span className="status policy-muted">Viewing v{viewing.version}, read-only</span>
        ) : dirty ? (
          <span className="status policy-amber">Unsaved changes</span>
        ) : current ? (
          <span className="status policy-muted">{current.version ? `Saved · v${current.version}` : 'No policy saved'}</span>
        ) : null}
      </ListToolbar>
      <CountPill n={ruleCount} one="rule" many="rules" />

      <div className="policy-layout">
        <div className="policy-main">
          {stale && dirty && !viewing && (
            <div className="notice danger policy-banner" role="alert">
              <AlertTriangle {...ICON} aria-hidden="true" />
              <span>
                Someone else saved <strong>v{current!.version}</strong> ({author(current!.author)}) while you were editing v
                {base!.version}. Saving would overwrite it, so it is blocked. Copy your changes, then load the latest version.
              </span>
              <span className="policy-banner-actions">
                <CopyButton text={draft} />
                <button className="btn" onClick={() => current && (adopt(current), setResult(null))}>
                  Load v{current!.version}
                </button>
              </span>
            </div>
          )}

          {empty && !viewing && !dirty && (
            <div className="section policy-start">
              <h2>No policy yet</h2>
              <p className="soft">
                {network.policy === 'open'
                  ? 'Until you save one, nobody may enroll machines by SSO. Rules are stored but only apply once the network uses grants. A policy has:'
                  : 'Until you save one, nobody may enroll machines by SSO and only grants open connections. A policy has:'}
              </p>
              <dl className="kv">
                <dt>groups</dt>
                <dd>Named sets of people: "group:admins" → ["user:alice@example.com"].</dd>
                <dt>tag_owners</dt>
                <dd>Who may put a tag on a machine they enroll by SSO.</dd>
                <dt>members</dt>
                <dd>Who may enroll machines by SSO at all.</dd>
                <dt>rules</dt>
                <dd>Allow src → dst on ports (or all_ports). Anything not allowed is closed.</dd>
                <dt>auto_approvers</dt>
                <dd>Routes and access requests approved without asking anybody.</dd>
                <dt>tests</dt>
                <dd>Expected allow/deny checks. A policy whose tests fail is never saved.</dd>
              </dl>
              {canWrite && (
                <div>
                  <button className="btn primary" onClick={() => setDraft(TEMPLATE)}>
                    <Sparkles {...ICON} aria-hidden="true" />
                    Start from a template
                  </button>
                </div>
              )}
            </div>
          )}

          {!loading && !viewing?.error && (
            <div className="policy-tabs" role="tablist" aria-label="Editor mode">
              <button role="tab" aria-selected={tab === 'edit'} className={`policy-tab${tab === 'edit' ? ' on' : ''}`} onClick={() => setTab('edit')}>
                {viewing || !canWrite ? <Eye {...ICON} aria-hidden="true" /> : <Pencil {...ICON} aria-hidden="true" />}
                {viewing ? `View v${viewing.version}` : canWrite ? 'Edit file' : 'View file'}
              </button>
              {(canWrite || viewing) && (
                <button role="tab" aria-selected={tab === 'diff'} className={`policy-tab${tab === 'diff' ? ' on' : ''}`} onClick={() => setTab('diff')}>
                  <FileDiff {...ICON} aria-hidden="true" />
                  Preview changes
                  {!viewing && dirty && <span className="policy-tab-dot" aria-label="unsaved changes" />}
                </button>
              )}
            </div>
          )}

          {viewing?.error ? (
            <Empty>{viewing.error}</Empty>
          ) : loading ? (
            <Empty>Loading…</Empty>
          ) : tab === 'diff' ? (
            viewing ? (
              viewing.acl && current ? (
                <PolicyDiff
                  before={pretty(current.document)}
                  after={pretty(viewing.acl.document)}
                  beforeLabel={`v${current.version} (current)`}
                  afterLabel={`v${viewing.version}${viewing.version === current.version ? ' (current)' : ''}`}
                />
              ) : (
                <Empty>Loading…</Empty>
              )
            ) : (
              <PolicyDiff
                before={base!.text}
                after={draft}
                beforeLabel={base!.version ? `v${base!.version} (saved)` : 'No policy saved'}
                afterLabel="Your changes"
              />
            )
          ) : (
            <div className={`policy-editor${viewing || !canWrite ? ' readonly' : ''}`}>
              <div className="policy-gutter" ref={gutter} aria-hidden="true">
                {Array.from({ length: lines }, (_, i) => (
                  <div key={i} className={badLines.has(i + 1) ? 'bad' : undefined}>
                    {i + 1}
                  </div>
                ))}
              </div>
              <textarea
                ref={ta}
                className="policy-text"
                aria-label={viewing ? `Policy version ${viewing.version} (read-only)` : 'Policy document (JSON)'}
                value={viewing && !viewing.acl ? 'Loading…' : text}
                readOnly={!!viewing || !canWrite}
                spellCheck={false}
                autoCapitalize="off"
                autoComplete="off"
                wrap="off"
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={viewing ? undefined : onKey}
                onScroll={(e) => {
                  if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop
                }}
              />
            </div>
          )}
          {canWrite && !viewing && tab === 'edit' && (
            <p className="hint policy-hint">
              Strict JSON. Tab indents, Shift+Tab outdents, Esc then Tab leaves the editor. ⌘S saves, ⌘↵ validates.
            </p>
          )}

          {result && (
            <div ref={resultBox} style={{ scrollMargin: 24 }}>
              <ResultCard result={result} onClose={() => setResult(null)} onJump={jumpPath} onJumpOffset={jump} />
            </div>
          )}
        </div>

        <aside className="policy-side">
          <section className="section">
            <h2>History</h2>
            {versions.error ? (
              <p className="error" role="alert">{versions.error}</p>
            ) : list.length === 0 ? (
              <p className="muted small">{versions.loading ? 'Loading…' : 'No versions yet. Every save creates one.'}</p>
            ) : (
              <div className="policy-history">
                {list.map((v) => (
                  <div key={v.version} className={`policy-version${viewing?.version === v.version ? ' on' : ''}`}>
                    <button className="policy-version-main" onClick={() => void view(v.version)} aria-label={`View v${v.version}`}>
                      <span className="policy-version-head">
                        <strong>v{v.version}</strong>
                        {v.version === current?.version && <span className="tint green">Current</span>}
                      </span>
                      <span className="policy-version-sub" title={v.created_at ? new Date(v.created_at).toLocaleString() : ''}>
                        <span>{author(v.author)}</span>
                        <span>{rel(v.created_at, now)}</span>
                      </span>
                    </button>
                    <RowMenu
                      label={`Actions for v${v.version}`}
                      actions={[
                        { label: 'View', icon: Eye, onSelect: () => void view(v.version) },
                        ...(canWrite ? [{ label: 'Open in editor', icon: FileInput, onSelect: () => openInEditor(v) }] : []),
                        ...(canWrite && v.version !== current?.version
                          ? [{ label: `Roll back to v${v.version}`, icon: RotateCcw, danger: true, onSelect: () => void rollback(v.version, testsOf(v.document)) }]
                          : []),
                      ]}
                    />
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="section">
            <h2>Automatic access</h2>
            <p className="muted small">
              {approvals.length
                ? 'Access requests that fit one of these are approved at once, without asking anybody.'
                : 'Somebody has to approve every access request. To approve some at once, add rules with src, dst, ports and max_ttl to auto_approvers.access.'}
            </p>
            {approvals.length > 0 && (
              <dl className="policy-help">
                {approvals.map((a, i) => (
                  <div key={i}>
                    <dt>
                      <code>
                        {a.src.join(', ')} → {a.dst.join(', ')}
                      </code>
                    </dt>
                    <dd>
                      {a.ports.length === 1 ? 'Port' : 'Ports'} {a.ports.join(', ') || '—'}, up to {a.max_ttl || '—'}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </section>

          <section className="section">
            <h2>Selectors</h2>
            <dl className="policy-help">
              {SELECTORS.map(([s, d]) => (
                <div key={s}>
                  <dt>
                    <code>{s}</code>
                  </dt>
                  <dd>{d}</dd>
                </div>
              ))}
            </dl>
            <p className="muted small">
              Rules are one-way and cover TCP and UDP. Machines that joined with a join key never match the policy.
            </p>
            {canWrite && <InsertChips
              title="Tags in this network"
              items={[...new Set(props.machines.flatMap((m) => m.tags))].sort().map((t) => `tag:${t}`)}
              disabled={!!viewing || loading}
              onInsert={(s) => insert(`"${s}"`)}
            />}
            {canWrite && <InsertChips
              title="Machines"
              items={props.machines.map((m) => `node:${m.name}`).sort().slice(0, 40)}
              disabled={!!viewing || loading}
              onInsert={(s) => insert(`"${s}"`)}
            />}
          </section>
        </aside>
      </div>
    </div>
  )
}

function InsertChips(props: { title: string; items: string[]; disabled: boolean; onInsert: (s: string) => void }) {
  if (!props.items.length) return null
  return (
    <div className="policy-chips">
      <span className="section-label">{props.title}</span>
      <div className="tags">
        {props.items.map((s) => (
          <button
            key={s}
            className="policy-chip"
            disabled={props.disabled}
            onClick={() => props.onInsert(s)}
            title={`Insert "${s}" at the cursor`}
            aria-label={`Insert ${s} at the cursor`}
          >
            {s}
          </button>
        ))}
      </div>
    </div>
  )
}

function ResultCard(props: {
  result: Result
  onClose: () => void
  onJump: (path: string, msg?: string) => void
  onJumpOffset: (offset: number | null) => void
}) {
  const r = props.result
  const close = (
    <button className="icon-btn policy-close" aria-label="Dismiss result" onClick={props.onClose}>
      <X {...ICON} aria-hidden="true" />
    </button>
  )

  if (r.kind === 'error' || r.kind === 'parse') {
    return (
      <section className="section policy-result" aria-live="polite">
        <div className="policy-result-head">
          <span className="verdict no">{r.kind === 'parse' ? 'Not valid JSON' : 'Something went wrong'}</span>
          {close}
        </div>
        {r.kind === 'parse' ? (
          <button className="policy-problem" onClick={() => props.onJumpOffset(r.offset)}>
            <span className="error">{r.message}</span>
          </button>
        ) : (
          <p className="error">{r.message}</p>
        )}
      </section>
    )
  }

  const v = r.validation
  const warnings = (r.warnings ?? v?.warnings ?? []).filter((w) => w.code !== 'acl_not_enforced')
  return (
    <section className="section policy-result" aria-live="polite">
      <div className="policy-result-head">
        <span className={`verdict ${r.ok ? 'ok' : 'no'}`}>{r.title}</span>
        {close}
      </div>
      {r.detail && !v?.errors.length && !v?.tests.some((t) => !t.passed) && <p className="error">{r.detail}</p>}

      {!!v?.errors.length && (
        <div className="policy-block">
          <span className="section-label">Errors</span>
          {v.errors.map((e, i) => (
            <button key={i} className="policy-problem" onClick={() => props.onJump(e.path, e.message)}>
              <code>{e.path || 'document'}</code>
              <span className="error">{e.message}</span>
            </button>
          ))}
        </div>
      )}

      {!!v?.tests.length && (
        <div className="policy-block">
          <span className="section-label">
            Tests {v.tests.filter((t) => t.passed).length}/{v.tests.length} passed
          </span>
          {v.tests.map((t) => {
            const test = r.tests[t.index]
            return (
              <button key={t.index} className="policy-problem" onClick={() => props.onJump(`tests[${t.index}]`)}>
                {t.passed ? (
                  <CheckCircle2 {...ICON} color="var(--success-solid)" aria-label="Passed" />
                ) : (
                  <XCircle {...ICON} color="var(--danger-solid)" aria-label="Failed" />
                )}
                <code>tests[{t.index}]</code>
                {test ? (
                  <span className="soft">
                    {test.from} → {test.to}:{test.port} expects {test.expect}
                    {!t.passed && <span className="error">, got {t.got}</span>}
                  </span>
                ) : (
                  <span className="soft">got {t.got}</span>
                )}
              </button>
            )
          })}
        </div>
      )}

      {r.kind === 'validate' && v && v.valid && (
        <>
          <PairList label="Access gained" pairs={v.diff.added} sign="+" />
          <PairList label="Access lost" pairs={v.diff.removed} sign="−" />
          {v.diff.added.length === 0 && v.diff.removed.length === 0 && (
            <p className="muted small">No change for the machines online now.</p>
          )}
          {v.isolated_nodes.length > 0 && (
            <div className="policy-block">
              <span className="section-label">Machines left with no peer</span>
              <div className="tags">
                {v.isolated_nodes.map((n) => (
                  <span key={n} className="tag">
                    {n}
                  </span>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {warnings.map((w, i) => (
        <p key={i} className="policy-warning">
          <AlertTriangle {...ICON} aria-hidden="true" />
          {w.message}
          {WARNING_HINT[w.code] && <span className="muted"> {WARNING_HINT[w.code]}</span>}
        </p>
      ))}
    </section>
  )
}

/** What to do about a warning the server gives (its message says what is wrong). */
const WARNING_HINT: Record<string, string> = {
  lan_src_unroutable:
    'No router offers that LAN right now: it needs a machine advertising the prefix with -lan-ingress, the route approved and the machine online. Until then the rule lets nothing in.',
}

/** Errors about LAN sources: the fix is on a router, not in the text. */
const ERROR_HINT: Record<string, string> = {
  lan_src_unroutable: 'A LAN source must lie inside an approved route of this network (Routes).',
  lan_overlap: 'The source and destination LANs of a site-to-site rule overlap; they must be different networks.',
  lan_ingress_not_advertised: 'The router must advertise the prefix as a route before offering LAN ingress for it.',
}

const PAIRS_SHOWN = 50

function PairList({ label, pairs, sign }: { label: string; pairs: AclPair[]; sign: string }) {
  const [all, setAll] = useState(false)
  if (!pairs.length) return null
  const shown = all ? pairs : pairs.slice(0, PAIRS_SHOWN)
  return (
    <div className="policy-block">
      <span className="section-label">
        {label} <span className="muted">{pairs.length}</span>
      </span>
      {shown.map((p, i) => (
        <div key={i} className={`policy-pair ${sign === '+' ? 'add' : 'del'}`}>
          <span className="policy-sign" aria-hidden="true">
            {sign}
          </span>
          <span>
            {p.from_node} → {p.to_node}
          </span>
          <span className="muted">{ports(p)}</span>
        </div>
      ))}
      {shown.length < pairs.length && (
        <button className="btn policy-more" onClick={() => setAll(true)}>
          Show {pairs.length - shown.length} more
        </button>
      )}
    </div>
  )
}
