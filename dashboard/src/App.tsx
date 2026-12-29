import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, ApiError, auth, UNAUTHORIZED, type Network, type Permission, type WhoAmI } from './api'
import {
  Laptop,
  Monitor,
  Route as RouteIcon,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  Users as UsersIcon,
  type LucideIcon,
} from 'lucide-react'
import { ICON, LoadError, Logo, PageTabs, UpdateDot, WaitingCount, type ListLoad } from './components/ui'
import { UpdateCard } from './components/UpdateCard'
import { UserMenu } from './components/UserMenu'
import { useEvents, useLoad, useNow, useTitle } from './hooks'
import { CanContext, canOf, isAdmin, type Can } from './permissions'
import { AccessView } from './views/AccessView'
import { Activity } from './views/Activity'
import { AddMachine } from './views/AddMachine'
import { Account } from './views/Account'
import { AcceptInvite, AuthLayout, ResetPassword, Setup, SignIn } from './views/Auth'
import { AuthKeys } from './views/AuthKeys'
import { MachinePage } from './views/MachinePage'
import { Machines } from './views/Machines'
import { MyAccess, MyMachines } from './views/Mine'
import { explainUsersError, Users } from './views/Users'
import { ApiTokens } from './views/ApiTokens'
import { Dns } from './views/Dns'
import { CreateNetwork, NetworkGeneral } from './views/NetworkGeneral'
import { Policy } from './views/Policy'
import { Roles } from './views/Roles'
import { Routes } from './views/Routes'
import { ServerInfo } from './views/ServerInfo'
import type { ViewProps } from './views/types'
import { Webhooks } from './views/Webhooks'

/** One page of the dashboard; its URL is #/<page>. */
type View =
  | 'account' | 'my-machines' | 'my-access' | 'machines' | 'keys' | 'access' | 'policy' | 'users' | 'roles' | 'routes' | 'dns'
  | 'activity' | 'general' | 'tokens' | 'webhooks' | 'server'
/** `needs` is the permission that opens the page; `title` names it in the browser tab when the label alone is vague. */
type Page = { id: View; label: string; title?: string; needs?: Permission | 'admin' }
type Section = { id: string; label: string; icon: LucideIcon; pages: Page[] }
/** What every local account has; admins find the same in the other sections. */
const PERSONAL: Section[] = [
  { id: 'my-machines', label: 'My machines', icon: Laptop, pages: [{ id: 'my-machines', label: 'My machines' }] },
  { id: 'my-access', label: 'My access', icon: Shield, pages: [{ id: 'my-access', label: 'My access' }] },
]
/** Opened from the person's name; not in the list. */
const ACCOUNT: Section = { id: 'account', label: 'Account', icon: Laptop, pages: [{ id: 'account', label: 'Account' }] }
/** The sidebar holds sections; a section's pages are tabs in the top bar. */
const SECTIONS: Section[] = [
  {
    id: 'machines',
    label: 'Machines',
    icon: Monitor,
    pages: [
      { id: 'machines', label: 'Machines', needs: 'machines:read' },
      { id: 'keys', label: 'Auth keys', needs: 'auth_keys:read' },
    ],
  },
  {
    id: 'access',
    label: 'Access',
    icon: ShieldCheck,
    pages: [
      { id: 'policy', label: 'Policy', needs: 'policy:read' },
      { id: 'access', label: 'Temporary access', needs: 'access:read' },
    ],
  },
  {
    id: 'users',
    label: 'Users',
    icon: UsersIcon,
    pages: [
      { id: 'users', label: 'Users', needs: 'users:read' },
      { id: 'roles', label: 'Roles', needs: 'users:read' },
    ],
  },
  {
    id: 'routing',
    label: 'Routing',
    icon: RouteIcon,
    pages: [
      { id: 'routes', label: 'Routes', needs: 'routes:read' },
      { id: 'dns', label: 'DNS', needs: 'dns:read' },
    ],
  },
  {
    id: 'settings',
    label: 'Settings',
    icon: SettingsIcon,
    pages: [
      { id: 'general', label: 'General', title: 'Network settings', needs: 'settings:write' },
      { id: 'tokens', label: 'API tokens', needs: 'admin' },
      { id: 'webhooks', label: 'Webhooks', needs: 'webhooks:read' },
      { id: 'activity', label: 'Activity', needs: 'activity:read' },
      { id: 'server', label: 'Server', needs: 'server:read' },
    ],
  },
]

/** The sections this person has, each with the pages they may open; one left alone gives the section its name. */
function sectionsFor(who: WhoAmI, can: Can): Section[] {
  const admin = isAdmin(who)
  const open = (p: Page) => !p.needs || (p.needs === 'admin' ? admin : can(p.needs))
  return [...(who.user?.role && !admin ? PERSONAL : []), ...SECTIONS]
    .map((s) => ({ ...s, pages: s.pages.filter(open) }))
    .filter((s) => s.pages.length > 0)
    .map((s) => (s.pages.length === 1 ? { ...s, label: s.pages[0].label } : s))
}

/** #/<page>; #/machines/<mesh ip> is one machine's page (old links: <id>). */
/** `q` is the search of the machines list: #/machines?q=managedby:ana@example.com */
function routeFromHash(): { view: string; id?: string; q?: string } {
  const [path, search] = location.hash.replace(/^#\/?/, '').split('?')
  const [v, id] = path.split('/')
  if (v === 'settings') return { view: id || 'general' } // old links
  if (v === 'machines') return { view: v, id: id ? decodeURIComponent(id) : undefined, q: new URLSearchParams(search).get('q') ?? undefined }
  return { view: v }
}

/** Keeps : and @ readable in the link. */
const machinesHash = (q: string) => (q ? `#/machines?q=${encodeURIComponent(q).replace(/%3A/g, ':').replace(/%40/g, '@')}` : '#/machines')

type SignedIn = { state: 'loading' } | { state: 'out' } | { state: 'in'; who: WhoAmI } | { state: 'error'; message: string }

/** Paths outside the dashboard: links printed by the server. */
const AUTH_PATHS = ['/setup', '/invite', '/reset']

export function App() {
  const [path, setPath] = useState(location.pathname)
  const [session, setSession] = useState<SignedIn>({ state: 'loading' })
  const check = useCallback(() => {
    api.whoami().then(
      (who) => setSession({ state: 'in', who }),
      // Only a 401 means signed out; a 5xx or no network is not a reason
      // to ask for the password again.
      (err: unknown) =>
        setSession(
          err instanceof ApiError && err.status === 401
            ? { state: 'out' }
            : { state: 'error', message: err instanceof Error ? err.message : String(err) },
        ),
    )
  }, [])
  // A role changes while its holder has the panel open.
  const recheck = useCallback(() => {
    return api.whoami().then(
      (who) => setSession((s) => (s.state === 'in' && JSON.stringify(s.who) !== JSON.stringify(who) ? { state: 'in', who } : s)),
      () => {},
    )
  }, [])
  const signedOut = useCallback(() => {
    auth.clear()
    setSession({ state: 'out' })
  }, [])
  const signOut = useCallback(() => {
    api.signOut().catch(() => {}).finally(signedOut)
  }, [signedOut])
  useEffect(() => {
    if (!AUTH_PATHS.includes(location.pathname)) check()
    window.addEventListener(UNAUTHORIZED, signedOut)
    return () => window.removeEventListener(UNAUTHORIZED, signedOut)
  }, [check, signedOut])
  const enter = useCallback(() => {
    history.replaceState(null, '', '/')
    setPath('/')
    check()
  }, [check])

  if (path === '/setup') return <Titled title="Set up"><Setup onDone={enter} /></Titled>
  if (path === '/invite') return <Titled title="Accept invitation"><AcceptInvite onDone={enter} /></Titled>
  if (path === '/reset') return <Titled title="New password"><ResetPassword onDone={enter} /></Titled>
  if (session.state === 'loading') return <Splash />
  if (session.state === 'error') return <Titled title="Can't reach the server"><Unreachable message={session.message} onRetry={() => (setSession({ state: 'loading' }), check())} /></Titled>
  if (session.state === 'out') return <Titled title="Sign in"><SignIn onSignedIn={check} /></Titled>
  if (session.who.subject) return <Titled title="Agent token"><AgentToken subject={session.who.subject} onSignOut={signOut} /></Titled>
  return <Dashboard who={session.who} onSignOut={signOut} onRecheck={recheck} />
}

/** A screen outside the dashboard, with its name in the browser tab. */
function Titled({ title, children }: { title: string; children: ReactNode }) {
  useTitle(title)
  return children
}

/** While the panel asks who is signed in, or for the network: the mark, not a blank page. */
function Splash() {
  return (
    <div className="splash" role="status">
      <Logo size={28} />
      Loading…
    </div>
  )
}

/** The server did not answer whoami with 200 or 401: say so instead of asking to sign in. */
function Unreachable({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <AuthLayout>
      <h1>Can't reach the relnet server</h1>
      <p className="lead">You may still be signed in. Check that the server is running and try again.</p>
      <LoadError error={message} />
      <button type="button" className="btn primary" onClick={onRetry} autoFocus>
        Retry
      </button>
    </AuthLayout>
  )
}

/** An agent token pasted on the sign-in page: nothing in the panel is open to it. */
function AgentToken({ subject, onSignOut }: { subject: string; onSignOut: () => void }) {
  return (
    <AuthLayout>
      <form>
        <h1>This is an agent token</h1>
        <p className="lead">It belongs to {subject} and can only ask for access, so it does not open the panel.</p>
        <button type="button" className="btn primary" onClick={onSignOut} autoFocus>
          Sign in with something else
        </button>
      </form>
    </AuthLayout>
  )
}

/** What a list view needs to tell "loading" and "failed" from "empty". */
const loadOf = (l: { data?: unknown; error?: string; reload: () => void }): ListLoad => ({ pending: l.data === undefined, error: l.error, retry: l.reload })

function Dashboard({ who, onSignOut, onRecheck }: { who: WhoAmI; onSignOut: () => void; onRecheck: () => Promise<void> }) {
  const now = useNow(1000)
  const admin = isAdmin(who)
  const can = useMemo(() => canOf(who), [who])
  const sections = useMemo(() => sectionsFor(who, can), [who, can])
  const [route, setRoute] = useState(routeFromHash)
  // Anything else in the URL (or a page they may not see) is their first page.
  const section = route.view === 'account' && who.user?.role ? ACCOUNT : sections.find((s) => s.pages.some((p) => p.id === route.view)) ?? sections[0]
  const page = section.pages.find((p) => p.id === route.view) ?? section.pages[0]
  const view = page.id
  useEffect(() => {
    if (!route.view || route.view === view) return
    history.replaceState(null, '', `#/${view}`)
    setRoute({ view })
  }, [route.view, view])
  const [createAccess, setCreateAccess] = useState(false)
  const [createKey, setCreateKey] = useState(false)
  const [addMachine, setAddMachine] = useState(false)
  const [updatePending, setUpdatePending] = useState(false)

  useEffect(() => {
    const on = () => setRoute(routeFromHash())
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])
  const go = (v: View, id?: string) => {
    location.hash = id ? `/${v}/${encodeURIComponent(id)}` : `/${v}`
    setRoute({ view: v, id })
  }
  // A machine's URL is its mesh IP; callers pass its id.
  const openMachine = (id: string) => go('machines', machines.data?.find((m) => m.id === id)?.ip ?? id)

  // Role user has no permission at all: not even the network's settings.
  const some = admin || !!who.permissions?.length
  const networks = useLoad(() => (some ? api.networks() : Promise.resolve([])), [some])
  // A network-scoped token cannot create networks (403).
  const serverWide = who.network_id === null

  const nets = networks.data ?? []
  // One network per server: the panel always shows the first (a database
  // from before the limit may still hold several).
  const network: Network | undefined = nets[0]

  // Without a network in the query the log also has the server's own events
  // (users, roles); those of another network (a deleted one) are left out.
  const follows = can('activity:read')
  const log = useEvents(!!network && follows, serverWide && nets.length === 1 ? undefined : network?.name)
  const events = useMemo(() => log.events.filter((e) => !e.network_id || e.network_id === network?.id), [log.events, network?.id])

  // Lists reload on every new event; machines also every 15 s, since
  // last_seen_at moves without emitting events. Who may not read the events
  // gets every list on that timer.
  const [poll, setPoll] = useState(0)
  useEffect(() => {
    // First what they may do now: the lists are then asked for with it.
    const t = setInterval(() => void onRecheck().then(() => setPoll((p) => p + 1)), 15000)
    return () => clearInterval(t)
  }, [onRecheck])
  const tick = follows ? log.tick : poll
  const n = network?.name ?? ''
  // Before the network arrives a list is undefined (still loading), not empty.
  const list = <T,>(allowed: boolean, get: (n: string) => Promise<T[]>): Promise<T[] | undefined> =>
    !n ? Promise.resolve(undefined) : allowed ? get(n) : Promise.resolve([])
  const [seesMachines, seesAccess, seesKeys, seesUsers] = [can('machines:read'), can('access:read'), can('auth_keys:read'), can('users:read')]
  const machines = useLoad(() => list(seesMachines, api.machines), [n, tick, poll, seesMachines])
  const access = useLoad(() => list(seesAccess, api.access), [n, tick, seesAccess])
  const requests = useLoad(() => list(seesAccess, (n) => api.accessRequests(n, 'pending')), [n, tick, seesAccess])
  const keys = useLoad(() => list(seesKeys, api.authKeys), [n, tick, seesKeys])
  const users = useLoad(() => (seesUsers ? api.users().catch(explainUsersError) : Promise.resolve([])), [tick, seesUsers])
  const reloadAll = () => {
    networks.reload()
    machines.reload()
    access.reload()
    requests.reload()
    keys.reload()
    users.reload()
    void onRecheck()
  }

  const waiting = requests.data?.length ?? 0

  // After creating or deleting the network: just reload, there is only one.
  const selectNetwork = () => reloadAll()
  const vp: ViewProps | undefined = network && {
    network,
    networks: nets,
    admin,
    machines: machines.data ?? [],
    events,
    now,
    tick,
    onChanged: reloadAll,
    onOpenMachine: openMachine,
    onSelectNetwork: selectNetwork,
  }
  // Machines, Temporary access and Auth keys show their own list's error;
  // elsewhere a failed list still gets a banner.
  const ownList = view === 'machines' || view === 'access' || view === 'keys'
  const loadError = ownList ? undefined : machines.error ?? access.error ?? keys.error

  // First run: no dashboard until the server has its network.
  const firstRun = !!networks.data && !network && serverWide && admin
  const machine = view === 'machines' && route.id ? machines.data?.find((m) => m.ip === route.id || m.id === route.id) : undefined
  useTitle(firstRun ? 'Create your network' : (machine?.name ?? page.title ?? page.label))

  if (!networks.data && !networks.error) return <Splash />
  if (firstRun) {
    return (
      <CreateNetwork
        onCreated={() => {
          go('machines')
          reloadAll()
        }}
        onSignOut={onSignOut}
      />
    )
  }

  return (
    <CanContext.Provider value={can}>
    <div className="shell">
      <nav className="sidebar" aria-label="Main navigation">
        <div className="brand">
          <div className="brand-name">
            <Logo size={24} />
            <span>relnet</span>
          </div>
        </div>
        <div className="nav-list">
          {[sections.filter((x) => PERSONAL.some((p) => p.id === x.id)), sections.filter((x) => SECTIONS.some((p) => p.id === x.id))].map(
            (group, i) =>
              group.length > 0 && (
                <div className="nav-group" key={i}>
                  {group.map((x) => (
                    <button
                      key={x.id}
                      className={`nav${section.id === x.id ? ' on' : ''}`}
                      onClick={() => go(x.pages[0].id)}
                      aria-current={section.id === x.id ? 'page' : undefined}
                    >
                      <span className="nav-glyph">
                        <x.icon {...ICON} aria-hidden="true" />
                      </span>
                      <span className="nav-label">{x.label}</span>
                      {waiting > 0 && x.pages.some((p) => p.id === 'access') && <WaitingCount n={waiting} />}
                      {updatePending && x.pages.some((p) => p.id === 'server') && <UpdateDot />}
                    </button>
                  ))}
                </div>
              ),
          )}
        </div>
        <div className="side-foot">
          <UserMenu
            name={who.user ? who.user.name || who.user.email : serverWide ? 'Server admin' : (network?.name ?? 'relnet')}
            detail={who.user ? (who.user.name ? who.user.email : undefined) : serverWide ? 'Server token' : 'Network token'}
            onAccount={who.user?.role ? () => go('account') : undefined}
            onSignOut={onSignOut}
          />
        </div>
      </nav>

      <main className="main">
        <PageTabs.Provider value={section.pages.map((p) => ({ id: p.id, label: p.label, on: view === p.id, dot: updatePending && p.id === 'server', waiting: p.id === 'access' ? waiting : 0, onSelect: () => go(p.id) }))}>
        <div className="main-body">
        {networks.error && <LoadError error={`Cannot reach the control API: ${networks.error}`} onRetry={reloadAll} />}
        {!networks.error && !network && !view.startsWith('my-') && view !== 'account' && (
          <div className="empty">{serverWide ? 'No network yet. An admin has to create it.' : "This token's network no longer exists."}</div>
        )}
        {loadError && <LoadError error={loadError} onRetry={reloadAll} />}

        {view === 'account' && who.user && <Account user={who.user} now={now} onSignOut={onSignOut} onChanged={() => void onRecheck()} />}
        {view === 'my-machines' && <MyMachines tick={poll} now={now} />}
        {view === 'my-access' && <MyAccess tick={poll} now={now} />}
        {network && view === 'machines' && !route.id && (
          <Machines
            network={network}
            machines={machines.data ?? []}
            load={loadOf(machines)}
            now={now}
            onChanged={reloadAll}
            query={route.q ?? ''}
            onQuery={(q) => {
              history.replaceState(null, '', machinesHash(q)) // no history entry per keystroke
              setRoute({ view: 'machines', q })
            }}
            onAdd={() => setAddMachine(true)}
            onOpen={openMachine}
          />
        )}
        {network && view === 'machines' && route.id && (
          <MachinePage
            network={network}
            machine={machine}
            machines={machines.data ?? []}
            loading={machines.data === undefined}
            access={access.data ?? []}
            events={events}
            now={now}
            onBack={() => go('machines')}
            onChanged={reloadAll}
          />
        )}
        {network && view === 'access' && (
          <AccessView
            network={network}
            machines={machines.data ?? []}
            access={access.data ?? []}
            load={loadOf(access)}
            requests={requests.data ?? []}
            requestsLoad={loadOf(requests)}
            now={now}
            tick={tick}
            onChanged={reloadAll}
            createOpen={createAccess}
            setCreateOpen={setCreateAccess}
          />
        )}
        {network && view === 'users' && (
          <Users
            network={network}
            users={users.data}
            error={users.error}
            machines={machines.data ?? []}
            now={now}
            onChanged={reloadAll}
            onShowMachines={(email) => {
              location.hash = machinesHash(`managedby:${email}`)
            }}
            me={who.user}
            admin={admin && serverWide}
            can={can}
          />
        )}
        {view === 'roles' && <Roles admin={admin && serverWide} tick={tick} onChanged={reloadAll} />}
        {vp && view === 'routes' && <Routes key={vp.network.name} {...vp} />}
        {vp && view === 'policy' && <Policy key={vp.network.name} {...vp} />}
        {vp && view === 'dns' && <Dns key={vp.network.name} {...vp} />}
        {vp && view === 'general' && <NetworkGeneral key={vp.network.name} {...vp} />}
        {network && view === 'keys' && (
          <AuthKeys network={network} keys={keys.data ?? []} load={loadOf(keys)} machines={machines.data ?? []} onOpenMachine={openMachine} now={now} onChanged={reloadAll} createOpen={createKey} setCreateOpen={setCreateKey} />
        )}
        {vp && view === 'tokens' && <ApiTokens key={vp.network.name} {...vp} />}
        {vp && view === 'webhooks' && <Webhooks key={vp.network.name} {...vp} />}
        {network && view === 'activity' && <Activity network={network} events={events} live={log.live} now={now} />}
        {vp && view === 'server' && <ServerInfo key={vp.network.name} {...vp} />}
        </div>
        </PageTabs.Provider>
      </main>
      {admin && serverWide && <UpdateCard poll={poll} onPending={setUpdatePending} />}
      {network && <AddMachine open={addMachine} onClose={() => setAddMachine(false)} network={network} user={who.user} onCreated={reloadAll} />}
    </div>
    </CanContext.Provider>
  )
}
