import { Fragment, type ReactNode } from 'react'

// Still isometric drawings for pages with nothing in them yet. x goes right-down,
// y left-down and z up; each scene is painted back to front. Colours are classes
// in styles.css (.art), so they follow the theme.
type Point = [number, number]
type Point3 = [number, number, number]

const COS = Math.cos(Math.PI / 6)
const project = ([x, y, z]: Point3): Point => [(x - y) * COS, (x + y) / 2 - z]
const path = (pts: Point[], close = true) => 'M' + pts.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join('L') + (close ? 'Z' : '')

/** Outline of a rounded rectangle on the floor. */
function rounded(x: number, y: number, w: number, d: number, r: number): Point[] {
  const corners: Point[] = [[x + w - r, y + d - r], [x + r, y + d - r], [x + r, y + r], [x + w - r, y + r]]
  return corners.flatMap(([cx, cy], q) =>
    Array.from({ length: 9 }, (_, i): Point => {
      const a = ((q + i / 8) * Math.PI) / 2
      return [cx + r * Math.cos(a), cy + r * Math.sin(a)]
    }),
  )
}

/** Convex hull: the silhouette of a slab from its two outlines. */
function hull(points: Point[]): Point[] {
  const sorted = [...points].sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const half = (list: Point[]) => {
    const out: Point[] = []
    for (const p of list) {
      while (out.length > 1) {
        const [a, b] = out.slice(-2)
        if ((b[0] - a[0]) * (p[1] - a[1]) - (b[1] - a[1]) * (p[0] - a[0]) > 0) break
        out.pop()
      }
      out.push(p)
    }
    return out.slice(0, -1)
  }
  return [...half(sorted), ...half(sorted.reverse())]
}

type Flat = { at: Point3; size: Point; r?: number; kind?: string }
function Flat({ at: [x, y, z], size: [w, d], r = 0, kind = 'ink' }: Flat) {
  return <path className={kind} d={path(rounded(x, y, w, d, r).map(([a, b]) => project([a, b, z])))} />
}

/** A block with rounded corners; r = half its width makes a cylinder. */
function Slab({ at: [x, y, z], size: [w, d, h], r = 8, kind }: { at: Point3; size: Point3; r?: number; kind?: 'on' | 'solid' }) {
  const base = rounded(x, y, w, d, r)
  const silhouette = hull([z, z + h].flatMap((level) => base.map(([a, b]) => project([a, b, level]))))
  return (
    <g className={kind}>
      <path className="side" d={path(silhouette)} />
      <Flat at={[x, y, z + h]} size={[w, d]} r={r} kind="top" />
    </g>
  )
}

function Line({ points, kind = 'ink' }: { points: Point3[]; kind?: string }) {
  return <path className={kind} d={path(points.map(project), false)} />
}

function Dot({ at, r = 3 }: { at: Point3; r?: number }) {
  const [cx, cy] = project(at)
  return <circle className="mark" cx={cx.toFixed(1)} cy={cy.toFixed(1)} r={r} />
}

function Laptop({ x, y, z }: { x: number; y: number; z: number }) {
  return (
    <>
      <Slab at={[x - 26, y - 24, z]} size={[5, 48, 34]} r={2} kind="on" />
      <Slab at={[x - 21, y - 24, z]} size={[40, 48, 4]} r={4} kind="on" />
      <Flat at={[x - 14, y - 18, z + 4]} size={[18, 36]} r={2} />
    </>
  )
}

function Rack({ x, y, z }: { x: number; y: number; z: number }) {
  return [0, 15].map((up) => (
    <Fragment key={up}>
      <Slab at={[x - 26, y - 26, z + up]} size={[52, 52, 13]} r={5} kind="on" />
      <Line points={[[x - 16, y + 26, z + up + 6.5], [x + 4, y + 26, z + up + 6.5]]} />
      <Dot at={[x + 15, y + 26, z + up + 6.5]} r={1.9} />
    </Fragment>
  ))
}

const SCENES = {
  // A laptop and a server, connected
  machines: (
    <>
      <Slab at={[-128, -42, 0]} size={[84, 84, 8]} r={18} />
      <Laptop x={-84} y={0} z={8} />
      <Slab at={[44, -42, 0]} size={[84, 84, 8]} r={18} />
      <Line points={[[-60, 0, 20], [60, 0, 20]]} kind="dash" />
      <Dot at={[-28, 0, 20]} />
      <Dot at={[4, 0, 20]} />
      <Rack x={86} y={0} z={8} />
    </>
  ),
  // A key on its plate
  keys: (
    <>
      <Slab at={[-96, -56, 0]} size={[192, 112, 10]} r={22} />
      <Slab at={[-8, -8, 10]} size={[82, 16, 10]} r={4} kind="solid" />
      <Slab at={[36, 6, 10]} size={[12, 20, 10]} r={3} kind="solid" />
      <Slab at={[58, 6, 10]} size={[12, 26, 10]} r={3} kind="solid" />
      <Slab at={[-72, -33, 10]} size={[66, 66, 10]} r={33} kind="solid" />
      <Flat at={[-54, -15, 20]} size={[30, 30]} r={15} kind="top" />
    </>
  ),
  // A bridge to a database that is running out
  access: (
    <>
      <Slab at={[-128, -60, 0]} size={[256, 120, 10]} r={24} />
      <Slab at={[-100, -29, 10]} size={[58, 58, 42]} r={12} kind="on" />
      <Line points={[[-82, 29, 36], [-82, 29, 27]]} kind="eye" />
      <Line points={[[-62, 29, 36], [-62, 29, 27]]} kind="eye" />
      {Array.from({ length: 9 }, (_, i) => (
        <Slab key={i} at={[-38 + i * 9.2, -15, 10]} size={[7, 30, 5]} r={2} kind={i < 6 ? 'on' : undefined} />
      ))}
      {[0, 17, 34].map((z) => (
        <Slab key={z} at={[46, -28, 10 + z]} size={[56, 56, 14]} r={28} kind="on" />
      ))}
    </>
  ),
  // Two people's cards
  users: (
    <>
      <Slab at={[-104, -76, 0]} size={[176, 104, 8]} r={16} />
      <Slab at={[-72, -28, 24]} size={[176, 104, 8]} r={16} kind="on" />
      <Slab at={[-52, -4, 32]} size={[56, 56, 6]} r={28} kind="solid" />
      <Flat at={[22, 4, 32]} size={[62, 9]} r={4.5} kind="mark" />
      <Flat at={[22, 24, 32]} size={[44, 8]} r={4} kind="hole" />
      <Flat at={[22, 42, 32]} size={[54, 8]} r={4} kind="hole" />
    </>
  ),
  // Sheets of a log, the newest on top
  activity: (
    <>
      {[0, 22].map((z) => (
        <Slab key={z} at={[-84, -68, z]} size={[168, 136, 6]} r={16} />
      ))}
      <Slab at={[-84, -68, 44]} size={[168, 136, 6]} r={16} kind="on" />
      {[84, 58, 100, 70].map((w, i) => (
        <Fragment key={i}>
          <Flat at={[-64, -47 + i * 26, 50]} size={[12, 12]} r={6} kind={i ? 'hole' : 'mark'} />
          <Flat at={[-40, -45 + i * 26, 50]} size={[w, 8]} r={4} kind={i ? 'hole' : 'mark'} />
        </Fragment>
      ))}
    </>
  ),
  // A terminal waiting for its first command
  tokens: (
    <>
      <Slab at={[-92, -72, 0]} size={[184, 144, 8]} r={24} />
      <Slab at={[-72, -54, 8]} size={[144, 108, 14]} r={16} kind="on" />
      <Line points={[[-46, -22, 22], [-18, 0, 22], [-46, 22, 22]]} kind="prompt" />
      <Line points={[[-2, 22, 22], [38, 22, 22]]} kind="prompt" />
    </>
  ),
  // relnet telling three endpoints what happened
  webhooks: (
    <>
      <Slab at={[-124, -36, 0]} size={[72, 72, 34]} r={14} kind="on" />
      <Flat at={[-105, -21, 34]} size={[15, 42]} r={7.5} kind="mark" />
      <Flat at={[-84, -21, 34]} size={[15, 15]} r={7.5} kind="mark" />
      {[-66, 0, 66].map((y) => (
        <Fragment key={y}>
          <Line points={y ? [[-52, 0, 4], [0, 0, 4], [0, y, 4], [60, y, 4]] : [[-52, 0, 4], [60, 0, 4]]} kind="dash" />
          <Slab at={[60, y - 22, 0]} size={[44, 44, 10]} r={10} kind={y ? undefined : 'solid'} />
        </Fragment>
      ))}
      <Dot at={[30, 0, 4]} />
      <Dot at={[0, -40, 4]} />
      <Dot at={[0, 40, 4]} />
    </>
  ),
}

type Scene = keyof typeof SCENES

/** Height of each drawing's middle, so all of them sit centred. */
const MIDDLE: Record<Scene, number> = { machines: -12, keys: -4, access: -11, users: -14, activity: -25, tokens: -6, webhooks: -7 }

function Art({ scene }: { scene: Scene }) {
  return (
    <svg className="art" viewBox={`-170 ${MIDDLE[scene] - 106} 340 212`} aria-hidden="true">
      {SCENES[scene]}
    </svg>
  )
}

/** A page with nothing created yet: a drawing if it has one, what goes here and how to start. */
export function EmptyState(props: { scene?: Scene; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty-state">
      {props.scene && <Art scene={props.scene} />}
      <h2>{props.title}</h2>
      {props.children && <div className="empty-state-text">{props.children}</div>}
      {props.action}
    </div>
  )
}
