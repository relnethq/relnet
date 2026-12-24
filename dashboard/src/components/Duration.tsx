import { Select } from './Select'

/** Units of a lifetime; max is the server's limit (90 days) in each. */
const UNITS = {
  m: { label: 'minutes', max: 90 * 24 * 60 },
  h: { label: 'hours', max: 90 * 24 },
  d: { label: 'days', max: 90 },
}
type Unit = keyof typeof UNITS

/** What the person has typed so far; amount may be ''. */
export interface Duration {
  amount: string
  unit: Unit
}

export const ONE_HOUR: Duration = { amount: '1', unit: 'h' }

/** The API's ttl ("45d"); undefined when empty. */
export const ttlOf = (d: Duration): string | undefined => (d.amount ? `${Number(d.amount)}${d.unit}` : undefined)

/** A number and its unit, 1 minute to 90 days. The form's own validation checks the range. */
export function DurationInput(props: {
  id: string
  value: Duration
  onChange: (d: Duration) => void
  disabled?: boolean
  /** May be left empty; the placeholder says what that means. */
  optional?: string
}) {
  const { amount, unit } = props.value
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
      <input
        id={props.id}
        className="input"
        type="number"
        min={1}
        max={UNITS[unit].max}
        step={1}
        required={!props.optional}
        placeholder={props.optional}
        value={amount}
        disabled={props.disabled}
        onChange={(e) => props.onChange({ amount: e.target.value, unit })}
      />
      <Select<Unit>
        label="Unit"
        value={unit}
        disabled={props.disabled}
        onChange={(u) => props.onChange({ amount, unit: u })}
        options={(Object.keys(UNITS) as Unit[]).map((u) => ({ value: u, label: UNITS[u].label }))}
      />
    </div>
  )
}
