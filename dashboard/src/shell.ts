/**
 * Helpers for the commands the panel prints for people to paste in a shell.
 * Pure functions, tested with `npm test` (node --test).
 */

/**
 * A machine name: a lowercase DNS label, the same rule the control server
 * applies (dnsLabel in internal/control/util.go) and stricter than install.sh.
 */
export const MACHINE_NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

/** Why a machine name is not valid, or undefined if it is (or is empty: the server picks one). */
export function machineNameError(name: string): string | undefined {
  const n = name.trim()
  if (n === '' || MACHINE_NAME_RE.test(n)) return undefined
  if (n.length > 63) return 'At most 63 characters.'
  return 'Lowercase letters, digits and hyphens only; it cannot start or end with a hyphen.'
}

/**
 * The control server at origin has no HTTPS (installed with --tls none): agents only accept it when told to.
 * This computer itself (localhost) is fine, as in the agent.
 */
export function plainHttp(origin: string): boolean {
  const u = new URL(origin)
  return u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)
}

/**
 * `curl … | sudo sh`, up to sh's arguments. Root runs the script, so it never comes over plain http, where
 * anyone on the way could change it: from relnet.dev then, and it has to be told the control server.
 */
export function installScript(origin: string, args: string): string {
  if (plainHttp(origin)) return `curl -fsSL https://relnet.dev/install | sudo sh -s -- --control ${origin} --insecure-http ${args}`
  return `curl -fsSL ${origin}/install.sh | sudo sh -s -- ${args}`
}

/**
 * Quotes one word for a POSIX shell. Words made only of safe characters stay
 * as they are; anything else goes in single quotes, with each ' written as '\''.
 */
export function shellQuote(s: string): string {
  if (s !== '' && /^[A-Za-z0-9_@%+=:,./-]+$/.test(s)) return s
  return `'${s.replace(/'/g, `'\\''`)}'`
}
