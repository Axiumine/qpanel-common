/**
 * The rules of SSH access (ADR-039): the ways to log in, the user names, and the ports of a knock sequence. The resource
 * service refuses what these refuse, and the SPA says so first.
 *
 * ⚠️ Browser-safe, like everything under `src/catalogues/` and `src/connection/` (ADR-010): pure functions, no `node:`
 * import, no Node global.
 */

/** The methods of a login step, spelled as sshd's `AuthenticationMethods` spells them. */
export const SSH_AUTH_METHODS = ['publickey', 'password', 'keyboard-interactive', 'gssapi-with-mic', 'hostbased'] as const

export type SshAuthMethod = (typeof SSH_AUTH_METHODS)[number]

/** What the UI calls each method. `keyboard-interactive` is the prompt a one-time code or a push approval answers. */
export const SSH_AUTH_METHOD_LABELS: Readonly<Record<SshAuthMethod, string>> = {
  publickey: 'Public key',
  password: 'Password',
  'keyboard-interactive': 'One-time code',
  'gssapi-with-mic': 'Kerberos (GSSAPI)',
  hostbased: 'Host-based'
}

/** The most alternative ways to log in one user can have. */
export const SSH_LOGIN_MAX_ALTERNATIVES = 8

/** The most steps one way to log in can have. */
export const SSH_LOGIN_MAX_STEPS = 4

export const SSH_USERNAME_MAX = 128

/** The protocols a knock can use. */
export const KNOCK_PROTOCOLS = ['tcp', 'udp'] as const

export type KnockProtocol = (typeof KNOCK_PROTOCOLS)[number]

/** The most ports one knock sequence can have. */
export const KNOCK_MAX_PORTS = 16

/** The longest pause between two knocks, in milliseconds. */
export const KNOCK_MAX_DELAY_MS = 60_000

/** The longest time a knocked port can be recorded to stay open, in seconds: a day. */
export const KNOCK_MAX_OPEN_SECONDS = 86_400

/** The highest TCP or UDP port. */
const PORT_MAX = 65_535

/** One port of a knock sequence. */
export interface KnockPort {
  readonly port: number
  readonly protocol: KnockProtocol
}

/** Why a list of ways to log in is refused. */
export type SshLoginProblem =
  'noAlternative' | 'tooManyAlternatives' | 'emptyAlternative' | 'tooManySteps' | 'repeatedMethod' | 'repeatedAlternative'

// A letter, a digit or `_` first, so no name reads as an option on a command line; then also `.`, `-`, `@` and `\` (a
// directory user, `DOMAIN\name` or `name@domain`) and `$` (a machine account). No space and nothing a shell, an ssh
// config line or a `-J` list would split on.
const USERNAME = /^[A-Za-z0-9_][A-Za-z0-9_.@\\$-]*$/

const KNOCK_PORT = /^([1-9][0-9]*)\/(tcp|udp)$/

/** `true` for a user name qPanel stores and writes into commands. */
export function isSshUsername(text: string): boolean {
  return text.length <= SSH_USERNAME_MAX && USERNAME.test(text)
}

/** A way to log in as it is stored: its methods in order, joined with commas, as in `AuthenticationMethods`. */
export function formatSshLogin(steps: readonly SshAuthMethod[]): string {
  return steps.join(',')
}

/** The methods of a stored way to log in, in order, or `null` when a step is not a method. */
export function parseSshLogin(text: string): SshAuthMethod[] | null {
  const steps = text.split(',')

  return steps.every((step) => (SSH_AUTH_METHODS as readonly string[]).includes(step)) ? (steps as SshAuthMethod[]) : null
}

// A password and a one-time prompt are asked once in a login; two public keys are two different keys.
function repeatsAMethod(steps: readonly SshAuthMethod[]): boolean {
  const once = steps.filter((step) => step !== 'publickey')

  return new Set(once).size !== once.length
}

/**
 * The first thing wrong with a user's ways to log in, or `null`. Each entry is one way, all of whose steps are asked in
 * order; any one entry is enough to log in.
 */
export function checkSshLogins(logins: readonly (readonly SshAuthMethod[])[]): SshLoginProblem | null {
  if (logins.length === 0) return 'noAlternative'

  if (logins.length > SSH_LOGIN_MAX_ALTERNATIVES) return 'tooManyAlternatives'

  if (logins.some((steps) => steps.length === 0)) return 'emptyAlternative'

  if (logins.some((steps) => steps.length > SSH_LOGIN_MAX_STEPS)) return 'tooManySteps'

  if (logins.some(repeatsAMethod)) return 'repeatedMethod'

  return new Set(logins.map(formatSshLogin)).size === logins.length ? null : 'repeatedAlternative'
}

/** `true` for a port number and a protocol a knock can use. */
export function isKnockPort({ port, protocol }: KnockPort): boolean {
  return Number.isInteger(port) && port >= 1 && port <= PORT_MAX && (KNOCK_PROTOCOLS as readonly string[]).includes(protocol)
}

/** A knock port as it is stored: `7000/tcp`. */
export function formatKnockPort({ port, protocol }: KnockPort): string {
  return `${port}/${protocol}`
}

/** A stored knock port, or `null` when the text is not one. */
export function parseKnockPort(text: string): KnockPort | null {
  const match = KNOCK_PORT.exec(text)

  if (match === null) return null

  const knock = { port: Number(match[1]), protocol: match[2] as KnockProtocol }

  return isKnockPort(knock) ? knock : null
}
