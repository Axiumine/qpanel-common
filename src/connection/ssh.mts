import {
  checkSshLogins,
  isKnockPort,
  isSshUsername,
  KNOCK_MAX_DELAY_MS,
  type KnockPort,
  SSH_AUTH_METHOD_LABELS,
  type SshAuthMethod
} from '../catalogues/ssh.mjs'
import { bareHost, shellQuote } from './escape.mjs'
import { inBrackets, isHost, isPort } from './resolve.mjs'
import { ConnectionInputError, type ConnectionOutput } from './types.mjs'

/**
 * The commands that reach a server over SSH: the knock, `ssh` for each way to log in, and the `~/.ssh/config` block.
 * ⚠️ None of them holds a secret: a password, a passphrase and a one-time code are typed at the prompt, never written on
 * a command line. Browser-safe, like all of `src/connection/`.
 */

/** One host of the route, with the user that logs in there. */
export interface SshHostDescription {
  /** The server's name: it labels the outputs and makes the config alias. */
  readonly name: string
  /** A DNS name, an IPv4 address or an IPv6 address, bare or in brackets. */
  readonly host: string
  readonly port: number
  readonly username: string
  /** Where the user's private key files are on the machine that runs the command (`~/.ssh/id_ed25519`). */
  readonly keyLocations: readonly string[]
  /** The ports to knock before connecting, in order; empty for none. */
  readonly knockSequence: readonly KnockPort[]
  /** The ports to knock after the session, in order; empty for none. */
  readonly knockCloseSequence: readonly KnockPort[]
  readonly knockDelayMs: number | null
}

export interface SshInput {
  readonly target: SshHostDescription
  /** The target user's ways to log in: each its methods in order, any one entry enough. */
  readonly logins: readonly (readonly SshAuthMethod[])[]
  /** The hosts passed through to reach the target, the one reached directly first. */
  readonly jumps: readonly SshHostDescription[]
}

const DEFAULT_PORT = 22

// No control character: it would end a line of the config or of the shell.
const CONTROL = /[\u0000-\u001f\u007f]/

function isLine(text: string): boolean {
  return text !== '' && text.isWellFormed() && !CONTROL.test(text)
}

// `ssh` reads `-x` as an option, and a `"` would end the quotes of an `IdentityFile` line.
function isKeyLocation(text: string): boolean {
  return isLine(text) && !text.startsWith('-') && !text.includes('"')
}

function checkHost(described: SshHostDescription): SshHostDescription {
  const host = inBrackets(described.host)

  if (!isLine(described.name)) throw new ConnectionInputError('Server name must be one line of text')

  if (!isHost(host)) throw new ConnectionInputError('SSH host is not a valid host name or address')

  if (!isPort(described.port)) throw new ConnectionInputError('SSH port must be an integer from 1 to 65535')

  if (!isSshUsername(described.username)) throw new ConnectionInputError('SSH user name is not valid')

  if (!described.keyLocations.every(isKeyLocation)) throw new ConnectionInputError('SSH key location is not valid')

  if (![...described.knockSequence, ...described.knockCloseSequence].every(isKnockPort)) {
    throw new ConnectionInputError('Knock port is not valid')
  }

  const delay = described.knockDelayMs

  if (delay !== null && !(Number.isInteger(delay) && delay >= 0 && delay <= KNOCK_MAX_DELAY_MS)) {
    throw new ConnectionInputError('Knock delay is not valid')
  }

  return { ...described, host }
}

// Quoted although the checks leave nothing a shell reads, except `\` and `$` in a user name and anything in a path.
function destination({ username, host }: SshHostDescription): string {
  return shellQuote(`${username}@${bareHost(host)}`)
}

// `ssh` expands `%h` and its like in a key path, so a literal `%` is doubled.
function keyPath(location: string): string {
  return location.replaceAll('%', '%%')
}

// The host and the numbers were checked: nothing here needs quoting, and `Match exec` takes it as it is.
function knockCommand({ host, knockDelayMs }: SshHostDescription, ports: readonly KnockPort[]): string {
  const delay = knockDelayMs === null ? [] : ['-d', String(knockDelayMs)]

  return ['knock', ...delay, bareHost(host), ...ports.map(({ port, protocol }) => `${port}:${protocol}`)].join(' ')
}

function knockOutputs(route: readonly SshHostDescription[]): ConnectionOutput[] {
  return route.flatMap((hop, index) => {
    // Only the first host of the route is reached directly: a later one is knocked from the host before it.
    const from = index === 0 ? '' : `, from ${(route[index - 1] as SshHostDescription).name}`
    const knock = (id: string, label: string, ports: readonly KnockPort[]): ConnectionOutput[] =>
      ports.length === 0
        ? []
        : [
            {
              id: `${id}.${index}`,
              kind: 'command',
              language: 'shell',
              label: `${label} ${hop.name}${from}`,
              text: knockCommand(hop, ports),
              secret: false
            }
          ]

    return [
      ...knock('ssh.knock', 'Knock', hop.knockSequence),
      ...knock('ssh.knockClose', 'Close after the session:', hop.knockCloseSequence)
    ]
  })
}

function loginLabel(steps: readonly SshAuthMethod[]): string {
  return `Log in with ${steps.map((step) => SSH_AUTH_METHOD_LABELS[step].toLowerCase()).join(', then ')}`
}

function authOptions(target: SshHostDescription, steps: readonly SshAuthMethod[]): string[] {
  const preferred = `-o PreferredAuthentications=${[...new Set(steps)].join(',')}`

  if (!steps.includes('publickey')) return ['-o PubkeyAuthentication=no', preferred]

  const identities = target.keyLocations.map((location) => `-i ${shellQuote(keyPath(location))}`)

  return identities.length === 0 ? [preferred] : [...identities, '-o IdentitiesOnly=yes', preferred]
}

function commandOutput(
  { target, jumps }: SshInput,
  first: SshHostDescription,
  steps: readonly SshAuthMethod[],
  way: number
): ConnectionOutput {
  const through = jumps.map(({ username, host, port }) => `${username}@${host}:${port}`).join(',')
  const ssh = [
    'ssh',
    ...(target.port === DEFAULT_PORT ? [] : [`-p ${target.port}`]),
    ...authOptions(target, steps),
    ...(jumps.length === 0 ? [] : [`-J ${shellQuote(through)}`]),
    destination(target)
  ].join(' ')
  const knock = first.knockSequence.length === 0 ? '' : `${knockCommand(first, first.knockSequence)} && sleep 1 && `

  return {
    id: `ssh.command.${way}`,
    kind: 'command',
    language: 'shell',
    label: loginLabel(steps),
    text: `${knock}${ssh}`,
    secret: false
  }
}

// A word of letters, digits, `.`, `_` and `-` that no config reads as a pattern or an option. Each run of other
// characters, hyphens included, becomes one hyphen, so at most one leads.
function alias({ name, username }: SshHostDescription): string {
  return `${name}-${username}`
    .toLowerCase()
    .replace(/[^a-z0-9._]+/g, '-')
    .replace(/^-/, '')
}

// One alias per host of the route, each different: two servers called "Web 1" and "web-1" give the same word, and `ssh` uses the
// first block of a name it finds, so the second server's block (and any `ProxyJump` that names it) would silently reach the first.
// The second gets `-2`, the third `-3`; a number that is itself taken by another host is skipped.
function aliases(route: readonly SshHostDescription[]): string[] {
  const taken = new Set<string>()

  return route.map((hop) => {
    const base = alias(hop)
    let unique = base

    for (let number = 2; taken.has(unique); number += 1) unique = `${base}-${number}`
    taken.add(unique)

    return unique
  })
}

// `ssh` reads `\\` in a config argument as one backslash, so a literal one (`DOMAIN\name`) is doubled.
function configText(text: string): string {
  return text.replaceAll('\\', '\\\\')
}

function configBlock(
  hop: SshHostDescription,
  name: string,
  through: string | undefined,
  steps: readonly SshAuthMethod[] | undefined
): string[] {
  const identities = hop.keyLocations.map((location) => `  IdentityFile "${configText(keyPath(location))}"`)

  return [
    `Host ${name}`,
    `  HostName ${bareHost(hop.host)}`,
    `  User ${configText(hop.username)}`,
    `  Port ${hop.port}`,
    ...identities,
    ...(identities.length === 0 ? [] : ['  IdentitiesOnly yes']),
    ...(steps === undefined ? [] : [`  PreferredAuthentications ${[...new Set(steps)].join(',')}`]),
    ...(through === undefined ? [] : [`  ProxyJump ${through}`])
  ]
}

function configOutput(
  { logins, jumps }: SshInput,
  route: readonly SshHostDescription[],
  first: SshHostDescription
): ConnectionOutput {
  const names = aliases(route)
  const knock =
    first.knockSequence.length === 0
      ? []
      : [`Match originalhost ${names[0]} exec "${knockCommand(first, first.knockSequence)} && sleep 1"`, '']
  const blocks = route.flatMap((hop, index) => {
    const isTarget = index === jumps.length
    const unknocked =
      index === 0 || hop.knockSequence.length === 0
        ? []
        : [`# Knock from ${names[index - 1]} first: ${knockCommand(hop, hop.knockSequence)}`]

    return [
      ...(index === 0 ? [] : ['']),
      ...unknocked,
      ...configBlock(hop, names[index] as string, names[index - 1], isTarget ? logins[0] : undefined)
    ]
  })

  return {
    id: 'ssh.config',
    kind: 'snippet',
    language: 'text',
    label: '~/.ssh/config',
    text: [...knock, ...blocks].join('\n'),
    secret: false
  }
}

/**
 * Every output for one SSH user of a server: the knock of each host that has one, `ssh` for each way to log in, and the
 * config block of the whole route. The ids are stable: `ssh.knock.<hop>`, `ssh.knockClose.<hop>`, `ssh.command.<way>` and
 * `ssh.config`, the hops counted from the host reached directly.
 *
 * Throws `ConnectionInputError` (a fixed message, never the value) for input it cannot write safely.
 */
export function buildSshOutputs(input: SshInput): ConnectionOutput[] {
  if (checkSshLogins(input.logins) !== null) throw new ConnectionInputError('SSH login methods are not valid')

  const target = checkHost(input.target)
  const jumps = input.jumps.map(checkHost)
  const checked: SshInput = { target, jumps, logins: input.logins }
  const route = [...jumps, target]
  const first = jumps[0] ?? target

  return [
    ...knockOutputs(route),
    ...input.logins.map((steps, way) => commandOutput(checked, first, steps, way)),
    configOutput(checked, route, first)
  ]
}
