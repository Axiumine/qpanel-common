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
 * The commands that reach a server over SSH: the knock, `ssh` for each way to log in, the `~/.ssh/config` block and the
 * `known_hosts` lines.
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
  /** Where the files of the shared keys (`ssh_identity`) the user holds are, tried after the user's own. */
  readonly identityLocations?: readonly string[]
  /** The ports to knock before connecting, in order; empty for none. */
  readonly knockSequence: readonly KnockPort[]
  /** The ports to knock after the session, in order; empty for none. */
  readonly knockCloseSequence: readonly KnockPort[]
  readonly knockDelayMs: number | null
}

/** Another address of the target's SSH daemon (`ssh_address`). */
export interface SshAddressDescription {
  /** What the address is, one line of text (`vpn`, `lan`): it labels the outputs and makes the config alias. */
  readonly label: string
  /** A DNS name, an IPv4 address or an IPv6 address, bare or in brackets. */
  readonly host: string
  readonly port: number
}

export interface SshInput {
  readonly target: SshHostDescription
  /** The target user's ways to log in: each its methods in order, any one entry enough. */
  readonly logins: readonly (readonly SshAuthMethod[])[]
  /** The hosts passed through to reach the target, the one reached directly first. */
  readonly jumps: readonly SshHostDescription[]
  /** The target's other addresses, in order. A jump host is always reached at its main one. */
  readonly addresses?: readonly SshAddressDescription[]
}

/** What `knownHostsLines` writes: the addresses one server answers at, and the host keys it answers with. */
export interface KnownHostsInput {
  readonly hosts: readonly { readonly host: string; readonly port: number }[]
  /** Each one line, `<type> <base64>`, without a comment. */
  readonly publicKeys: readonly string[]
}

const DEFAULT_PORT = 22

const HOST_KEY_LINE = /^[a-z0-9][a-z0-9.@-]* [A-Za-z0-9+/]+={0,2}$/

// What `ssh` must be told to try a method it leaves off by default.
const ENABLING_OPTIONS: Partial<Record<SshAuthMethod, string>> = {
  'gssapi-with-mic': 'GSSAPIAuthentication',
  hostbased: 'HostbasedAuthentication'
}

// `ssh` reads `EnableSSHKeysign` from the global file and nowhere else, so no command and no block of this file can set it.
const KEYSIGN_NOTE = 'needs "EnableSSHKeysign yes" in /etc/ssh/ssh_config'

// ⚠️ OpenSSH 10.6 refuses `\` and `$` in any user name of a command line, and `ssh` runs a `-J` jump through a shell, which
// reads both, so no escaping is right for every version. A `User` line of the config file is neither read by a shell nor
// refused: a route with such a name, the target's or a jump's, is reached by its config alias, and no command names a user.
const SHELL_READ = /[\\$]/

const CONFIG_NOTE = 'needs the ~/.ssh/config block: OpenSSH takes no \\ or $ in a user name on a command line'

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

  const identityLocations = described.identityLocations ?? []

  if (!identityLocations.every(isKeyLocation)) throw new ConnectionInputError('SSH key location is not valid')

  const delay = described.knockDelayMs

  if (delay !== null && !(Number.isInteger(delay) && delay >= 0 && delay <= KNOCK_MAX_DELAY_MS)) {
    throw new ConnectionInputError('Knock delay is not valid')
  }

  return { ...described, host, keyLocations: [...new Set([...described.keyLocations, ...identityLocations])] }
}

function checkAddress({ label, host, port }: SshAddressDescription): SshAddressDescription {
  const bracketed = inBrackets(host)

  if (!isLine(label)) throw new ConnectionInputError('SSH address label must be one line of text')

  if (!isHost(bracketed)) throw new ConnectionInputError('SSH host is not a valid host name or address')

  if (!isPort(port)) throw new ConnectionInputError('SSH port must be an integer from 1 to 65535')

  return { label, host: bracketed, port }
}

// Quoted although the checks leave nothing a shell reads, except `\` and `$` in a user name and anything in a path.
function destination({ username, host }: SshHostDescription): string {
  return shellQuote(`${username}@${bareHost(host)}`)
}

// `ssh` expands `%h` and its like in a key path, so a literal `%` is doubled.
function keyPath(location: string): string {
  return location.replaceAll('%', '%%')
}

// ⚠️ A path with a `%` does not go by `-i`: `ssh` looks for a `-i` file before it expands the name, so it drops the doubled
// name as missing, and a single `%` then stops it. The `IdentityFile` option is only expanded, and is read as a config line is.
function identityArgument(location: string): string {
  return location.includes('%')
    ? `-o ${shellQuote(`IdentityFile="${configText(keyPath(location))}"`)}`
    : `-i ${shellQuote(location)}`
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

// Only the first letter is lowered, so that `GSSAPI` stays what it is.
function loginLabel(steps: readonly SshAuthMethod[]): string {
  const names = steps.map((step) => {
    const label = SSH_AUTH_METHOD_LABELS[step]

    return `${label.charAt(0).toLowerCase()}${label.slice(1)}`
  })
  const note = steps.includes('hostbased') ? `; ${KEYSIGN_NOTE}` : ''

  return `Log in with ${names.join(', then ')}${note}`
}

function enablingOptions(steps: readonly SshAuthMethod[]): string[] {
  return steps.flatMap((step) => ENABLING_OPTIONS[step] ?? [])
}

function authOptions(target: SshHostDescription, steps: readonly SshAuthMethod[]): string[] {
  const preferred = [
    ...enablingOptions(steps).map((option) => `-o ${option}=yes`),
    `-o PreferredAuthentications=${[...new Set(steps)].join(',')}`
  ]

  if (!steps.includes('publickey')) return ['-o PubkeyAuthentication=no', ...preferred]

  const identities = target.keyLocations.map(identityArgument)

  return identities.length === 0 ? preferred : [...identities, '-o IdentitiesOnly=yes', ...preferred]
}

// The line for a route no command line can carry: the config block has the jumps, the port and the knock of the first one.
function aliasLine(target: SshHostDescription, name: string, steps: readonly SshAuthMethod[]): string {
  return ['ssh', ...authOptions(target, steps), name].join(' ')
}

// The `ssh` line that logs in at `target`, after the knock of the host reached directly, when it has one.
function sshLine(target: SshHostDescription, jumps: readonly SshHostDescription[], steps: readonly SshAuthMethod[]): string {
  const first = jumps[0] ?? target
  const through = jumps.map(({ username, host, port }) => `${username}@${host}:${port}`).join(',')
  const ssh = [
    'ssh',
    ...(target.port === DEFAULT_PORT ? [] : [`-p ${target.port}`]),
    ...authOptions(target, steps),
    ...(jumps.length === 0 ? [] : [`-J ${shellQuote(through)}`]),
    destination(target)
  ].join(' ')
  const knock = first.knockSequence.length === 0 ? '' : `${knockCommand(first, first.knockSequence)} && sleep 1 && `

  return `${knock}${ssh}`
}

function commandOutput(id: string, label: string, text: string): ConnectionOutput {
  return { id, kind: 'command', language: 'shell', label, text, secret: false }
}

// A word of letters, digits, `.`, `_` and `-` that no config reads as a pattern or an option. Each run of other
// characters, hyphens included, becomes one hyphen, so at most one leads.
function alias(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9._]+/g, '-')
    .replace(/^-/, '')
}

// One alias per host of the route, each different: two servers called "Web 1" and "web-1" give the same word, and `ssh` uses the
// first block of a name it finds, so the second server's block (and any `ProxyJump` that names it) would silently reach the first.
// The second gets `-2`, the third `-3`; a number that is itself taken by another host is skipped. An alternative address is
// a block of its own, so its name is made unique with the others.
function aliases(words: readonly string[]): string[] {
  const taken = new Set<string>()

  return words.map((word) => {
    const base = alias(word)
    let unique = base

    for (let number = 2; taken.has(unique); number += 1) unique = `${base}-${number}`
    taken.add(unique)

    return unique
  })
}

// One alias per host of the route, then one per other address of the target.
function routeAliases(
  target: SshHostDescription,
  route: readonly SshHostDescription[],
  others: readonly SshAddressDescription[]
): string[] {
  return aliases([
    ...route.map(({ name, username }) => `${name}-${username}`),
    ...others.map(({ label }) => `${target.name}-${target.username}-${label}`)
  ])
}

// `ssh` reads `\\` in a config argument as one backslash, so a literal one (`DOMAIN\name`) is doubled.
function configText(text: string): string {
  return text.replaceAll('\\', '\\\\')
}

// A `User` line keeps a `\` as it is, so that OpenSSH before 8.7, which reads no escape there, gets the name too. Only a `\`
// before another is doubled: 8.7 and later read such a pair as one. A user name holds no quote and no space, which they would
// read after a `\` too.
function userText(username: string): string {
  return username.replace(/\\(?=\\)/g, '\\\\')
}

function configBlock(
  hop: SshHostDescription,
  name: string,
  through: string | undefined,
  steps: readonly SshAuthMethod[] | undefined
): string[] {
  const identities = hop.keyLocations.map((location) => `  IdentityFile "${configText(keyPath(location))}"`)
  const login =
    steps === undefined
      ? []
      : [
          ...enablingOptions(steps).map((option) => `  ${option} yes`),
          `  PreferredAuthentications ${[...new Set(steps)].join(',')}`
        ]

  return [
    ...(steps?.includes('hostbased') === true ? [`# Host-based login ${KEYSIGN_NOTE}`] : []),
    `Host ${name}`,
    `  HostName ${bareHost(hop.host)}`,
    `  User ${userText(hop.username)}`,
    `  Port ${hop.port}`,
    ...identities,
    ...(identities.length === 0 ? [] : ['  IdentitiesOnly yes']),
    ...login,
    ...(through === undefined ? [] : [`  ProxyJump ${through}`])
  ]
}

// The knock of a host that is reached directly: `ssh` runs it as it reads the config, before it connects.
function knockMatch(hop: SshHostDescription, name: string): string[] {
  return hop.knockSequence.length === 0
    ? []
    : [`Match originalhost ${name} exec "${knockCommand(hop, hop.knockSequence)} && sleep 1"`]
}

function configOutput(
  { target, logins, jumps }: SshInput,
  route: readonly SshHostDescription[],
  others: readonly SshAddressDescription[],
  names: readonly string[]
): ConnectionOutput {
  const first = jumps[0] ?? target
  const at = others.map((address) => ({ ...target, host: address.host, port: address.port }))
  // With no jump host the target itself is reached directly, at whichever of its addresses is asked for.
  const matches = [
    ...knockMatch(first, names[0] as string),
    ...(jumps.length === 0 ? at.flatMap((hop, index) => knockMatch(hop, names[route.length + index] as string)) : [])
  ]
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
  const otherBlocks = at.flatMap((hop, index) => [
    '',
    ...configBlock(hop, names[route.length + index] as string, names[jumps.length - 1], logins[0])
  ])

  return {
    id: 'ssh.config',
    kind: 'snippet',
    language: 'text',
    label: '~/.ssh/config',
    text: [...matches, ...(matches.length === 0 ? [] : ['']), ...blocks, ...otherBlocks].join('\n'),
    secret: false
  }
}

/**
 * Every output for one SSH user of a server: the knock of each host that has one, `ssh` for each way to log in, `ssh` to
 * each of the target's other addresses with the first way, and the config block of the whole route with one more for each of
 * those addresses. The ids are stable: `ssh.knock.<hop>`, `ssh.knockClose.<hop>`, `ssh.command.<way>`,
 * `ssh.address.<address>` and `ssh.config`, the hops counted from the host reached directly.
 *
 * Throws `ConnectionInputError` (a fixed message, never the value) for input it cannot write safely.
 */
export function buildSshOutputs(input: SshInput): ConnectionOutput[] {
  if (checkSshLogins(input.logins) !== null) throw new ConnectionInputError('SSH login methods are not valid')

  const target = checkHost(input.target)
  const jumps = input.jumps.map(checkHost)
  const addresses = (input.addresses ?? []).map(checkAddress)
  const checked: SshInput = { target, jumps, logins: input.logins }
  const route = [...jumps, target]
  const [preferred] = input.logins as [readonly SshAuthMethod[]]
  const names = routeAliases(target, route, addresses)
  const byAlias = route.some(({ username }) => SHELL_READ.test(username))
  const note = byAlias ? `; ${CONFIG_NOTE}` : ''
  // `name` is the config block of the address `at` is reached at.
  const line = (at: SshHostDescription, name: number, steps: readonly SshAuthMethod[]): string =>
    byAlias ? aliasLine(at, names[name] as string, steps) : sshLine(at, jumps, steps)

  return [
    ...knockOutputs(route),
    ...input.logins.map((steps, way) =>
      commandOutput(`ssh.command.${way}`, `${loginLabel(steps)}${note}`, line(target, jumps.length, steps))
    ),
    ...addresses.map(({ label, host, port }, index) =>
      commandOutput(
        `ssh.address.${index}`,
        `${loginLabel(preferred)}, through ${label}${note}`,
        line({ ...target, host, port }, route.length + index, preferred)
      )
    ),
    configOutput(checked, route, addresses, names)
  ]
}

/**
 * The `known_hosts` lines of a server: one for each host key, naming every address the server answers at, `[host]:port` when
 * the port is not 22. No addresses or no keys is no line.
 *
 * Throws `ConnectionInputError` (a fixed message, never the value) for an address or a key it cannot write safely.
 */
export function knownHostsLines({ hosts, publicKeys }: KnownHostsInput): string[] {
  const names = hosts.map(({ host, port }) => {
    const bracketed = inBrackets(host)

    if (!isHost(bracketed)) throw new ConnectionInputError('SSH host is not a valid host name or address')

    if (!isPort(port)) throw new ConnectionInputError('SSH port must be an integer from 1 to 65535')

    // `ssh` looks a name up in lower case.
    const name = bareHost(bracketed).toLowerCase()

    return port === DEFAULT_PORT ? name : `[${name}]:${port}`
  })

  if (!publicKeys.every((key) => HOST_KEY_LINE.test(key))) throw new ConnectionInputError('SSH host key is not valid')

  if (names.length === 0) return []

  const list = [...new Set(names)].join(',')

  return [...new Set(publicKeys)].map((key) => `${list} ${key}`)
}
