import { DB_ENGINES, DB_TOPOLOGIES, type DbEngine, type DbTopology } from '../db/schema.mjs'
import { consistsOf, IDENTIFIER_CHARACTERS } from './escape.mjs'
import { type ConnectionInput, ConnectionInputError, type NodeDescription } from './types.mjs'

/** A node of the instance, checked. */
export interface ResolvedNode {
  readonly host: string
  readonly port: number
}

/**
 * A `ConnectionInput` that has been checked and normalized, which is all a per-engine builder ever sees: nodes chosen and
 * ordered as `nodeChoice` says, an empty string turned into `null`, and every piece of text known to be well-formed and free of control characters.
 * The password, when there is one, is the raw secret: each builder escapes it for the place it writes it to.
 */
export interface ResolvedConnection {
  readonly engine: DbEngine
  readonly topology: DbTopology
  readonly replicaSetName: string | null
  readonly tls: boolean
  readonly srvHost: string | null
  readonly params: Readonly<Record<string, unknown>>
  readonly nodes: readonly ResolvedNode[]
  readonly database: string | null
  readonly username: string
  readonly hostPattern: string | null
  readonly roles: readonly string[]
  readonly authDatabase: string | null
  readonly password: string | null
}

const HOST_CHARACTERS = `${IDENTIFIER_CHARACTERS}.`
const IPV6_CHARACTERS = '0123456789abcdefABCDEF:.'
const MAX_PORT = 65535
const NODE_CHOICES: readonly unknown[] = [undefined, 'first', 'by_role']

/** Where a node of each role goes with `by_role`: the lower the number, the earlier. Any other role comes last. */
const ROLE_RANKS: ReadonlyMap<string, number> = new Map([
  ['primary', 0],
  ['master', 0],
  ['router', 1],
  ['proxy', 1],
  ['mongos', 1]
])
const OTHER_RANK = 2

/** The roles of a node that holds no data: a client that wants data is never pointed at one. */
const NO_DATA_ROLES: ReadonlySet<string> = new Set(['witness', 'arbiter', 'arbitrator', 'sentinel'])

// `String`, so that a role that is missing or not text is one more unknown role.
function roleOf({ nodeRole }: NodeDescription): string {
  return String(nodeRole).toLowerCase()
}

function rankOf(node: NodeDescription): number {
  return ROLE_RANKS.get(roleOf(node)) ?? OTHER_RANK
}

/** The nodes `by_role` points a client at, from the nodes in position order. See `NodeChoice`. */
function byRole(topology: DbTopology, nodes: readonly NodeDescription[]): readonly NodeDescription[] {
  if (topology === 'sentinel') {
    const sentinels = nodes.filter((node) => roleOf(node) === 'sentinel')

    return sentinels.length === 0 ? nodes : sentinels
  }

  const holding = nodes.filter((node) => !NO_DATA_ROLES.has(roleOf(node)))

  if (holding.length === 0 && nodes.length > 0) {
    throw new ConnectionInputError('The instance has no node that holds data')
  }

  return holding.sort((a, b) => rankOf(a) - rankOf(b))
}

/**
 * Text a builder may write: well-formed Unicode with no control character. NUL, ESC, the rest of C0, DEL and C1 are refused
 * (`\p{Cc}`): a generated command is pasted into a terminal, where an escape sequence acts, and the SSH builder already refuses them.
 */
const CONTROL_CHARACTER = /\p{Cc}/u

function isText(value: unknown): value is string {
  return typeof value === 'string' && value.isWellFormed() && !CONTROL_CHARACTER.test(value)
}

/** The params a builder reads as text (`textParam`): a string among them that is not text is refused, not ignored. */
const TEXT_PARAMS = ['authSource', 'charset', 'collation'] as const

function requiredText(value: unknown, message: string): string {
  if (!isText(value) || value === '') {
    throw new ConnectionInputError(message)
  }

  return value
}

/** Text, or `null` for `null` and for an empty string. Anything else is refused. */
function optionalText(value: unknown, message: string): string | null {
  if (value === null) {
    return null
  }

  if (!isText(value)) {
    throw new ConnectionInputError(message)
  }

  return value === '' ? null : value
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * A bare IPv6 address, which is how the services store one, in the brackets the builders work from; any other host as it
 * is. Two colons are what tells it from a name with a port after it.
 */
export function inBrackets(host: string): string {
  return host.split(':').length > 2 && !host.startsWith('[') ? `[${host}]` : host
}

/** A DNS name, an IPv4 address or a bracketed IPv6 address. Not a name that starts with `-`, which a command line reads as an option. */
export function isHost(host: string): boolean {
  if (host.startsWith('[') && host.endsWith(']')) {
    const address = host.slice(1, -1)

    return address.includes(':') && consistsOf(address, IPV6_CHARACTERS)
  }

  return consistsOf(host, HOST_CHARACTERS) && !host.startsWith('-')
}

export function isPort(port: unknown): port is number {
  return Number.isInteger(port) && (port as number) >= 1 && (port as number) <= MAX_PORT
}

/** The text at `params[key]`, or `null` when it is missing, empty or not text: a param of another type is ignored. */
export function textParam(params: Readonly<Record<string, unknown>>, key: string): string | null {
  const value = params[key]

  return typeof value === 'string' && value !== '' ? value : null
}

/** `true` only when `params[key]` is the boolean `true`: a missing key, `false` and a value of another type are all `false`. */
export function flagParam(params: Readonly<Record<string, unknown>>, key: string): boolean {
  return Object.is(params[key], true)
}

/**
 * The node a single-host output names: the first as `nodeChoice` orders them (by default the lowest position). `resolveConnection` refuses an instance with no
 * nodes (a MongoDB DNS seed list apart, and that is a MongoDB-only case), so the throw is for a `ResolvedConnection`
 * built by hand.
 */
export function primaryNode(r: ResolvedConnection): ResolvedNode {
  const [first] = r.nodes

  if (first === undefined) {
    throw new ConnectionInputError('The instance has no nodes')
  }

  return first
}

/**
 * Checks `input` and returns what the builders work from. Throws `ConnectionInputError`, with a message that names the
 * field and never the value, for anything a builder could not write safely.
 */
export function resolveConnection(input: ConnectionInput): ResolvedConnection {
  const { instance, user } = input

  if (!(DB_ENGINES as readonly unknown[]).includes(instance.engine)) {
    throw new ConnectionInputError('Instance engine is not a known database engine')
  }

  if (!(DB_TOPOLOGIES as readonly unknown[]).includes(instance.topology)) {
    throw new ConnectionInputError('Instance topology is not a known topology')
  }

  if (!isRecord(instance.params)) {
    throw new ConnectionInputError('Instance params must be an object')
  }

  for (const key of TEXT_PARAMS) {
    const value = instance.params[key]

    if (typeof value === 'string' && !isText(value)) {
      throw new ConnectionInputError(`Instance param ${key} must be text without control characters`)
    }
  }

  const srvHost = optionalText(instance.srvHost, 'Instance SRV host must be text or null')

  if (srvHost !== null && !consistsOf(srvHost, HOST_CHARACTERS)) {
    throw new ConnectionInputError('Instance SRV host is not a valid host name')
  }

  // A DNS seed list stands in for the nodes, so a MongoDB instance that has one may list none.
  if (input.nodes.length === 0 && !(instance.engine === 'mongodb' && srvHost !== null)) {
    throw new ConnectionInputError('The instance has no nodes')
  }

  for (const node of input.nodes) {
    if (!isText(node.host) || !isHost(inBrackets(node.host))) {
      throw new ConnectionInputError('Node host is not a valid host name or address')
    }

    if (!isPort(node.port)) {
      throw new ConnectionInputError('Node port must be an integer from 1 to 65535')
    }

    if (!Number.isInteger(node.position)) {
      throw new ConnectionInputError('Node position must be an integer')
    }
  }

  if (!NODE_CHOICES.includes(input.nodeChoice)) {
    throw new ConnectionInputError('Node choice is not a known choice')
  }

  const listed = [...input.nodes].sort((a, b) => a.position - b.position)
  const chosen = input.nodeChoice === 'by_role' ? byRole(instance.topology, listed) : listed

  return {
    engine: instance.engine,
    topology: instance.topology,
    replicaSetName: optionalText(instance.replicaSetName, 'Instance replica set name must be text or null'),
    tls: Object.is(instance.tls, true),
    srvHost,
    params: instance.params,
    nodes: chosen.map(({ host, port }) => ({ host: inBrackets(host), port })),
    database: optionalText(input.database, 'Database name must be text or null'),
    username: requiredText(user.username, 'User name must be non-empty text'),
    hostPattern: optionalText(user.hostPattern, 'Host pattern must be text or null'),
    roles: user.roles.filter((role) => role !== '').map((role) => requiredText(role, 'Role must be text')),
    authDatabase: optionalText(user.authDatabase, 'Authentication database must be text or null'),
    password: input.password === null ? null : requiredText(input.password, 'Password must be non-empty text or null')
  }
}
