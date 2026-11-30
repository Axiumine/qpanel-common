import { isRedisAclRule } from '../catalogues/roles.mjs'
import type { DbTopology } from '../db/schema.mjs'
import {
  bareHost,
  consistsOf,
  hasWhitespace,
  joinLines,
  jsObject,
  jsString,
  redisGlobLiteral,
  redisToken,
  shellQuote,
  uriComponent,
  uriSecret
} from './escape.mjs'
import { output } from './output.mjs'
import { primaryNode, type ResolvedConnection, type ResolvedNode } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

const DIGITS = '0123456789'
const DEFAULT_MASTER_NAME = 'mymaster'

/** A canonical database index: `0` to `99999`, no sign and no leading zero. Anything else is a key prefix. */
function isDatabaseIndex(text: string): boolean {
  return text.length <= 5 && consistsOf(text, DIGITS) && String(Number(text)) === text
}

/** The database index of an account that names no database: `params.db`, as a number or as digits. */
function configuredIndex(r: ResolvedConnection): number | null {
  const value = r.params['db']
  const text = typeof value === 'number' ? String(value) : value

  return typeof text === 'string' && isDatabaseIndex(text) ? Number(text) : null
}

/** The database to `SELECT`: the one the application database names (digits), else `params.db`, else 0. */
function databaseIndex(r: ResolvedConnection): number {
  return r.database !== null && isDatabaseIndex(r.database) ? Number(r.database) : (configuredIndex(r) ?? 0)
}

/** The key prefix the application database names, when it is not a database index. */
function keyPrefix(r: ResolvedConnection): string | null {
  return r.database !== null && !isDatabaseIndex(r.database) ? r.database : null
}

/**
 * Redis keeps ACLs per node and does not replicate them, so the user has to be created on every node that can serve data,
 * or a redirect (cluster), a failover (Sentinel) or a read from a replica (replica set) lands on a node that refuses it.
 * `null` where one server holds it all.
 */
function perNodeNote(topology: DbTopology): string | null {
  if (topology === 'cluster') {
    return '# ACLs are per node: run this on every node of the cluster, replicas included'
  }

  if (topology === 'replica_set') {
    return '# ACLs are per node: run this on the master and on every replica'
  }

  return topology === 'sentinel'
    ? '# ACLs are per node: run this on the master and on every replica, or a failover promotes a node without the user'
    : null
}

function aclScript(r: ResolvedConnection): string {
  const password = r.password ?? MASK
  const prefix = keyPrefix(r)
  const pattern = prefix === null ? null : `~${redisGlobLiteral(prefix.endsWith(':') ? prefix : `${prefix}:`)}*`
  const rules = r.roles.filter(isRedisAclRule)
  const refused = r.roles.length - rules.length

  if (hasWhitespace(r.username) || hasWhitespace(password) || (prefix !== null && hasWhitespace(prefix))) {
    return '# ACL SETUSER is not written: a user name, password or key prefix with whitespace cannot be set through it'
  }

  const words = rules.flatMap((rule) => rule.trim().split(/\s+/))
  // Every word counts, in its order: a selector's `(` and `)` close their own group, and a later rule overrides an earlier
  // one. The one repetition dropped is an `on` that opens the rules, right after the `on` written here.
  const tail = ['on', `>${password}`, ...(pattern === null ? [] : [pattern]), ...(words[0] === 'on' ? words.slice(1) : words)]

  return joinLines([
    perNodeNote(r.topology),
    ['ACL', 'SETUSER', r.username, ...tail].map(redisToken).join(' '),
    refused === 0 ? null : `# not written, not one non-blank line (entries: ${String(refused)})`
  ])
}

function nodeObject({ host, port }: ResolvedNode): string {
  return `{ host: ${jsString(bareHost(host))}, port: ${String(port)} }`
}

/**
 * The outputs for a Redis user, by topology: a standalone server, a cluster or Sentinel. A replica set (a master with
 * replicas and no Sentinel) is reached as a standalone server is, at the first node, which is the master.
 */
export function redisOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const { host, port } = primaryNode(r)
  const password = r.password ?? MASK
  const scheme = r.tls ? 'rediss' : 'redis'
  const index = databaseIndex(r)
  const cluster = r.topology === 'cluster'
  // A Redis Cluster has database 0 only and refuses `SELECT`, so a cluster's URL and command name no database.
  const selected = cluster ? null : index
  const uri = `${scheme}://${uriComponent(r.username)}:${uriSecret(r.password)}@${host}:${String(port)}${selected === null ? '' : `/${String(selected)}`}`
  const cli = `redis-cli -h ${shellQuote(bareHost(host))} -p ${String(port)} --user ${shellQuote(r.username)} --pass ${shellQuote(password)}${r.tls ? ' --tls' : ''}${cluster ? ' -c' : ''}${selected === null ? '' : ` -n ${String(selected)}`}`
  const nodeRedis = cluster
    ? joinLines([
        "import { createCluster } from 'redis'",
        '',
        `const cluster = createCluster(${jsObject([
          `rootNodes: [${r.nodes.map((node) => `{ url: ${jsString(`${scheme}://${node.host}:${String(node.port)}`)} }`).join(', ')}]`,
          `defaults: { username: ${jsString(r.username)}, password: ${jsString(password)} }`
        ])})`,
        'await cluster.connect()'
      ])
    : joinLines([
        "import { createClient } from 'redis'",
        '',
        `const client = createClient(${jsObject([`url: ${jsString(uri)}`])})`,
        'await client.connect()'
      ])
  const credentials = [`username: ${jsString(r.username)}`, `password: ${jsString(password)}`]
  const tls = r.tls ? ['tls: {}'] : []
  const ioredis = cluster
    ? joinLines([
        "import { Cluster } from 'ioredis'",
        '',
        `const cluster = new Cluster([${r.nodes.map(nodeObject).join(', ')}], ${jsObject([`redisOptions: { ${[...credentials, ...tls].join(', ')} }`])})`
      ])
    : joinLines([
        "import Redis from 'ioredis'",
        '',
        `const redis = new Redis(${jsObject([
          `host: ${jsString(bareHost(host))}`,
          `port: ${String(port)}`,
          ...credentials,
          `db: ${String(index)}`,
          ...tls
        ])})`
      ])
  const sentinel = joinLines([
    "import Redis from 'ioredis'",
    '',
    `const redis = new Redis(${jsObject([
      `sentinels: [${r.nodes.map(nodeObject).join(', ')}]`,
      `name: ${jsString(r.replicaSetName ?? DEFAULT_MASTER_NAME)}`,
      ...credentials,
      `db: ${String(index)}`,
      ...tls
    ])})`
  ])
  const create = output('redis.create', 'script', 'redis', 'Create script (redis-cli)', aclScript(r), true)

  // A Sentinel node answers `SENTINEL` commands, not data commands: the only way in is a client that asks it for the master.
  if (r.topology === 'sentinel') {
    return [output('redis.sentinel', 'snippet', 'javascript', 'Sentinel (ioredis)', sentinel, true), create]
  }

  return [
    output('redis.uri', 'uri', 'text', 'Connection string', uri, true),
    output('redis.cli', 'command', 'shell', 'redis-cli', cli, true),
    output('redis.node', 'snippet', 'javascript', 'node-redis', nodeRedis, true),
    output('redis.ioredis', 'snippet', 'javascript', 'ioredis', ioredis, true),
    create
  ]
}
