import type { DbEngine, DbTopology } from '../db/schema.mjs'

/**
 * What the SPA shows in place of a password it has not revealed yet. Fixed, so a masked output never carries a partial
 * secret: not a length, not a prefix, not a hash.
 */
export const MASK = '********'

/**
 * The input of the builders is unusable: a host that is not a host name, a port out of range, no nodes, an empty user
 * name, an empty password, text that is not well-formed Unicode or holds a control character.
 *
 * ⚠️ The message is fixed and names only the field: it never quotes the value, because the value may be a user name, a
 * host or the password itself.
 */
export class ConnectionInputError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ConnectionInputError'
  }
}

/**
 * One `db_instance`, as the builders need it. `params` is the instance's `jsonb` of engine defaults; these keys are read, and
 * a value of another type is ignored:
 * - `authSource` (MongoDB, text): the authentication database, when neither the user nor the database decides it.
 * - `sslmode` (PostgreSQL, text): `disable`, `allow`, `prefer`, `require`, `verify-ca` or `verify-full`.
 * - `db` (Redis, integer or digits): the database index of an account that names no database.
 * - `charset` and `collation` (MySQL, text): the character set and collation `CREATE DATABASE` uses.
 * - `noBackslashEscapes` (MySQL, boolean, default `false`): the server runs with `NO_BACKSLASH_ESCAPES` in its `sql_mode`, so it
 *   reads a backslash in a string literal literally. When `true` the create script stops doubling backslashes; every other
 *   output is the same. Only the boolean `true` counts.
 * - `partialRevokes` (MySQL, boolean, default `false`): the server runs with `partial_revokes` on, so it has no wildcards in
 *   the database of a `GRANT`. When `true` the create script writes that name as it is, without a backslash before `_`, `%`
 *   and `\`. Only the boolean `true` counts.
 */
export interface InstanceDescription {
  readonly engine: DbEngine
  readonly topology: DbTopology
  /** The MongoDB replica set name, or the Redis Sentinel master name. */
  readonly replicaSetName: string | null
  readonly tls: boolean
  /** MongoDB's DNS seed list host: when set, the URI is `mongodb+srv://` and the nodes are not listed. */
  readonly srvHost: string | null
  readonly params: Readonly<Record<string, unknown>>
}

/**
 * One `db_instance_node`. The nodes are listed in `position` order, the first being the one a single-host output names,
 * unless `ConnectionInput.nodeChoice` says otherwise. `host` is a DNS name, an IPv4 address or an IPv6 address, bare (as the services store it) or in brackets.
 */
export interface NodeDescription {
  readonly host: string
  readonly port: number
  readonly position: number
  /** `db_instance_node.node_role`, free text. Read only when `nodeChoice` is `by_role`. */
  readonly nodeRole?: string | null
}

/** One `app_database_user` or `db_account`: who connects, with which roles. */
export interface UserDescription {
  /** The user name; for Qdrant, which has no users, the name of the API key (the password is the key). */
  readonly username: string
  /** The MySQL host part of `'user'@'host'`; `%` when `null`. */
  readonly hostPattern: string | null
  /** Entries as `checkRoles` reads them: MongoDB `role` or `role@db`, PostgreSQL, MySQL, Neo4j and Qdrant names, one Redis ACL rule. */
  readonly roles: readonly string[]
  /** `auth_database` of a `db_account` or an `app_database_user`, MongoDB's `authSource`. `null` when none is stored. */
  readonly authDatabase: string | null
}

/**
 * How the nodes are chosen and ordered. `first`: as they are listed, by `position`. `by_role`: the node that takes writes
 * first (`primary` or `master`), then a `router`, `proxy` or `mongos`, then the others as listed, an unknown role among them;
 * a `witness`, `arbiter`, `arbitrator` or `sentinel` is left out. In a Sentinel topology a client talks to the Sentinels, so
 * the nodes marked `sentinel` are the ones kept, when there are any.
 */
export type NodeChoice = 'first' | 'by_role'

export interface ConnectionInput {
  readonly instance: InstanceDescription
  readonly nodes: readonly NodeDescription[]
  /**
   * The `app_database.name`: a database name, or for Redis a database index or key prefix. `null` for a management account,
   * which connects to the instance and not to one database.
   */
  readonly database: string | null
  readonly user: UserDescription
  /** The revealed password, or `null` before the reveal: every output then carries `MASK` where the password goes. */
  readonly password: string | null
  /** `first` when left out. */
  readonly nodeChoice?: NodeChoice
}

export type OutputKind = 'uri' | 'command' | 'env' | 'snippet' | 'script'

export type OutputLanguage = 'text' | 'shell' | 'dotenv' | 'javascript' | 'sql' | 'redis' | 'cypher'

/** One thing the SPA can show and copy. */
export interface ConnectionOutput {
  /** Stable across calls and across masked and revealed: `mongodb.uri`, `postgres.psql`, … */
  readonly id: string
  readonly kind: OutputKind
  readonly language: OutputLanguage
  readonly label: string
  readonly text: string
  /** `true` when the password is part of `text` (the mask until it is revealed); `false` when `text` is the same either way. */
  readonly secret: boolean
}
