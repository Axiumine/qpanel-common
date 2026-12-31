import type { DbEngine } from '../db/schema.mjs'

/**
 * The role catalogues of the database engines (plan §2): what the UI offers for `db_account.roles` and
 * `app_database_user.roles`, and what `checkRoles` tells a known entry from a free one with.
 *
 * ⚠️ Browser-safe, like everything under `src/catalogues/` and `src/connection/` (ADR-010): pure functions, no `node:`
 * import, no Node global. ESLint and `test/browserSafe.test.mts` fail the day one appears.
 *
 * A catalogue is advice, never a gate: a free entry is allowed and the UI shows a warning for it. Entries are matched
 * as written, case included: the catalogue holds the canonical spelling, and a spelling that differs from it is a free
 * entry.
 */

/** MongoDB roles that are granted on one database: the application database, or any other named with `role@db`. */
export const MONGODB_DATABASE_ROLES = ['read', 'readWrite', 'dbAdmin', 'dbOwner', 'userAdmin'] as const

/** MongoDB roles that exist only on the `admin` database: cluster, backup, all-database and superuser roles. */
export const MONGODB_ADMIN_ROLES = [
  'clusterAdmin',
  'clusterManager',
  'clusterMonitor',
  'hostManager',
  'backup',
  'restore',
  'readAnyDatabase',
  'readWriteAnyDatabase',
  'userAdminAnyDatabase',
  'dbAdminAnyDatabase',
  'root'
] as const

/** Every MongoDB role of the catalogue, stored as `role` or as `role@db`. */
export const MONGODB_ROLES = [...MONGODB_DATABASE_ROLES, ...MONGODB_ADMIN_ROLES] as const

/** PostgreSQL role attributes: keywords of `CREATE ROLE`. */
export const POSTGRES_ATTRIBUTES = ['SUPERUSER', 'CREATEDB', 'CREATEROLE', 'REPLICATION', 'BYPASSRLS', 'LOGIN'] as const

/** PostgreSQL predefined roles a user becomes a member of (`GRANT <role> TO <user>`). */
export const POSTGRES_MEMBERSHIPS = [
  'pg_read_all_data',
  'pg_write_all_data',
  'pg_monitor',
  'pg_signal_backend',
  'pg_read_all_settings',
  'pg_read_all_stats',
  'pg_stat_scan_tables',
  'pg_read_server_files',
  'pg_write_server_files',
  'pg_execute_server_program',
  'pg_checkpoint',
  'pg_maintain',
  'pg_use_reserved_connections',
  'pg_create_subscription'
] as const

/** Every PostgreSQL entry of the catalogue: the attributes, then the memberships. */
export const POSTGRES_ROLES = [...POSTGRES_ATTRIBUTES, ...POSTGRES_MEMBERSHIPS] as const

/** MySQL privileges, as `GRANT <privilege> ON <database>.* TO …` spells them. */
export const MYSQL_PRIVILEGES = [
  'ALL PRIVILEGES',
  'GRANT OPTION',
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
  'CREATE',
  'DROP',
  'ALTER',
  'INDEX',
  'RELOAD',
  'PROCESS',
  'REPLICATION SLAVE',
  'REPLICATION CLIENT',
  'ALTER ROUTINE',
  'CREATE ROUTINE',
  'CREATE TEMPORARY TABLES',
  'CREATE VIEW',
  'SHOW VIEW',
  'EXECUTE',
  'EVENT',
  'TRIGGER',
  'REFERENCES',
  'LOCK TABLES',
  'SHOW DATABASES',
  'SHUTDOWN',
  'SUPER',
  'FILE',
  'CREATE USER',
  'CREATE ROLE',
  'DROP ROLE',
  'CREATE TABLESPACE',
  'USAGE'
] as const

/**
 * The MySQL privileges that exist only globally: `GRANT … ON *.*`. A database-level grant of one is error 1221, so a create
 * script writes them apart from the rest.
 */
export const MYSQL_GLOBAL_PRIVILEGES = [
  'RELOAD',
  'PROCESS',
  'REPLICATION SLAVE',
  'REPLICATION CLIENT',
  'SHOW DATABASES',
  'SHUTDOWN',
  'SUPER',
  'FILE',
  'CREATE USER',
  'CREATE ROLE',
  'DROP ROLE',
  'CREATE TABLESPACE'
] as const

/**
 * Redis has no list of roles: a user's role is one ACL rule string, and any rule that is a single non-blank line is
 * accepted (`isRedisAclRule`). These are suggestions for the form, not a catalogue.
 */
export const REDIS_ACL_EXAMPLES = ['on ~app:* +@all -@dangerous'] as const

/** Neo4j's built-in roles. A role of one's own is a free entry. */
export const NEO4J_ROLES = ['reader', 'editor', 'publisher', 'architect', 'admin', 'PUBLIC'] as const

/** What a Qdrant API key allows: Qdrant has no users and no roles of its own to create. */
export const QDRANT_ROLES = ['read_only', 'read_write', 'manage'] as const

/** What the UI offers per engine. Redis holds examples of a free-form rule, see `REDIS_ACL_EXAMPLES`. */
export const ROLE_CATALOGUES: Readonly<Record<DbEngine, readonly string[]>> = {
  mongodb: MONGODB_ROLES,
  postgres: POSTGRES_ROLES,
  mysql: MYSQL_PRIVILEGES,
  redis: REDIS_ACL_EXAMPLES,
  neo4j: NEO4J_ROLES,
  qdrant: QDRANT_ROLES
}

/** What `checkRoles` makes of a list of entries, each kept in the order it came in. */
export interface RoleCheck {
  /** Entries the catalogue (or, for Redis, the rule shape) accepts. */
  readonly known: string[]
  /** Free entries: the UI shows a warning for each, and the write is allowed. */
  readonly unknown: string[]
}

/** A MongoDB entry read as `role` or `role@db`. `db` is `null` when the entry names no database. */
export interface MongoRole {
  readonly role: string
  readonly db: string | null
}

/** Characters MongoDB refuses in a database name, plus `@`, which `role@db` uses as its separator. */
const MONGODB_FORBIDDEN_DATABASE_CHARACTERS = '/\\. "$*<>:|?@\0'

/**
 * Reads a MongoDB entry, which is `role` or `role@db`, and says nothing about whether the role exists. Returns `null` when
 * the shape is wrong: nothing before the `@`, nothing after it, a second `@`, or a database name MongoDB would refuse
 * (`/ \ . " $ * < > : | ?`, a space or a NUL).
 */
export function parseMongoRole(entry: string): MongoRole | null {
  const separator = entry.indexOf('@')

  if (separator === -1) {
    return entry === '' ? null : { role: entry, db: null }
  }

  const role = entry.slice(0, separator)
  const db = entry.slice(separator + 1)

  if (role === '' || db === '' || [...db].some((character) => MONGODB_FORBIDDEN_DATABASE_CHARACTERS.includes(character))) {
    return null
  }

  return { role, db }
}

/** `true` for a Redis ACL rule the form can accept: at least one character that is not whitespace, and a single line. */
export function isRedisAclRule(rule: string): boolean {
  return rule.trim() !== '' && !rule.includes('\n') && !rule.includes('\r')
}

function isKnownMongoRole(entry: string): boolean {
  const parsed = parseMongoRole(entry)

  return parsed !== null && (MONGODB_ROLES as readonly string[]).includes(parsed.role)
}

const IS_KNOWN: Readonly<Record<DbEngine, (entry: string) => boolean>> = {
  mongodb: isKnownMongoRole,
  postgres: (entry) => (POSTGRES_ROLES as readonly string[]).includes(entry),
  mysql: (entry) => (MYSQL_PRIVILEGES as readonly string[]).includes(entry),
  redis: isRedisAclRule,
  neo4j: (entry) => (NEO4J_ROLES as readonly string[]).includes(entry),
  qdrant: (entry) => (QDRANT_ROLES as readonly string[]).includes(entry)
}

/**
 * Sorts `roles` of one engine into the entries its catalogue knows and the free ones, keeping the order and every
 * duplicate. It never throws and never rejects a free entry: the caller shows a warning for `unknown`.
 *
 * - MongoDB: `role` or `role@db`, the role part in `MONGODB_ROLES` and the shape valid (`parseMongoRole`).
 * - PostgreSQL, MySQL, Neo4j and Qdrant: an entry of `POSTGRES_ROLES`, `MYSQL_PRIVILEGES`, `NEO4J_ROLES` or `QDRANT_ROLES`,
 *   spelled exactly like it.
 * - Redis: one ACL rule, which `isRedisAclRule` accepts; nothing about the rule itself is checked.
 */
export function checkRoles(engine: DbEngine, roles: readonly string[]): RoleCheck {
  const isKnown = IS_KNOWN[engine]
  const known: string[] = []
  const unknown: string[] = []

  for (const role of roles) {
    const bucket = isKnown(role) ? known : unknown

    bucket.push(role)
  }

  return { known, unknown }
}
