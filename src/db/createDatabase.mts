import { CamelCasePlugin, type Dialect, Kysely, PostgresDialect, WithSchemaPlugin } from 'kysely'
import { type CustomTypesConfig, Pool, types as pgTypes } from 'pg'

import { type Database, DATABASE_SCHEMA } from './schema.mjs'

/**
 * The options of `createDatabase` or `createPool` are unusable.
 *
 * ⚠️ The message is fixed and the cause is not chained: the connection string carries the database password, and
 * `new URL` and `pg` both quote their input.
 */
export class DatabaseConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DatabaseConfigError'
  }
}

export interface DatabaseOptions {
  /** A `postgres://` or `postgresql://` URL, with the user and password percent-encoded. Never logged, never in an error. */
  readonly connectionString: string
  /** The most connections the pool opens, a positive integer. Defaults to the `pg` default (10). */
  readonly max?: number
  /** Shown in `pg_stat_activity.application_name`: tells the services apart on the server. */
  readonly applicationName?: string
  /**
   * Called with the error of an idle client the pool dropped (the server restarted, the network went away). The pool
   * already discards that client and opens a new one on demand, so the default is to ignore it. `pg` would otherwise
   * raise an unhandled `error` event, which ends the process. A service that wants these in its log passes this.
   */
  readonly onPoolError?: (error: Error) => void
}

const POSTGRES_PROTOCOLS = ['postgres:', 'postgresql:']

/**
 * `pg` parses `date` into a `Date` at local midnight, so a `2026-12-31` expiry becomes `2026-12-30T23:00:00Z` on a
 * server in Rome and the day is wrong as soon as it is serialized. The `Database` type says `string`, so the value is
 * kept as the text PostgreSQL sent. Every other type is parsed as `pg` parses it.
 */
const TYPES: CustomTypesConfig = {
  getTypeParser: (id, format) => (id === pgTypes.builtins.DATE ? (value: string) => value : pgTypes.getTypeParser(id, format))
}

function assertConnectionString(connectionString: string): void {
  let protocol: string

  try {
    protocol = new URL(connectionString).protocol
  } catch {
    throw new DatabaseConfigError('Database connection string is not a valid URL')
  }

  if (!POSTGRES_PROTOCOLS.includes(protocol)) {
    throw new DatabaseConfigError('Database connection string must use the postgres: or postgresql: scheme')
  }
}

function assertMax(max: number): void {
  if (!Number.isInteger(max) || max < 1) {
    throw new DatabaseConfigError('Database pool size must be a positive integer')
  }
}

function ignorePoolError(): void {
  // The pool has already dropped the client that failed: see `DatabaseOptions.onPoolError`.
}

/**
 * A `pg` pool for `options`. It opens no connection until the first query, so a wrong host shows up there, not here.
 * Throws `DatabaseConfigError` for a connection string that is not a PostgreSQL URL and for a `max` that is not a positive
 * integer.
 */
export function createPool({ connectionString, max, applicationName, onPoolError }: DatabaseOptions): Pool {
  assertConnectionString(connectionString)

  if (max !== undefined) {
    assertMax(max)
  }

  const pool = new Pool({ connectionString, max, application_name: applicationName, types: TYPES })

  pool.on('error', onPoolError ?? ignorePoolError)

  return pool
}

/**
 * A Kysely instance over `dialect`, with the plugins every qPanel query goes through: `WithSchemaPlugin('qpanel')`, so
 * `selectFrom('dbInstance')` is `from "qpanel"."db_instance"`, and `CamelCasePlugin`, so `idDbInstance` is
 * `"id_db_instance"` in SQL and the other way round in a result.
 *
 * `maintainNestedObjectKeys` is on: only the columns of a row are renamed, never the keys inside a `jsonb` value
 * (`params`, `detail`), which are data and come back exactly as stored.
 *
 * `createDatabase` is this over a `pg` pool. A test that must not reach a database passes Kysely's `DummyDriver`.
 * The schema plugin qualifies the tables the query builder names: a `sql` template is sent as written.
 */
export function createDatabaseFromDialect(dialect: Dialect): Kysely<Database> {
  return new Kysely<Database>({
    dialect,
    plugins: [new WithSchemaPlugin(DATABASE_SCHEMA), new CamelCasePlugin({ maintainNestedObjectKeys: true })]
  })
}

/**
 * The Kysely instance a qPanel service queries through, over a `pg` pool for `options`. Connect as `qpanel_<env>_app`
 * (`DATABASE_URL`), never as the migrator. `await db.destroy()` ends the pool.
 */
export function createDatabase(options: DatabaseOptions): Kysely<Database> {
  return createDatabaseFromDialect(new PostgresDialect({ pool: createPool(options) }))
}
