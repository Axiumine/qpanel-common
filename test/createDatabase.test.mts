import {
  type CompiledQuery,
  type DatabaseConnection,
  DummyDriver,
  type Kysely,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  sql
} from 'kysely'
import { describe, expect, expectTypeOf, it, vi } from 'vitest'

import {
  createDatabase,
  createDatabaseFromDialect,
  createPool,
  DatabaseConfigError,
  type DatabaseOptions
} from '../src/db/createDatabase.mts'
import { type Database, DATABASE_SCHEMA } from '../src/db/schema.mts'

/** A driver that hands back `rows` for every query and remembers what it was asked. */
class RowsDriver extends DummyDriver {
  readonly queries: CompiledQuery[] = []
  readonly #rows: Record<string, unknown>[]

  constructor(rows: Record<string, unknown>[]) {
    super()
    this.#rows = rows
  }

  override acquireConnection(): Promise<DatabaseConnection> {
    return Promise.resolve({
      executeQuery: (query) => {
        this.queries.push(query)

        return Promise.resolve({ rows: this.#rows as never })
      },
      streamQuery: () => {
        throw new Error('streamQuery is not used')
      }
    })
  }
}

function dummyDatabase(rows: Record<string, unknown>[] = []): {
  db: ReturnType<typeof createDatabaseFromDialect>
  driver: RowsDriver
} {
  const driver = new RowsDriver(rows)

  return {
    driver,
    db: createDatabaseFromDialect({
      createAdapter: () => new PostgresAdapter(),
      createDriver: () => driver,
      createIntrospector: (db) => new PostgresIntrospector(db),
      createQueryCompiler: () => new PostgresQueryCompiler()
    })
  }
}

// What each camelCase key of `Database` is in SQL. `Record<keyof Database, …>` makes a table that is added to the type
// and not to this list a compile error.
const TABLES: Record<keyof Database, string> = {
  admin: 'admin',
  secret: 'secret',
  auditEvent: 'audit_event',
  registrar: 'registrar',
  client: 'client',
  clientNote: 'client_note',
  pageNote: 'page_note',
  domain: 'domain',
  subdomain: 'subdomain',
  service: 'service',
  datacenter: 'datacenter',
  datacenterDetailMapView: 'datacenter_detail_map_view',
  datacenterMapView: 'datacenter_map_view',
  datacenterProvider: 'datacenter_provider',
  server: 'server',
  serverRaidGroup: 'server_raid_group',
  serverDisk: 'server_disk',
  isoImage: 'iso_image',
  gpu: 'gpu',
  serverGpu: 'server_gpu',
  serverNetworkCard: 'server_network_card',
  serverReverseDns: 'server_reverse_dns',
  dbInstance: 'db_instance',
  dbInstanceNode: 'db_instance_node',
  dbInstanceNodeAddress: 'db_instance_node_address',
  dbAccount: 'db_account',
  appDatabase: 'app_database',
  appDatabaseUser: 'app_database_user',
  subdomainAppDatabase: 'subdomain_app_database',
  sshAccess: 'ssh_access',
  sshUser: 'ssh_user',
  serverSystemUser: 'server_system_user',
  sshLogin: 'ssh_login',
  sshKey: 'ssh_key',
  sshAddress: 'ssh_address',
  sshHostKey: 'ssh_host_key',
  sshIdentity: 'ssh_identity',
  sshUserIdentity: 'ssh_user_identity',
  serviceCredential: 'service_credential',
  domainReminder: 'domain_reminder',
  emailChange: 'email_change'
}

const URL_WITH_PASSWORD = 'postgres://qpanel_dev_app:xp%40ss-w0rd-Zq9@postgres.example.test:5432/qpanel_dev'

function captureError(action: () => unknown): unknown {
  try {
    action()
  } catch (error) {
    return error
  }

  return undefined
}

function expectConfigError(action: () => unknown, message: string): void {
  const caught = captureError(action)

  expect(caught).toBeInstanceOf(DatabaseConfigError)
  expect((caught as DatabaseConfigError).name).toBe('DatabaseConfigError')
  expect((caught as DatabaseConfigError).message).toBe(message)
  expect((caught as DatabaseConfigError).cause).toBeUndefined()
}

describe('createDatabaseFromDialect: the SQL it compiles', () => {
  it.each(Object.entries(TABLES))('qualifies %s as "qpanel"."%s"', (key, table) => {
    const { db } = dummyDatabase()

    expect(
      db
        .selectFrom(key as keyof Database)
        .selectAll()
        .compile().sql
    ).toBe(`select * from "qpanel"."${table}"`)
  })

  it('uses the schema the Database type names', () => {
    const { db } = dummyDatabase()

    expect(db.selectFrom('admin').selectAll().compile().sql).toBe(`select * from "${DATABASE_SCHEMA}"."admin"`)
  })

  it('writes the columns of a select in snake_case and binds the values', () => {
    const { db } = dummyDatabase()
    const query = db
      .selectFrom('dbInstance')
      .select(['id', 'replicaSetName', 'srvHost', 'tls'])
      .where('replicaSetName', '=', 'rs0')
      .where('environments', 'is not', null)
      .compile()

    expect(query.sql).toBe(
      'select "id", "replica_set_name", "srv_host", "tls" from "qpanel"."db_instance" where "replica_set_name" = $1 and "environments" is not null'
    )
    expect(query.parameters).toEqual(['rs0'])
  })

  it('writes an insert with snake_case columns into the qpanel table', () => {
    const { db } = dummyDatabase()
    const query = db
      .insertInto('dbInstanceNode')
      .values({ idDbInstance: 'a', idDatacenter: 'b', idServer: 'c', nodeRole: 'primary' })
      .returning(['id', 'createdAt'])
      .compile()

    expect(query.sql).toBe(
      'insert into "qpanel"."db_instance_node" ("id_db_instance", "id_datacenter", "id_server", "node_role") values ($1, $2, $3, $4) returning "id", "created_at"'
    )
    expect(query.parameters).toEqual(['a', 'b', 'c', 'primary'])
  })

  it('writes an update and a delete against the qpanel tables', () => {
    const { db } = dummyDatabase()
    const update = db.updateTable('admin').set({ passwordHash: 'hash' }).where('id', '=', 1).compile()
    const remove = db.deleteFrom('clientNote').where('idClient', '=', 'c').compile()

    expect(update.sql).toBe('update "qpanel"."admin" set "password_hash" = $1 where "id" = $2')
    expect(remove.sql).toBe('delete from "qpanel"."client_note" where "id_client" = $1')
  })

  it('qualifies every table of a join, and a column that names its table with it', () => {
    const { db } = dummyDatabase()
    const query = db
      .selectFrom('subdomainAppDatabase')
      .innerJoin('appDatabaseUser', 'appDatabaseUser.id', 'subdomainAppDatabase.idAppDatabaseUser')
      .select(['appDatabaseUser.username', 'subdomainAppDatabase.idSubdomain'])
      .compile()

    expect(query.sql).toBe(
      'select "qpanel"."app_database_user"."username", "qpanel"."subdomain_app_database"."id_subdomain" from "qpanel"."subdomain_app_database" inner join "qpanel"."app_database_user" on "qpanel"."app_database_user"."id" = "qpanel"."subdomain_app_database"."id_app_database_user"'
    )
  })

  it('sends a sql template as written, without the schema', () => {
    const { db } = dummyDatabase()

    expect(sql`select 1 from qpanel.admin`.compile(db).sql).toBe('select 1 from qpanel.admin')
  })
})

describe('createDatabaseFromDialect: the rows it returns', () => {
  it('turns the columns of a row into camelCase', async () => {
    const created = new Date('2026-11-27T10:00:00Z')
    const { db, driver } = dummyDatabase([{ id: 'x', id_db_instance: 'i', replica_set_name: 'rs0', created_at: created }])

    const rows = await db.selectFrom('dbAccount').select(['id', 'idDbInstance', 'createdAt']).execute()

    expect(rows).toEqual([{ id: 'x', idDbInstance: 'i', replicaSetName: 'rs0', createdAt: created }])
    expect(driver.queries.map((query) => query.sql)).toEqual([
      'select "id", "id_db_instance", "created_at" from "qpanel"."db_account"'
    ])
  })

  it('leaves the keys inside a jsonb value exactly as stored', async () => {
    const params = { auth_source: 'admin', nested_value: { some_key: [{ inner_key: 1 }] }, camelKey: true }
    const { db } = dummyDatabase([{ id: 'x', params }])

    const [row] = await db.selectFrom('dbInstance').select(['id', 'params']).execute()

    expect(row?.params).toEqual(params)
  })
})

describe('createPool', () => {
  it('builds a pool from the connection string, the size and the application name, without connecting', async () => {
    const pool = createPool({ connectionString: URL_WITH_PASSWORD, max: 3, applicationName: 'qpanel-resource' })

    try {
      expect(pool.options.connectionString).toBe(URL_WITH_PASSWORD)
      expect(pool.options.max).toBe(3)
      expect(pool.options.application_name).toBe('qpanel-resource')
      expect(pool.totalCount).toBe(0)
    } finally {
      await pool.end()
    }
  })

  it('leaves the size to the pg default and the application name unset when they are not given', async () => {
    const pool = createPool({ connectionString: 'postgresql://u@localhost/qpanel_test' })

    try {
      expect(pool.options.max).toBe(10)
      expect(pool.options.application_name).toBeUndefined()
    } finally {
      await pool.end()
    }
  })

  it('accepts both PostgreSQL schemes and a pool of one', async () => {
    for (const connectionString of ['postgres://u@h/d', 'postgresql://u@h/d']) {
      const pool = createPool({ connectionString, max: 1 })

      expect(pool.options.max).toBe(1)
      await pool.end()
    }
  })

  it('hands the error of an idle client to onPoolError', async () => {
    const onPoolError = vi.fn<(error: Error) => void>()
    const pool = createPool({ connectionString: 'postgres://u@h/d', onPoolError })
    const error = new Error('the server went away')

    try {
      expect(pool.listenerCount('error')).toBe(1)
      pool.emit('error', error)
      expect(onPoolError).toHaveBeenCalledExactlyOnceWith(error)
    } finally {
      await pool.end()
    }
  })

  it('ignores the error of an idle client by default, instead of letting the unhandled event end the process', async () => {
    const pool = createPool({ connectionString: 'postgres://u@h/d' })

    try {
      expect(pool.listenerCount('error')).toBe(1)
      expect(pool.emit('error', new Error('the server went away'))).toBe(true)
    } finally {
      await pool.end()
    }
  })

  it('keeps a date as the text PostgreSQL sent and parses every other type as pg does', async () => {
    const pool = createPool({ connectionString: 'postgres://u@h/d' })

    try {
      const getTypeParser = (pool.options.types as NonNullable<typeof pool.options.types>).getTypeParser

      expect(getTypeParser(1082)('2026-12-31')).toBe('2026-12-31')
      expect(getTypeParser(1082, 'text')('2026-12-31')).toBe('2026-12-31')
      expect(getTypeParser(1184)('2026-11-27 10:00:00+00')).toEqual(new Date('2026-11-27T10:00:00Z'))
      expect(getTypeParser(20)('9223372036854775807')).toBe('9223372036854775807')
      expect(getTypeParser(23)('42')).toBe(42)
      expect(getTypeParser(23, 'binary')(Buffer.from([0, 0, 1, 0]))).toBe(256)
      expect(getTypeParser(3802)('{"auth_source":"admin"}')).toEqual({ auth_source: 'admin' })
    } finally {
      await pool.end()
    }
  })

  it.each([
    ['an empty string', ''],
    ['text that is not a URL', 'not a url'],
    ['a key/value DSN', 'host=localhost dbname=qpanel_dev'],
    ['a relative path', '/var/run/postgresql']
  ])('refuses %s without echoing it', (_label, connectionString) => {
    expectConfigError(() => createPool({ connectionString }), 'Database connection string is not a valid URL')
  })

  it('refuses a URL of another scheme, and says nothing about the URL', () => {
    for (const connectionString of [
      'mysql://qpanel_dev_app:xp%40ss-w0rd-Zq9@h/d',
      'xpostgres://u@h/d',
      'redis://u:xsecret-Zq9@h:6379',
      'postgres+tls://u@h/d'
    ]) {
      expectConfigError(
        () => createPool({ connectionString }),
        'Database connection string must use the postgres: or postgresql: scheme'
      )
    }
  })

  it('refuses a missing connection string from a caller that is not type-checked', () => {
    expectConfigError(
      () => createPool({ connectionString: undefined } as unknown as DatabaseOptions),
      'Database connection string is not a valid URL'
    )
  })

  it.each([
    ['zero', 0],
    ['negative', -1],
    ['fractional', 1.5],
    ['not a number', Number.NaN],
    ['infinite', Number.POSITIVE_INFINITY]
  ])('refuses a pool size that is %s', (_label, max) => {
    expectConfigError(
      () => createPool({ connectionString: 'postgres://u@h/d', max }),
      'Database pool size must be a positive integer'
    )
  })
})

describe('createDatabase', () => {
  it('returns a Kysely instance typed with Database that compiles through the qpanel plugins', async () => {
    const db = createDatabase({ connectionString: URL_WITH_PASSWORD, max: 2, applicationName: 'qpanel-test' })

    try {
      expectTypeOf(db).toEqualTypeOf<Kysely<Database>>()
      expect(db.selectFrom('dbInstanceNode').select('idDbInstance').compile().sql).toBe(
        'select "id_db_instance" from "qpanel"."db_instance_node"'
      )
    } finally {
      await db.destroy()
    }
  })

  it('queries through the pool, and the failure of a connection says nothing about the connection string', async () => {
    const db = createDatabase({ connectionString: 'postgres://qpanel_dev_app:xp%40ss-w0rd-Zq9@127.0.0.1:1/qpanel_dev' })

    try {
      const error = await db
        .selectFrom('admin')
        .selectAll()
        .execute()
        .then(
          () => undefined,
          (rejection: unknown) => rejection as NodeJS.ErrnoException
        )

      // A closed loopback port is refused on a workstation and answered "no route" by the egress guard of the hardened runner (ADR-051).
      expect(['ECONNREFUSED', 'EHOSTUNREACH']).toContain(error?.code)
      expect(JSON.stringify([error?.message, error?.stack])).not.toMatch(/p%40ss|p@ss|w0rd-Zq9|qpanel_dev_app/)
    } finally {
      await db.destroy()
    }
  })

  it('refuses a bad connection string with a DatabaseConfigError before it builds anything', () => {
    expectConfigError(
      () => createDatabase({ connectionString: 'mysql://u@h/d' }),
      'Database connection string must use the postgres: or postgresql: scheme'
    )
  })
})
