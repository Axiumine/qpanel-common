import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { MASK } from '../src/connection/types.mts'
import {
  connectionInput,
  envVariables,
  HOSTILE_TEXTS,
  masked,
  outputById,
  type OutputRow,
  rows,
  runSnippet,
  shellCall,
  splitSql
} from './support/connection.mts'

const PASSWORD = 'xS3cret-Pw'

const BASE = connectionInput('postgres', {
  nodes: [
    { host: 'db2.example.test', port: 5433, position: 1 },
    { host: 'db1.example.test', port: 5432, position: 0 }
  ],
  user: { roles: ['CREATEDB', 'pg_monitor'] },
  password: PASSWORD
})

const GOLDEN: OutputRow[] = [
  [
    'postgres.uri',
    'uri',
    'text',
    'Connection string',
    'postgresql://app:xS3cret-Pw@db1.example.test:5432/shop?sslmode=disable',
    true
  ],
  [
    'postgres.dsn',
    'uri',
    'text',
    'Keyword/value connection string',
    'host=db1.example.test port=5432 dbname=shop user=app password=xS3cret-Pw sslmode=disable',
    true
  ],
  [
    'postgres.psql',
    'command',
    'shell',
    'psql',
    "PGPASSWORD='xS3cret-Pw' PGSSLMODE=disable psql -h 'db1.example.test' -p 5432 -U 'app' -d 'shop'",
    true
  ],
  [
    'postgres.env',
    'env',
    'dotenv',
    'Environment variables (libpq)',
    [
      "PGHOST='db1.example.test'",
      "PGPORT='5432'",
      "PGDATABASE='shop'",
      "PGUSER='app'",
      "PGPASSWORD='xS3cret-Pw'",
      "PGSSLMODE='disable'"
    ].join('\n'),
    true
  ],
  [
    'postgres.env-uri',
    'env',
    'dotenv',
    'Environment variable',
    "DATABASE_URL='postgresql://app:xS3cret-Pw@db1.example.test:5432/shop?sslmode=disable'",
    true
  ],
  [
    'postgres.jdbc',
    'uri',
    'text',
    'JDBC URL',
    'jdbc:postgresql://db1.example.test:5432/shop?user=app&password=xS3cret-Pw&sslmode=disable',
    true
  ],
  [
    'postgres.pool',
    'snippet',
    'javascript',
    'node-postgres Pool',
    [
      "import pg from 'pg'",
      '',
      'const pool = new pg.Pool({',
      '  host: "db1.example.test",',
      '  port: 5432,',
      '  database: "shop",',
      '  user: "app",',
      '  password: "xS3cret-Pw"',
      '})'
    ].join('\n'),
    true
  ],
  [
    'postgres.create',
    'script',
    'sql',
    'Create script',
    [
      `CREATE ROLE "app" LOGIN CREATEDB PASSWORD 'xS3cret-Pw';`,
      'CREATE DATABASE "shop" OWNER "app";',
      'GRANT ALL PRIVILEGES ON DATABASE "shop" TO "app";',
      'GRANT "pg_monitor" TO "app";'
    ].join('\n'),
    true
  ]
]

function build(overrides: Parameters<typeof connectionInput>[1]): ReturnType<typeof buildConnectionOutputs> {
  return buildConnectionOutputs(connectionInput('postgres', overrides))
}

/** A libpq keyword/value string, read the way libpq reads it. */
function parseDsn(dsn: string): Record<string, string> {
  const found: Record<string, string> = {}
  let index = 0

  while (index < dsn.length) {
    const equals = dsn.indexOf('=', index)
    const key = dsn.slice(index, equals)
    let value = ''

    index = equals + 1

    if (dsn[index] === "'") {
      index++

      while (dsn[index] !== "'") {
        if (dsn[index] === '\\') index++

        value += dsn[index]
        index++
      }

      index++
    } else {
      while (index < dsn.length && dsn[index] !== ' ') {
        value += dsn[index]
        index++
      }
    }

    found[key] = value
    index++
  }

  return found
}

describe('PostgreSQL outputs', () => {
  it('writes every output of plan section 5, in order, for the node with the lowest position', () => {
    expect(rows(buildConnectionOutputs(BASE))).toEqual(GOLDEN)
  })

  it('writes the same outputs with the mask where the password goes, before the reveal', () => {
    const before = rows(buildConnectionOutputs({ ...BASE, password: null }))

    // The mask has a `*`, which a keyword/value string must quote; every other output carries it as it is.
    expect(before).toEqual(
      GOLDEN.map((row) =>
        row[0] === 'postgres.dsn' ? masked(row, `password=${PASSWORD}`, `password='${MASK}'`) : masked(row, PASSWORD)
      )
    )
    expect(before.map((row) => row[4]).join('\n')).not.toContain('S3cret')
    expect(outputById(buildConnectionOutputs({ ...BASE, password: null }), 'postgres.psql').text).toBe(
      `PGPASSWORD='${MASK}' PGSSLMODE=disable psql -h 'db1.example.test' -p 5432 -U 'app' -d 'shop'`
    )
  })

  it('names an IPv6 node with brackets in a URL and without them where a program takes the host alone', () => {
    const outputs = build({ nodes: [{ host: '[2001:db8::1]', port: 5432, position: 0 }] })

    expect(outputById(outputs, 'postgres.uri').text).toBe('postgresql://app:xS3cret-Pw@[2001:db8::1]:5432/shop?sslmode=disable')
    expect(outputById(outputs, 'postgres.jdbc').text).toContain('jdbc:postgresql://[2001:db8::1]:5432/shop?')
    expect(outputById(outputs, 'postgres.dsn').text).toContain("host='2001:db8::1' port=5432")
    expect(outputById(outputs, 'postgres.psql').text).toContain("psql -h '2001:db8::1' -p 5432")
    expect(outputById(outputs, 'postgres.env').text).toContain("PGHOST='2001:db8::1'")
    expect(outputById(outputs, 'postgres.pool').text).toContain('host: "2001:db8::1"')
  })

  it('connects a management account to the postgres database, and creates no database for it', () => {
    const outputs = build({ database: null, user: { username: 'admin2', roles: ['CREATEROLE'] } })

    expect(outputById(outputs, 'postgres.uri').text).toBe(
      'postgresql://admin2:xS3cret-Pw@db1.example.test:5432/postgres?sslmode=disable'
    )
    expect(outputById(outputs, 'postgres.psql').text).toContain("-d 'postgres'")
    expect(outputById(outputs, 'postgres.create').text).toBe(`CREATE ROLE "admin2" LOGIN CREATEROLE PASSWORD 'xS3cret-Pw';`)
  })
})

describe('PostgreSQL outputs: a database name psql would read as a connection string', () => {
  const args = (database: string): string[] => shellCall(outputById(build({ database }), 'postgres.psql').text, 'psql').args

  it.each([
    ['an equals sign', 'host=evil.example sslmode=disable'],
    ['one equals sign', 'a=b'],
    ['the postgresql scheme', 'postgresql://evil.example/shop'],
    ['the postgres scheme', 'postgres://evil.example'],
    ['an equals sign, a quote and a backslash', "x='\\"]
  ])('hands a name with %s to psql as the value of dbname, which is never expanded', (_label, database) => {
    const passed = args(database)

    expect(passed.slice(0, 7)).toEqual(['-h', 'db1.example.test', '-p', '5432', '-U', 'app', '-d'])
    expect(passed).toHaveLength(8)
    expect(passed[7]?.startsWith('dbname=')).toBe(true)
    expect(parseDsn(passed[7] as string)).toEqual({ dbname: database })
  })

  it.each(['shop', 'my shop', 'see postgres://x', 'x postgresql://y', 'postgres:', 'postgresql', 'dbname', "it's"])(
    'passes %s as it is',
    (database) => {
      expect(args(database)[7]).toBe(database)
    }
  )

  it('writes the command of such a name in one line, quoted once for the shell and once for libpq', () => {
    expect(outputById(build({ database: 'host=evil.example' }), 'postgres.psql').text).toBe(
      "PGPASSWORD='xS3cret-Pw' PGSSLMODE=disable psql -h 'db1.example.test' -p 5432 -U 'app' -d 'dbname='\\''host=evil.example'\\'''"
    )
  })

  it('leaves the name as it is in every other output', () => {
    const outputs = build({ database: 'a=b' })

    expect(outputById(outputs, 'postgres.env').text).toContain("PGDATABASE='a=b'")
    expect(outputById(outputs, 'postgres.pool').text).toContain('database: "a=b"')
    expect(outputById(outputs, 'postgres.uri').text).toContain('/a%3Db?')
  })
})

describe('PostgreSQL outputs: sslmode', () => {
  const mode = (overrides: Parameters<typeof connectionInput>[1]): string =>
    /sslmode=([^&]*)$/.exec(outputById(build(overrides), 'postgres.uri').text)?.[1] ?? 'none'

  it('is disable for an instance without TLS and require for one with it', () => {
    expect(mode({ instance: { tls: false } })).toBe('disable')
    expect(mode({ instance: { tls: true } })).toBe('require')
  })

  it.each(['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full'])(
    'takes %s from the params, whatever the TLS flag says',
    (value) => {
      expect(mode({ instance: { tls: false, params: { sslmode: value } } })).toBe(value)
      expect(mode({ instance: { tls: true, params: { sslmode: value } } })).toBe(value)
    }
  )

  it.each([
    ['an unknown mode', 'sometimes'],
    ['a mode with other case', 'REQUIRE'],
    ['a value that is not text', 5],
    ['an empty string', ''],
    ['a value with a query string in it', 'require&host=evil']
  ])('falls back to the TLS flag for %s', (_label, value) => {
    expect(mode({ instance: { tls: false, params: { sslmode: value } } })).toBe('disable')
    expect(mode({ instance: { tls: true, params: { sslmode: value } } })).toBe('require')
  })

  it('reaches every output that carries it', () => {
    const outputs = build({ instance: { params: { sslmode: 'verify-full' } } })

    expect(outputById(outputs, 'postgres.dsn').text).toMatch(/ sslmode=verify-full$/)
    expect(outputById(outputs, 'postgres.psql').text).toContain(' PGSSLMODE=verify-full ')
    expect(outputById(outputs, 'postgres.env').text).toContain("PGSSLMODE='verify-full'")
    expect(outputById(outputs, 'postgres.env-uri').text).toContain('?sslmode=verify-full')
    expect(outputById(outputs, 'postgres.jdbc').text).toMatch(/&sslmode=verify-full$/)
  })

  it('tells node-postgres to use TLS for require, verify-ca and verify-full only', async () => {
    const option = async (value: string): Promise<unknown> => {
      const seen: Record<string, unknown>[] = []

      class Pool {
        constructor(options: Record<string, unknown>) {
          seen.push(options)
        }
      }

      await runSnippet(outputById(build({ instance: { params: { sslmode: value } } }), 'postgres.pool').text, { pg: { Pool } })

      return (seen[0] as Record<string, unknown>)['ssl']
    }

    for (const value of ['require', 'verify-ca', 'verify-full']) expect(await option(value)).toBe(true)
    for (const value of ['disable', 'allow', 'prefer']) expect(await option(value)).toBeUndefined()
  })
})

describe('PostgreSQL outputs: the create script', () => {
  const script = (overrides: Parameters<typeof connectionInput>[1]): string =>
    outputById(build(overrides), 'postgres.create').text

  it('writes the attributes in the order given, each once, and LOGIN only as the one it always writes', () => {
    expect(
      script({
        database: null,
        user: { roles: ['SUPERUSER', 'LOGIN', 'CREATEDB', 'SUPERUSER', 'REPLICATION', 'BYPASSRLS', 'CREATEROLE'] }
      })
    ).toBe(`CREATE ROLE "app" LOGIN SUPERUSER CREATEDB REPLICATION BYPASSRLS CREATEROLE PASSWORD 'xS3cret-Pw';`)
  })

  it('grants every other entry as a membership, each once, predefined or not, in the order given', () => {
    expect(
      script({
        database: null,
        user: { roles: ['pg_read_all_data', 'team role', 'pg_read_all_data', 'CREATEDB', 'pg_monitor'] }
      })
    ).toBe(
      [
        `CREATE ROLE "app" LOGIN CREATEDB PASSWORD 'xS3cret-Pw';`,
        'GRANT "pg_read_all_data" TO "app";',
        'GRANT "team role" TO "app";',
        'GRANT "pg_monitor" TO "app";'
      ].join('\n')
    )
  })

  it('treats an attribute spelled in another case as a role name, which is quoted and so cannot be taken for a keyword', () => {
    expect(script({ database: null, user: { roles: ['createdb', 'superuser'] } })).toBe(
      [`CREATE ROLE "app" LOGIN PASSWORD 'xS3cret-Pw';`, 'GRANT "createdb" TO "app";', 'GRANT "superuser" TO "app";'].join('\n')
    )
  })

  it('writes no attribute and no membership for no role', () => {
    expect(script({ user: { roles: [] } })).toBe(
      [
        `CREATE ROLE "app" LOGIN PASSWORD 'xS3cret-Pw';`,
        'CREATE DATABASE "shop" OWNER "app";',
        'GRANT ALL PRIVILEGES ON DATABASE "shop" TO "app";'
      ].join('\n')
    )
  })

  it('writes the password as an E string when it has a backslash, and with the mask when it is not revealed', () => {
    expect(script({ database: null, password: 'xa\\b' })).toBe(`CREATE ROLE "app" LOGIN PASSWORD E'xa\\\\b';`)
    expect(script({ database: null, password: null })).toBe(`CREATE ROLE "app" LOGIN PASSWORD '${MASK}';`)
  })
})

describe('PostgreSQL outputs: hostile text in the user, the password and the database', () => {
  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is carried exactly, in every place: %s',
    async (_label, text) => {
      const outputs = buildConnectionOutputs(
        connectionInput('postgres', {
          database: text,
          user: { username: text, roles: ['CREATEDB', text + 'x'] },
          password: text
        })
      )
      const uri = outputById(outputs, 'postgres.uri').text
      const parts = /^postgresql:\/\/([^:@/]*):([^@/]*)@db1\.example\.test:5432\/([^?]*)\?sslmode=disable$/.exec(uri)

      // The URI, and the JDBC URL after it: user, password and database decode to the text, and nothing else got in.
      expect(parts?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text, text])
      expect(uri).toMatch(/^[A-Za-z0-9\-_.~%:/@?&=]*$/)

      const jdbc = /^jdbc:postgresql:\/\/db1\.example\.test:5432\/([^?]*)\?user=([^&]*)&password=([^&]*)&sslmode=disable$/.exec(
        outputById(outputs, 'postgres.jdbc').text
      )

      expect(jdbc?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text, text])

      // The keyword/value string.
      expect(parseDsn(outputById(outputs, 'postgres.dsn').text)).toEqual({
        host: 'db1.example.test',
        port: '5432',
        dbname: text,
        user: text,
        password: text,
        sslmode: 'disable'
      })

      // psql: the shell hands the program exactly the text, and the two variables it sets.
      const psql = shellCall(outputById(outputs, 'postgres.psql').text, 'psql')
      const database = psql.args.at(-1) as string

      expect(psql).toEqual({
        args: ['-h', 'db1.example.test', '-p', '5432', '-U', text, '-d', database],
        pgpassword: text,
        pgsslmode: 'disable'
      })
      expect(text.includes('=') ? parseDsn(database) : { dbname: database }).toEqual({ dbname: text })

      // The snippet builds the pool with exactly the text.
      const pools: Record<string, unknown>[] = []

      await runSnippet(outputById(outputs, 'postgres.pool').text, {
        pg: {
          Pool: class {
            constructor(options: Record<string, unknown>) {
              pools.push(options)
            }
          }
        }
      })
      expect(pools).toEqual([{ host: 'db1.example.test', port: 5432, database: text, user: text, password: text }])

      // The env blocks: a value an env file can carry is set to exactly the text, and one it cannot is not set.
      const writable = !text.includes("'") && !text.includes('\n') && !text.includes('\r')

      expect(envVariables(outputById(outputs, 'postgres.env').text, ['PGDATABASE', 'PGUSER', 'PGPASSWORD'])).toEqual(
        writable ? { PGDATABASE: text, PGUSER: text, PGPASSWORD: text } : {}
      )
      expect(envVariables(outputById(outputs, 'postgres.env-uri').text, ['DATABASE_URL'])).toEqual({ DATABASE_URL: uri })

      // The create script is four statements however hostile the text, and each carries the text and nothing more.
      const statements = splitSql(outputById(outputs, 'postgres.create').text, 'postgres')
      const identifier = '("(?:[^"]|"")*")'
      const literal = "(E?'(?:[^']|'')*')"
      const quoted = (pattern: string): RegExpExecArray | null => new RegExp(`^${pattern}$`).exec(statements[0] ?? '')

      expect(statements).toHaveLength(4)
      expect(quoted(`CREATE ROLE ${identifier} LOGIN CREATEDB PASSWORD ${literal}`)).not.toBeNull()
      expect(statements[1]).toMatch(new RegExp(`^CREATE DATABASE ${identifier} OWNER ${identifier}$`))
      expect(statements[2]).toMatch(new RegExp(`^GRANT ALL PRIVILEGES ON DATABASE ${identifier} TO ${identifier}$`))
      expect(statements[3]).toMatch(new RegExp(`^GRANT ${identifier} TO ${identifier}$`))
    }
  )
})
