import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import { POSTGRES_ATTRIBUTES } from '../../src/catalogues/roles.mts'
import { buildConnectionOutputs } from '../../src/connection/outputs.mts'
import { buildSshOutputs, type SshInput } from '../../src/connection/ssh.mts'
import { type ConnectionInput, ConnectionInputError } from '../../src/connection/types.mts'
import { DB_ENGINES, DB_TOPOLOGIES } from '../../src/db/schema.mts'
import {
  connectionInput,
  decodeSqlIdentifier,
  decodeSqlLiteral,
  envVariables,
  outputById,
  parseConninfo,
  readCypher,
  runSnippet,
  shellCall,
  splitRedisArguments,
  splitSql
} from '../support/connection.mts'
import { controlCharacter, hostileText } from './arbitraries.ts'

/**
 * Whole outputs for any user name, password and database name: every value is read back out of each output by the program
 * (or a reader of the language) it is written for, so nothing is lost and nothing breaks out of its place.
 */

const user = hostileText(1)
const password = hostileText(1)
const database = hostileText(1)

function text(input: ConnectionInput, id: string): string {
  return outputById(buildConnectionOutputs(input), id).text
}

/** An RFC 3986 split of `scheme://user:password@hosts/path?query`: strict, so an unencoded delimiter shows. */
function parseUri(uri: string): { user: string; password: string; hosts: string; path: string; query: URLSearchParams } {
  const match = /^[a-z+]+:\/\/([^:@/?#]*):([^@/?#]*)@([^/?#]*)(?:\/([^/?#]*))?(?:\?([^#]*))?$/.exec(uri)

  // Printable ASCII with no space or quote: the same text is pasted into a shell, an env file and a string.
  if (match === null || !/^[!-~]*$/.test(uri) || /["'`\\$]/.test(uri)) throw new Error(`not a safe URI: ${uri}`)

  const [, name = '', secret = '', hosts = '', path = '', query = ''] = match

  return {
    user: decodeURIComponent(name),
    password: decodeURIComponent(secret),
    hosts,
    path: decodeURIComponent(path),
    query: new URLSearchParams(query)
  }
}

/** The variables an env block must set for `values`: one with a quote or a line break is left out, never altered. */
function writable(values: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(values).filter(([, value]) => !/['\r\n]/.test(value)))
}

/** The object a snippet hands to the driver's constructor or factory. */
async function driverOptions(snippet: string, binding: string, method: string | null): Promise<unknown> {
  const calls: unknown[] = []
  const record = function (options: unknown): { connect: () => void } {
    calls.push(options)

    return { connect: () => undefined }
  }

  await runSnippet(snippet, { [binding]: method === null ? record : { [method]: record } })
  expect(calls).toHaveLength(1)

  return calls[0]
}

/** A double-quoted SQL identifier. */
const NAME = '"(?:[^"]|"")*"'

const SQL_LITERAL = {
  postgres: String.raw`E'(?:\\[\s\S]|''|[^'\\])*'|'(?:[^']|'')*'`,
  mysql: String.raw`'(?:\\[\s\S]|''|[^'\\])*'`,
  'mysql-no-backslash-escapes': String.raw`'(?:[^']|'')*'`
}

describe('PostgreSQL outputs, fuzzed', () => {
  it('URI, JDBC URL, DSN and pool snippet carry the user, password and database unchanged', async () => {
    await fc.assert(
      fc.property(user, password, database, async (username, secret, name) => {
        const input = connectionInput('postgres', { user: { username }, password: secret, database: name })
        const uri = parseUri(text(input, 'postgres.uri'))
        const jdbc = new URL(text(input, 'postgres.jdbc').slice('jdbc:'.length))

        expect([uri.user, uri.password, uri.path, uri.hosts]).toEqual([username, secret, name, 'db1.example.test:5432'])
        expect([jdbc.searchParams.get('user'), jdbc.searchParams.get('password')]).toEqual([username, secret])
        expect(await driverOptions(text(input, 'postgres.pool'), 'pg', 'Pool')).toEqual({
          host: 'db1.example.test',
          port: 5432,
          database: name,
          user: username,
          password: secret
        })
        expect(parseConninfo(text(input, 'postgres.dsn'))).toEqual([
          ['host', 'db1.example.test'],
          ['port', '5432'],
          ['dbname', name],
          ['user', username],
          ['password', secret],
          ['sslmode', 'disable']
        ])
      })
    )
  })

  it('psql gets the values as arguments, and a database name never overrides the host or the port', async () => {
    await fc.assert(
      fc.property(user, password, fc.oneof(database, fc.constantFrom('host=evil', 'postgresql://evil/x')), (u, p, name) => {
        const input = connectionInput('postgres', { user: { username: u }, password: p, database: name })
        const call = shellCall(text(input, 'postgres.psql'), 'psql')
        const given = call.args.at(-1) as string

        expect(call.args.slice(0, -1)).toEqual(['-h', 'db1.example.test', '-p', '5432', '-U', u, '-d'])
        expect(call.pgpassword).toBe(p)

        // libpq reads a `-d` value with a `=`, or a URI scheme, as a connection string: then it may name `dbname` only.
        if (/=|^postgres(?:ql)?:\/\//.test(given)) {
          expect(parseConninfo(given)).toEqual([['dbname', name]])
        } else {
          expect(given).toBe(name)
        }

        expect(envVariables(text(input, 'postgres.env'), ['PGDATABASE', 'PGUSER', 'PGPASSWORD'])).toEqual(
          writable({ PGDATABASE: name, PGUSER: u, PGPASSWORD: p })
        )
        expect(envVariables(text(input, 'postgres.env-uri'), ['DATABASE_URL'])).toEqual({
          DATABASE_URL: text(input, 'postgres.uri')
        })
      }),
      { numRuns: 25 }
    )
  })

  it('the create script is exactly its statements, each naming the values it was given', async () => {
    await fc.assert(
      fc.property(user, password, database, hostileText(1), (username, secret, name, role) => {
        // A role spelled like a role attribute is not a membership.
        fc.pre(!(POSTGRES_ATTRIBUTES as readonly string[]).includes(role))

        const input = connectionInput('postgres', { user: { username, roles: [role] }, password: secret, database: name })
        const statements = splitSql(text(input, 'postgres.create'), 'postgres')
        const shapes = [
          `^CREATE ROLE (${NAME}) LOGIN PASSWORD (${SQL_LITERAL.postgres})$`,
          `^CREATE DATABASE (${NAME}) OWNER (${NAME})$`,
          `^GRANT ALL PRIVILEGES ON DATABASE (${NAME}) TO (${NAME})$`,
          `^GRANT (${NAME}) TO (${NAME})$`
        ]

        expect(statements).toHaveLength(shapes.length)

        const [created = [], ...others] = shapes.map((shape, at) => new RegExp(shape).exec(statements[at] ?? '')?.slice(1))

        expect(decodeSqlIdentifier(created[0] ?? '')).toBe(username)
        expect(decodeSqlLiteral(created[1] ?? '', 'postgres')).toBe(secret)
        expect(others.map((words) => words?.map(decodeSqlIdentifier))).toEqual([
          [name, username],
          [name, username],
          [role, username]
        ])
      })
    )
  })
})

describe('MySQL outputs, fuzzed', () => {
  it('URI, command, env block and snippet carry the user, password and database unchanged', async () => {
    await fc.assert(
      fc.property(user, password, database, async (username, secret, name) => {
        const input = connectionInput('mysql', { user: { username }, password: secret, database: name })
        const uri = parseUri(text(input, 'mysql.uri'))

        expect([uri.user, uri.password, uri.path]).toEqual([username, secret, name])
        expect(shellCall(text(input, 'mysql.cli'), 'mysql').args).toEqual([
          '-h',
          'db1.example.test',
          '-P',
          '3306',
          '-u',
          username,
          `--password=${secret}`,
          '-D',
          name
        ])
        expect(envVariables(text(input, 'mysql.env'), ['MYSQL_DATABASE', 'MYSQL_USER', 'MYSQL_PASSWORD'])).toEqual(
          writable({ MYSQL_DATABASE: name, MYSQL_USER: username, MYSQL_PASSWORD: secret })
        )
        expect(await driverOptions(text(input, 'mysql.mysql2'), 'mysql', 'createPool')).toMatchObject({
          user: username,
          password: secret,
          database: name
        })
      }),
      { numRuns: 25 }
    )
  })

  it('the create script is exactly its statements under either sql_mode', async () => {
    await fc.assert(
      fc.property(user, password, hostileText(1), fc.boolean(), (username, secret, hostPattern, noBackslashEscapes) => {
        const dialect = noBackslashEscapes ? 'mysql-no-backslash-escapes' : 'mysql'
        const literal = SQL_LITERAL[dialect]
        const input = connectionInput('mysql', {
          instance: { params: { noBackslashEscapes } },
          user: { username, hostPattern, roles: ['SELECT'] },
          password: secret
        })
        const statements = splitSql(text(input, 'mysql.create'), dialect)
        const created = new RegExp(`^CREATE USER (${literal})@(${literal}) IDENTIFIED BY (${literal})$`).exec(
          statements[1] ?? ''
        )

        expect(statements).toHaveLength(3)
        expect(created?.slice(1).map((word) => decodeSqlLiteral(word, dialect))).toEqual([username, hostPattern, secret])
        expect(statements[2]).toBe(`GRANT SELECT ON \`shop\`.* TO ${String(created?.[1])}@${String(created?.[2])}`)
      })
    )
  })
})

describe('MongoDB outputs, fuzzed', () => {
  it('URI, command, env block and snippets carry the user, password and database unchanged', async () => {
    await fc.assert(
      fc.property(user, password, database, async (username, secret, name) => {
        const input = connectionInput('mongodb', { user: { username }, password: secret, database: name })
        const raw = text(input, 'mongodb.uri')
        const uri = parseUri(raw)
        const connected: unknown[] = []

        expect([uri.user, uri.password, uri.path, uri.query.get('authSource')]).toEqual([username, secret, name, name])
        expect(shellCall(text(input, 'mongodb.mongosh'), 'mongosh').args).toEqual([raw])
        expect(envVariables(text(input, 'mongodb.env'), ['MONGODB_DATABASE', 'MONGODB_USER', 'MONGODB_PASSWORD'])).toEqual(
          writable({ MONGODB_DATABASE: name, MONGODB_USER: username, MONGODB_PASSWORD: secret })
        )
        await runSnippet(text(input, 'mongodb.mongoose'), {
          mongoose: { connect: (...values: unknown[]) => connected.push(...values) }
        })
        expect(connected).toEqual([raw, { dbName: name }])
      }),
      { numRuns: 25 }
    )
  })

  it('the create script calls createUser once, with every role entry accounted for and nothing else run', async () => {
    await fc.assert(
      fc.property(user, password, database, fc.array(hostileText(1), { maxLength: 4 }), async (u, p, name, roles) => {
        const input = connectionInput('mongodb', { user: { username: u, roles }, password: p, database: name })
        const [first = '', ...rest] = text(input, 'mongodb.create').split('\n')
        const used: string[] = []
        const created: { user: string; pwd: string; roles: unknown[] }[] = []
        const db = {
          createUser: (document: (typeof created)[number]) => created.push(document),
          getSiblingDB: (other: string) => {
            used.push(other)

            return db
          }
        }
        // `use name` is mongosh's own syntax; every other line is JavaScript.
        const shell = /^use ([A-Za-z0-9_-]+)$/.exec(first)

        if (shell !== null) used.push(shell[1] as string)

        await runSnippet((shell === null ? [first, ...rest] : rest).join('\n'), { db })

        const skipped = rest.filter((line) => line.startsWith('// skipped, '))

        expect(used).toEqual([name])
        expect(created).toHaveLength(1)
        expect([created[0]?.user, created[0]?.pwd]).toEqual([u, p])
        expect((created[0]?.roles.length ?? 0) + skipped.length).toBe(roles.length)
      })
    )
  })
})

describe('Redis outputs, fuzzed', () => {
  it('URI, command and snippet carry the user and password unchanged', async () => {
    await fc.assert(
      fc.property(user, password, async (username, secret) => {
        const input = connectionInput('redis', { user: { username }, password: secret, database: null })
        const uri = parseUri(text(input, 'redis.uri'))
        const args = shellCall(text(input, 'redis.cli'), 'redis-cli').args

        expect([uri.user, uri.password, uri.path]).toEqual([username, secret, '0'])
        expect(args.slice(4, 8)).toEqual(['--user', username, '--pass', secret])
        expect(await driverOptions(text(input, 'redis.ioredis'), 'Redis', null)).toMatchObject({
          username,
          password: secret
        })
      }),
      { numRuns: 25 }
    )
  })

  it('ACL SETUSER is one command with the exact user, password and key prefix, or is not written at all', async () => {
    const rule = hostileText(1).filter((value) => value.trim() !== '' && !/[\r\n]/.test(value))

    await fc.assert(
      fc.property(user, password, database, fc.array(rule, { maxLength: 3 }), (username, secret, prefix, roles) => {
        fc.pre(!/^[0-9]+$/.test(prefix))

        const input = connectionInput('redis', { user: { username, roles }, password: secret, database: prefix })
        const lines = text(input, 'redis.create').split('\n')

        // Only a value with whitespace cannot be set through `ACL SETUSER`.
        if (/\s/.test(`${username}${secret}${prefix}`)) {
          expect(lines).toHaveLength(1)
          expect(lines[0]?.startsWith('#')).toBe(true)

          return
        }

        const words = splitRedisArguments(lines[0] ?? '') ?? []
        const pattern = words[5] ?? ''

        expect(lines).toHaveLength(1)
        expect(words.slice(0, 5)).toEqual(['ACL', 'SETUSER', username, 'on', `>${secret}`])
        expect(pattern.startsWith('~') && pattern.endsWith('*')).toBe(true)
        expect(pattern.slice(1, -1).replace(/\\(.)/gsu, '$1')).toBe(prefix.endsWith(':') ? prefix : `${prefix}:`)
      })
    )
  })
})

describe('Neo4j outputs, fuzzed', () => {
  // Backslashes, `u`, hexadecimal digits and quotes: what spells a `\\uXXXX`, which Neo4j replaces before it reads a query.
  const escapes = fc.string({
    unit: fc.constantFrom('\\', 'u', '0', '2', '6', '7', '`', "'", '"', ';', '/', ' ', 'a'),
    minLength: 1
  })
  const value = fc.oneof(escapes, hostileText(1))

  it('the create script reads back as the database, the user, the password and the role, and nothing else', () => {
    fc.assert(
      fc.property(value, value, value, value, (username, secret, name, role) => {
        const input = connectionInput('neo4j', { user: { username, roles: [role] }, password: secret, database: name })

        fc.pre(role !== 'PUBLIC')

        expect(readCypher(text(input, 'neo4j.create'))).toEqual([
          ['CREATE', 'DATABASE', { name }, 'IF', 'NOT', 'EXISTS'],
          ['CREATE', 'USER', { name: username }, 'SET', 'PASSWORD', { string: secret }, 'CHANGE', 'NOT', 'REQUIRED'],
          ['GRANT', 'ROLE', { name: role }, 'TO', { name: username }]
        ])
      })
    )
  })
})

describe('any connection input, fuzzed', () => {
  it('an output not marked secret does not depend on the password, and masking keeps the same ids', async () => {
    await fc.assert(
      fc.property(
        fc.constantFrom(...DB_ENGINES),
        fc.constantFrom(...DB_TOPOLOGIES),
        user,
        password,
        password,
        (engine, topology, username, first, second) => {
          const build = (value: string | null): ReturnType<typeof buildConnectionOutputs> =>
            buildConnectionOutputs(connectionInput(engine, { instance: { topology }, user: { username }, password: value }))
          const outputs = build(first)

          expect(build(second).filter((o) => !o.secret)).toEqual(outputs.filter((o) => !o.secret))
          expect(build(null).map((o) => o.id)).toEqual(outputs.map((o) => o.id))
        }
      )
    )
  })

  // A generated command is pasted into a terminal, where an escape sequence acts: no field may carry a control character.
  it('refuses a control character put anywhere in any text field, for every engine', async () => {
    const field = fc.constantFrom('username', 'password', 'database', 'role', 'hostPattern', 'authDatabase', 'replicaSetName')

    await fc.assert(
      fc.property(
        fc.constantFrom(...DB_ENGINES),
        field,
        hostileText(0, 6),
        controlCharacter,
        hostileText(0, 6),
        (engine, name, before, control, after) => {
          const value = `${before}${control}${after}`
          const input = connectionInput(engine, {
            instance: { replicaSetName: name === 'replicaSetName' ? value : null },
            user: {
              username: name === 'username' ? value : 'app',
              hostPattern: name === 'hostPattern' ? value : null,
              roles: name === 'role' ? [`x${value}`] : [],
              authDatabase: name === 'authDatabase' ? value : null
            },
            database: name === 'database' ? value : 'shop',
            password: name === 'password' ? value : 'xS3cret-Pw'
          })

          expect(() => buildConnectionOutputs(input)).toThrow(ConnectionInputError)
        }
      )
    )
  })

  it('builds, or refuses with ConnectionInputError and nothing else, for any text, host, port and position', async () => {
    const any = fc.oneof(fc.string({ unit: 'binary', maxLength: 8 }), fc.constantFrom('', 'shop', '::1', '[::1]', 'a.test'))

    await fc.assert(
      fc.property(
        fc.constantFrom(...DB_ENGINES),
        fc.record({ username: any, password: any, database: any, role: any, host: any }),
        fc.oneof(fc.integer({ min: -1, max: 70000 }), fc.double()),
        (engine, values, port) => {
          const input = connectionInput(engine, {
            user: { username: values.username, hostPattern: values.role, roles: [values.role] },
            nodes: [{ host: values.host, port, position: 0 }],
            database: values.database,
            password: values.password
          })

          try {
            expect(buildConnectionOutputs(input).length).toBeGreaterThan(0)
          } catch (error) {
            expect(error).toBeInstanceOf(ConnectionInputError)
          }
        }
      )
    )
  })
})

describe('SSH outputs, fuzzed', () => {
  const sshInput = (username: string, host: string, keyLocations: string[]): SshInput => ({
    target: {
      name: 'web',
      host,
      port: 22,
      username,
      keyLocations,
      knockSequence: [],
      knockCloseSequence: [],
      knockDelayMs: null
    },
    logins: [['publickey']],
    jumps: []
  })
  const keyLocation = hostileText(1).filter((value) => !/^-|["\u0000-\u001f\u007f]/.test(value))
  // `ssh` reads `%%` as `%`; any other `%` would be expanded into something else.
  const expandPercent = (value: string): string => {
    expect(value.replaceAll('%%', '')).not.toContain('%')

    return value.replaceAll('%%', '%')
  }

  it('ssh receives the user, host and key files it was given, on the command line and in the config block', async () => {
    await fc.assert(
      fc.property(
        fc.stringMatching(/^[A-Za-z0-9_][A-Za-z0-9_.@\\$-]{0,20}$/),
        fc.array(keyLocation, { minLength: 1, maxLength: 3 }),
        (username, keys) => {
          const outputs = buildSshOutputs(sshInput(username, 'web.example.test', keys))
          const args = shellCall(outputById(outputs, 'ssh.command.0').text, 'ssh').args
          // A `-i` file is looked for before it is expanded, so it must hold no `%`; an `IdentityFile` option is read as a config line.
          const identities = args.flatMap((arg, at) => {
            if (args[at - 1] === '-i') {
              expect(arg).not.toContain('%')

              return [arg]
            }

            const option = /^IdentityFile="(.*)"$/s.exec(arg)

            return option === null ? [] : [expandPercent((option[1] as string).replaceAll('\\\\', '\\'))]
          })
          const config = outputById(outputs, 'ssh.config').text.split('\n')
          // Inside the quotes of a config argument `ssh` reads `\\` as one backslash.
          const configured = config.flatMap((line) => {
            const match = /^ {2}IdentityFile "(.*)"$/s.exec(line)

            return match === null ? [] : [expandPercent((match[1] as string).replaceAll('\\\\', '\\'))]
          })

          expect(identities).toEqual(keys)
          expect(configured).toEqual(keys)
          const last = args.at(-1) as string
          const written = (config.find((line) => line.startsWith('  User ')) as string).slice('  User '.length)

          // In a `User` line `ssh` reads a pair of backslashes as one, and a single one as it is.
          expect(written.replaceAll('\\\\', '\\')).toBe(username)

          if (/[\\$]/.test(username)) {
            // Such a name is in the config block alone, and the command goes by the block's alias.
            expect(config).toContain(`Host ${last}`)
          } else {
            expect(last).toBe(`${username}@web.example.test`)
          }
        }
      ),
      { numRuns: 25 }
    )
  })

  it('a user name or host that is accepted holds nothing a shell or a config line would split on', async () => {
    // Half of them plain, so that accepted inputs turn up as often as refused ones.
    const near = fc.oneof(
      fc.stringMatching(/^[a-z0-9]{1,8}$/),
      fc.string({ unit: fc.constantFrom(...'ab1._-:[]@\\$ ;\n\'"`()|&#='), minLength: 1, maxLength: 10 })
    )

    await fc.assert(
      fc.property(near, near, (username, host) => {
        let outputs

        try {
          outputs = buildSshOutputs(sshInput(username, host, []))
        } catch (error) {
          expect(error).toBeInstanceOf(ConnectionInputError)

          return
        }

        expect(`${username}${host}`).not.toMatch(/[\s;'"`()|&#=]/)
        // Host, HostName, User, Port and PreferredAuthentications: no value added a line.
        expect(outputById(outputs, 'ssh.config').text.split('\n')).toHaveLength(5)
      })
    )
  })
})
