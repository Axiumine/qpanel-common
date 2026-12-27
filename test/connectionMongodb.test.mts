import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { MASK } from '../src/connection/types.mts'
import {
  buildUnchecked,
  connectionInput,
  envVariables,
  HOSTILE_TEXTS,
  masked,
  outputById,
  type OutputRow,
  rows,
  runSnippet,
  shellCall
} from './support/connection.mts'

const PASSWORD = 'xS3cret-Pw'
// The last line of a create script that names a database: fixed text, written out here so that a change to it shows.
const DATABASE_NOTE = "// MongoDB creates the database with the application's first write."
const URI = 'mongodb://app:xS3cret-Pw@db1.example.test,db2.example.test/shop?replicaSet=rs0&authSource=shop&tls=true'

const REPLICA_SET = connectionInput('mongodb', {
  instance: { topology: 'replica_set', replicaSetName: 'rs0', tls: true },
  nodes: [
    { host: 'db2.example.test', port: 27017, position: 1 },
    { host: 'db1.example.test', port: 27017, position: 0 }
  ],
  user: { roles: ['readWrite', 'read@reports', 'root'] },
  password: PASSWORD
})

const GOLDEN: OutputRow[] = [
  ['mongodb.uri', 'uri', 'text', 'Connection string', URI, true],
  ['mongodb.mongosh', 'command', 'shell', 'mongosh, with the connection string', `mongosh '${URI}'`, true],
  [
    'mongodb.mongosh-flags',
    'command',
    'shell',
    'mongosh, asking for the password',
    "mongosh --host 'rs0/db1.example.test,db2.example.test' --tls -u 'app' --authenticationDatabase 'shop' -p",
    false
  ],
  [
    'mongodb.node',
    'snippet',
    'javascript',
    'Node.js driver',
    [
      "import { MongoClient } from 'mongodb'",
      '',
      `const client = new MongoClient("${URI}")`,
      'await client.connect()',
      'const db = client.db("shop")'
    ].join('\n'),
    true
  ],
  [
    'mongodb.mongoose',
    'snippet',
    'javascript',
    'Mongoose',
    ["import mongoose from 'mongoose'", '', `await mongoose.connect("${URI}", { dbName: "shop" })`].join('\n'),
    true
  ],
  ['mongodb.compass', 'uri', 'text', 'MongoDB Compass connection string', URI, true],
  ['mongodb.env-uri', 'env', 'dotenv', 'Environment variable', `MONGODB_URI='${URI}'`, true],
  [
    'mongodb.env',
    'env',
    'dotenv',
    'Environment variables, split',
    [
      "MONGODB_HOSTS='db1.example.test,db2.example.test'",
      "MONGODB_DATABASE='shop'",
      "MONGODB_USER='app'",
      "MONGODB_PASSWORD='xS3cret-Pw'",
      "MONGODB_AUTH_SOURCE='shop'",
      "MONGODB_REPLICA_SET='rs0'",
      "MONGODB_TLS='true'"
    ].join('\n'),
    true
  ],
  [
    'mongodb.create',
    'script',
    'javascript',
    'Create script (mongosh)',
    [
      'use shop',
      'db.createUser({',
      '  user: "app",',
      '  pwd: "xS3cret-Pw",',
      '  roles: [',
      '    { role: "readWrite", db: "shop" },',
      '    { role: "read", db: "reports" },',
      '    { role: "root", db: "admin" }',
      '  ]',
      '})',
      DATABASE_NOTE
    ].join('\n'),
    true
  ]
]

function build(overrides: Parameters<typeof connectionInput>[1]): ReturnType<typeof buildConnectionOutputs> {
  return buildConnectionOutputs(connectionInput('mongodb', overrides))
}

describe('MongoDB outputs: a replica set with TLS', () => {
  it('writes every output of plan section 5, in order', () => {
    expect(rows(buildConnectionOutputs(REPLICA_SET))).toEqual(GOLDEN)
  })

  it('writes the same outputs with the mask where the password goes, before the reveal', () => {
    const before = rows(buildConnectionOutputs({ ...REPLICA_SET, password: null }))

    expect(before).toEqual(GOLDEN.map((row) => masked(row, PASSWORD)))
    expect(before.map((row) => row[4]).join('\n')).not.toContain('S3cret')
    expect(outputById(buildConnectionOutputs({ ...REPLICA_SET, password: null }), 'mongodb.uri').text).toBe(
      `mongodb://app:${MASK}@db1.example.test,db2.example.test/shop?replicaSet=rs0&authSource=shop&tls=true`
    )
  })
})

describe('MongoDB outputs: the connection string', () => {
  it('lists the hosts in node order and says tls=false and leaves out replicaSet when there is no replica set and no TLS', () => {
    const uri = outputById(build({ nodes: [{ host: 'db1.example.test', port: 27018, position: 0 }] }), 'mongodb.uri').text

    expect(uri).toBe('mongodb://app:xS3cret-Pw@db1.example.test:27018/shop?authSource=shop&tls=false')
  })

  it('ignores a replica set name when the topology is not a replica set', () => {
    for (const topology of ['standalone', 'sharded'] as const) {
      expect(outputById(build({ instance: { topology, replicaSetName: 'rs0' } }), 'mongodb.uri').text).not.toContain(
        'replicaSet'
      )
    }

    expect(outputById(build({ instance: { topology: 'replica_set', replicaSetName: 'rs0' } }), 'mongodb.uri').text).toContain(
      '?replicaSet=rs0&'
    )
  })

  it('leaves out replicaSet for a replica set that has no name', () => {
    expect(outputById(build({ instance: { topology: 'replica_set', replicaSetName: null } }), 'mongodb.uri').text).toBe(
      'mongodb://app:xS3cret-Pw@db1.example.test/shop?authSource=shop&tls=false'
    )
  })

  it('is mongodb+srv:// with the seed host and no port when the instance has one', () => {
    const outputs = build({
      instance: { srvHost: 'seed.example.test', topology: 'replica_set', replicaSetName: 'rs0', tls: true },
      nodes: []
    })

    expect(outputById(outputs, 'mongodb.uri').text).toBe(
      'mongodb+srv://app:xS3cret-Pw@seed.example.test/shop?replicaSet=rs0&authSource=shop&tls=true'
    )
    expect(outputById(outputs, 'mongodb.env').text).toContain("MONGODB_SRV_HOST='seed.example.test'")
    expect(outputById(outputs, 'mongodb.env').text).not.toContain('MONGODB_HOSTS')
  })

  it('leaves out the mongosh --host command for a DNS seed list, which --host cannot take', () => {
    const ids = build({ instance: { srvHost: 'seed.example.test' }, nodes: [] }).map((output) => output.id)

    expect(ids).toEqual(GOLDEN.map((row) => row[0]).filter((id) => id !== 'mongodb.mongosh-flags'))
  })

  it('writes the mongosh --host command with no replica set name and no --tls for a standalone instance without TLS', () => {
    expect(outputById(build({}), 'mongodb.mongosh-flags').text).toBe(
      "mongosh --host 'db1.example.test' -u 'app' --authenticationDatabase 'shop' -p"
    )
    expect(outputById(build({ instance: { tls: true } }), 'mongodb.mongosh-flags').text).toBe(
      "mongosh --host 'db1.example.test' --tls -u 'app' --authenticationDatabase 'shop' -p"
    )
  })

  it('writes the split variables with no replica set and no TLS line for a standalone instance without TLS', () => {
    expect(outputById(build({}), 'mongodb.env').text).toBe(
      [
        "MONGODB_HOSTS='db1.example.test'",
        "MONGODB_DATABASE='shop'",
        "MONGODB_USER='app'",
        "MONGODB_PASSWORD='xS3cret-Pw'",
        "MONGODB_AUTH_SOURCE='shop'"
      ].join('\n')
    )
  })

  it('has no database in the path for a management account, which connects to the instance', () => {
    const outputs = build({ database: null, user: { username: 'root' } })

    expect(outputById(outputs, 'mongodb.uri').text).toBe(
      'mongodb://root:xS3cret-Pw@db1.example.test/?authSource=admin&tls=false'
    )
  })

  it('encodes the database and the replica set name', () => {
    const outputs = build({ database: 'my db', instance: { topology: 'replica_set', replicaSetName: 'rs 0/a' } })

    expect(outputById(outputs, 'mongodb.uri').text).toBe(
      'mongodb://app:xS3cret-Pw@db1.example.test/my%20db?replicaSet=rs%200%2Fa&authSource=my%20db&tls=false'
    )
  })

  it('names an IPv6 node with its brackets, with its port only when it is not the default one', () => {
    const standard = build({ nodes: [{ host: '[::1]', port: 27017, position: 0 }] })
    const other = build({ nodes: [{ host: '::1', port: 27018, position: 0 }] })

    expect(outputById(standard, 'mongodb.uri').text).toBe('mongodb://app:xS3cret-Pw@[::1]/shop?authSource=shop&tls=false')
    expect(outputById(other, 'mongodb.uri').text).toBe('mongodb://app:xS3cret-Pw@[::1]:27018/shop?authSource=shop&tls=false')
  })

  // mongosh 2 reads a lone `--host` up to its first colon, so `--host '[::1]'` fails there with "Unable to parse [".
  it('gives mongosh one IPv6 node as a connection string without the user, which it reads', () => {
    const standard = build({ nodes: [{ host: '::1', port: 27017, position: 0 }] })
    const other = build({ instance: { tls: true }, nodes: [{ host: '[2001:db8::1]', port: 27018, position: 0 }] })

    expect(outputById(standard, 'mongodb.mongosh-flags').text).toBe(
      "mongosh 'mongodb://[::1]:27017/?tls=false' -u 'app' --authenticationDatabase 'shop' -p"
    )
    expect(outputById(other, 'mongodb.mongosh-flags').text).toBe(
      "mongosh 'mongodb://[2001:db8::1]:27018/' --tls -u 'app' --authenticationDatabase 'shop' -p"
    )
  })

  it('keeps --host for IPv6 nodes that mongosh reads as they are: a list of them, or a replica set of one', () => {
    const list = build({
      nodes: [
        { host: '::1', port: 27017, position: 0 },
        { host: '::2', port: 27018, position: 1 }
      ]
    })
    const set = build({
      instance: { topology: 'replica_set', replicaSetName: 'rs0' },
      nodes: [{ host: '::1', port: 27018, position: 0 }]
    })

    expect(outputById(list, 'mongodb.mongosh-flags').text).toContain("mongosh --host '[::1],[::2]:27018' -u ")
    expect(outputById(set, 'mongodb.mongosh-flags').text).toContain("mongosh --host 'rs0/[::1]:27018' -u ")
  })
})

describe('MongoDB outputs: the default port', () => {
  const MIXED = {
    instance: { topology: 'replica_set', replicaSetName: 'rs0' },
    nodes: [
      { host: 'db1.example.test', port: 27017, position: 0 },
      { host: 'db2.example.test', port: 27018, position: 1 },
      { host: '10.0.0.3', port: 27017, position: 2 }
    ]
  } as const
  const HOSTS = 'db1.example.test,db2.example.test:27018,10.0.0.3'

  it('is left out of every host list, node by node, and every other port is written', () => {
    const outputs = build({ ...MIXED, nodes: [...MIXED.nodes] })

    expect(outputById(outputs, 'mongodb.uri').text).toContain(`@${HOSTS}/shop?`)
    expect(outputById(outputs, 'mongodb.mongosh-flags').text).toContain(`--host 'rs0/${HOSTS}'`)
    expect(outputById(outputs, 'mongodb.env').text.split('\n')[0]).toBe(`MONGODB_HOSTS='${HOSTS}'`)
  })

  it('appears in no output of an instance on it', () => {
    for (const output of build({ nodes: [{ host: 'db1.example.test', port: 27017, position: 0 }] })) {
      expect(output.text).not.toContain('27017')
    }
  })

  it('is only MongoDB: the other engines write their own default port', () => {
    expect(outputById(buildConnectionOutputs(connectionInput('postgres', {})), 'postgres.uri').text).toContain(':5432/')
    expect(
      outputById(
        buildConnectionOutputs(connectionInput('postgres', { nodes: [{ host: 'db1.example.test', port: 27017, position: 0 }] })),
        'postgres.uri'
      ).text
    ).toContain(':27017/')
  })
})

describe('MongoDB outputs: the authentication database', () => {
  const source = (overrides: Parameters<typeof connectionInput>[1]): string =>
    /authSource=([^&]*)/.exec(outputById(build(overrides), 'mongodb.uri').text)?.[1] ?? 'none'

  it('is the account own first, then the instance default, then the application database, then admin', () => {
    expect(source({ user: { authDatabase: 'accounts' }, instance: { params: { authSource: 'admin' } } })).toBe('accounts')
    expect(source({ instance: { params: { authSource: 'auth' } } })).toBe('auth')
    expect(source({ database: 'shop' })).toBe('shop')
    expect(source({ database: null })).toBe('admin')
  })

  it('makes an application user with its own one there, with its roles still on the application database', () => {
    const outputs = build({ database: 'shop', user: { authDatabase: 'admin', roles: ['readWrite'] } })
    const script = outputById(outputs, 'mongodb.create').text

    expect(outputById(outputs, 'mongodb.uri').text).toContain('/shop?authSource=admin')
    expect(script.split('\n')[0]).toBe('use admin')
    expect(script).toContain('{ role: "readWrite", db: "shop" }')
  })

  it('ignores a param that is not text or is empty', () => {
    expect(source({ instance: { params: { authSource: 5 } } })).toBe('shop')
    expect(source({ instance: { params: { authSource: '' } } })).toBe('shop')
  })

  it('reaches mongosh, the split variables and the create script', () => {
    const outputs = build({ user: { authDatabase: 'accounts' } })

    expect(outputById(outputs, 'mongodb.mongosh-flags').text).toContain("--authenticationDatabase 'accounts'")
    expect(outputById(outputs, 'mongodb.env').text).toContain("MONGODB_AUTH_SOURCE='accounts'")
    expect(outputById(outputs, 'mongodb.create').text.split('\n')[0]).toBe('use accounts')
  })
})

describe('MongoDB outputs: the driver snippets', () => {
  it('leave out the database for a management account', () => {
    const outputs = build({ database: null })

    expect(outputById(outputs, 'mongodb.node').text).not.toContain('client.db')
    expect(outputById(outputs, 'mongodb.mongoose').text).toBe(
      `import mongoose from 'mongoose'\n\nawait mongoose.connect("mongodb://app:${PASSWORD}@db1.example.test/?authSource=admin&tls=false")`
    )
    expect(outputById(outputs, 'mongodb.env').text).not.toContain('MONGODB_DATABASE')
  })

  it('construct the client with the connection string, and select the database', async () => {
    const calls: unknown[][] = []

    class MongoClient {
      constructor(uri: string) {
        calls.push(['MongoClient', uri])
      }

      connect(): Promise<void> {
        calls.push(['connect'])

        return Promise.resolve()
      }

      db(name: string): object {
        calls.push(['db', name])

        return {}
      }
    }

    await runSnippet(outputById(buildConnectionOutputs(REPLICA_SET), 'mongodb.node').text, { MongoClient })

    expect(calls).toEqual([['MongoClient', URI], ['connect'], ['db', 'shop']])
  })

  it('call mongoose with the connection string and the database name', async () => {
    const calls: unknown[][] = []
    const mongoose = {
      connect: (...args: unknown[]): Promise<void> => {
        calls.push(args)

        return Promise.resolve()
      }
    }

    await runSnippet(outputById(buildConnectionOutputs(REPLICA_SET), 'mongodb.mongoose').text, { mongoose })

    expect(calls).toEqual([[URI, { dbName: 'shop' }]])
  })
})

describe('MongoDB outputs: the create script', () => {
  const script = (overrides: Parameters<typeof connectionInput>[1]): string =>
    outputById(build(overrides), 'mongodb.create').text

  it('gives a role with no database the application database, or admin for the roles that exist only there', () => {
    expect(script({ user: { roles: ['read', 'readWrite', 'dbAdmin', 'dbOwner', 'userAdmin'] } })).toBe(
      [
        'use shop',
        'db.createUser({',
        '  user: "app",',
        '  pwd: "xS3cret-Pw",',
        '  roles: [',
        '    { role: "read", db: "shop" },',
        '    { role: "readWrite", db: "shop" },',
        '    { role: "dbAdmin", db: "shop" },',
        '    { role: "dbOwner", db: "shop" },',
        '    { role: "userAdmin", db: "shop" }',
        '  ]',
        '})',
        DATABASE_NOTE
      ].join('\n')
    )

    for (const role of [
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
    ]) {
      expect(script({ user: { roles: [role] } })).toContain(`{ role: "${role}", db: "admin" }`)
    }
  })

  it('keeps the database a role names, and gives a free role the application database', () => {
    const text = script({ user: { roles: ['readWrite@other', 'root@other', 'myCustomRole', 'myCustomRole@third'] } })

    expect(text).toContain('{ role: "readWrite", db: "other" }')
    expect(text).toContain('{ role: "root", db: "other" }')
    expect(text).toContain('{ role: "myCustomRole", db: "shop" }')
    expect(text).toContain('{ role: "myCustomRole", db: "third" }')
  })

  it('writes an empty list of roles for no role', () => {
    expect(script({ user: { roles: [] } })).toContain('  roles: []\n})')
  })

  it('says which entries it skipped, as comments that cannot end early', () => {
    const text = script({ user: { roles: ['read@', 'readWrite', '@db', 'bad\u2028entry@a.b'] } })

    expect(text).toContain('{ role: "readWrite", db: "shop" }')
    expect(text).toContain('// skipped, not role or role@db: "read@"')
    expect(text).toContain('// skipped, not role or role@db: "@db"')
    expect(text).toContain('// skipped, not role or role@db: "bad\\u2028entry@a.b"')
    expect(text.split('\n').filter((line) => line.startsWith('// skipped'))).toHaveLength(3)
  })

  it('creates the user in its authentication database, selects no other, and makes no collection', () => {
    const text = script({ user: { authDatabase: 'admin' }, instance: { topology: 'standalone' } })

    expect(text).toBe(
      ['use admin', 'db.createUser({', '  user: "app",', '  pwd: "xS3cret-Pw",', '  roles: []', '})', DATABASE_NOTE].join('\n')
    )
    expect(text).not.toContain('createCollection')
    expect(text.match(/^use /gm)).toHaveLength(1)
  })

  it('ends with the same fixed comment whatever the database is called, so no value reaches it', () => {
    for (const name of ['shop', 'my db', 'a"b', "it's", 'a;b', '\u2028']) {
      const lines = script({ database: name }).split('\n')

      expect(lines.at(-1)).toBe(DATABASE_NOTE)
      expect(lines.filter((line) => line.startsWith('//'))).toEqual([DATABASE_NOTE])
    }
  })

  it('ends with it for a database with a line break too, which resolveConnection refuses but the builder still survives', () => {
    const text = outputById(buildUnchecked('mongodb', {}, { database: 'a\nb' }), 'mongodb.create').text
    const lines = text.split('\n')

    expect(lines.at(-1)).toBe(DATABASE_NOTE)
    expect(lines.filter((line) => line.startsWith('//'))).toEqual([DATABASE_NOTE])
  })

  it('makes no collection and has no note for a management account, which has no database', () => {
    expect(script({ database: null, user: { username: 'admin2', roles: ['userAdminAnyDatabase'] } })).toBe(
      [
        'use admin',
        'db.createUser({',
        '  user: "admin2",',
        '  pwd: "xS3cret-Pw",',
        '  roles: [',
        '    { role: "userAdminAnyDatabase", db: "admin" }',
        '  ]',
        '})'
      ].join('\n')
    )
  })

  it('gives a management account the roles that are not admin-only on its authentication database', () => {
    expect(script({ database: null, user: { authDatabase: 'accounts', roles: ['readWrite'] } })).toContain(
      '{ role: "readWrite", db: "accounts" }'
    )
  })

  it.each([
    ['a space', 'my db'],
    ['a dot', 'a.b'],
    ['a quote', 'a"b'],
    ['a semicolon', 'a;b'],
    ['nothing but a hyphen', '-']
  ])('selects a database with %s without letting it become code', (_label, name) => {
    const text = script({ database: name })
    const first = text.split('\n')[0] as string

    // `use` takes the rest of the line as a name, so only a plain one gets it; any other goes through a JSON string.
    expect(first).toBe(name === '-' ? 'use -' : `db = db.getSiblingDB(${JSON.stringify(name)})`)
  })

  it('selects a database with a line break through a JSON string, if one ever reaches the builder', () => {
    const text = outputById(buildUnchecked('mongodb', {}, { database: 'a\nb' }), 'mongodb.create').text

    expect(text.split('\n')[0]).toBe('db = db.getSiblingDB("a\\nb")')
  })
})

describe('MongoDB outputs: hostile text in the user, the password and the database', () => {
  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is carried exactly, in every place: %s',
    async (_label, text) => {
      const outputs = buildConnectionOutputs(
        connectionInput('mongodb', {
          instance: { topology: 'replica_set', replicaSetName: text, tls: true },
          database: text,
          user: { username: text, roles: ['readWrite'] },
          password: text
        })
      )
      const uri = outputById(outputs, 'mongodb.uri').text
      const credentials =
        /^mongodb:\/\/([^:@/]*):([^@/]*)@db1\.example\.test\/([^?]*)\?replicaSet=([^&]*)&authSource=([^&]*)&tls=true$/.exec(uri)

      // The URI: user, password, database, replica set and auth source all decode to the text, and nothing else got in.
      expect(credentials?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text, text, text, text])
      expect(uri).toMatch(/^[A-Za-z0-9\-_.~%:/@?&=,]*$/)

      // The shell commands: the program receives the URI, and the user and the auth source, as they are.
      expect(shellCall(outputById(outputs, 'mongodb.mongosh').text, 'mongosh').args).toEqual([uri])
      expect(shellCall(outputById(outputs, 'mongodb.mongosh-flags').text, 'mongosh').args).toEqual([
        '--host',
        `${text}/db1.example.test`,
        '--tls',
        '-u',
        text,
        '--authenticationDatabase',
        text,
        '-p'
      ])

      // The snippets: the string they build the client with is the URI.
      const calls: unknown[][] = []

      await runSnippet(outputById(outputs, 'mongodb.node').text, {
        MongoClient: class {
          constructor(...args: unknown[]) {
            calls.push(args)
          }

          connect(): Promise<void> {
            return Promise.resolve()
          }

          db(name: string): object {
            calls.push([name])

            return {}
          }
        }
      })
      await runSnippet(outputById(outputs, 'mongodb.mongoose').text, {
        mongoose: {
          connect: (...args: unknown[]): Promise<void> => {
            calls.push(args)

            return Promise.resolve()
          }
        }
      })
      expect(calls).toEqual([[uri], [text], [uri, { dbName: text }]])

      // The env blocks: a value an env file can carry is set to exactly the text, and one it cannot is not set.
      const writable = !text.includes("'") && !text.includes('\n') && !text.includes('\r')
      const split = envVariables(outputById(outputs, 'mongodb.env').text, [
        'MONGODB_DATABASE',
        'MONGODB_USER',
        'MONGODB_PASSWORD',
        'MONGODB_AUTH_SOURCE',
        'MONGODB_REPLICA_SET'
      ])

      expect(split).toEqual(
        writable
          ? {
              MONGODB_DATABASE: text,
              MONGODB_USER: text,
              MONGODB_PASSWORD: text,
              MONGODB_AUTH_SOURCE: text,
              MONGODB_REPLICA_SET: text
            }
          : {}
      )
      expect(envVariables(outputById(outputs, 'mongodb.env-uri').text, ['MONGODB_URI'])).toEqual({ MONGODB_URI: uri })

      // The create script, run against a fake `db`: one user, with the text as its name and its password, in the database, and no
      // collection (`createCollection` is on the fake so that a call would show in the list).
      const created: unknown[][] = []
      const script = outputById(outputs, 'mongodb.create').text.replace(
        /^use (.*)$/gm,
        (_line, name: string) => `db = db.getSiblingDB(${JSON.stringify(name)})`
      )
      const fake: Record<string, unknown> = {
        getSiblingDB: (name: string) => {
          created.push(['use', name])

          return fake
        },
        createUser: (document: unknown) => created.push(['createUser', document]),
        createCollection: (name: string) => created.push(['createCollection', name])
      }

      await runSnippet(script, { db: fake })
      expect(created).toEqual([
        ['use', text],
        ['createUser', { user: text, pwd: text, roles: [{ role: 'readWrite', db: text }] }]
      ])
    }
  )
})
