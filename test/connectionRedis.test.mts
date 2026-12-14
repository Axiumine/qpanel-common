import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { MASK } from '../src/connection/types.mts'
import type { DbTopology } from '../src/db/schema.mts'
import {
  buildUnchecked,
  connectionInput,
  HOSTILE_TEXTS,
  masked,
  outputById,
  type OutputRow,
  rows,
  runSnippet,
  shellCall,
  splitRedisArguments
} from './support/connection.mts'

const PASSWORD = 'xS3cret-Pw'
const TWO_NODES = (port: number): { host: string; port: number; position: number }[] => [
  { host: 'db2.example.test', port, position: 1 },
  { host: 'db1.example.test', port, position: 0 }
]

const STANDALONE = connectionInput('redis', {
  nodes: TWO_NODES(6379),
  database: 'cache',
  user: { roles: ['+@all -@dangerous'] },
  password: PASSWORD
})

const CLUSTER = connectionInput('redis', {
  instance: { topology: 'cluster', tls: true },
  nodes: TWO_NODES(6379),
  database: 'cache',
  user: { roles: ['+@all -@dangerous'] },
  password: PASSWORD
})

const SENTINEL = connectionInput('redis', {
  instance: { topology: 'sentinel', replicaSetName: 'primary' },
  nodes: TWO_NODES(26379),
  database: '3',
  user: { roles: ['+@read'] },
  password: PASSWORD
})

const ACL = 'ACL SETUSER app on >xS3cret-Pw ~cache:* +@all -@dangerous'

// ACLs are per node and are not replicated: a cluster, a replica set and a Sentinel setup say so at the head of the
// create script.
const REPLICA_SET_NOTE = '# ACLs are per node: run this on the master and on every replica'
const CLUSTER_NOTE = '# ACLs are per node: run this on every node of the cluster, replicas included'
const SENTINEL_NOTE =
  '# ACLs are per node: run this on the master and on every replica, or a failover promotes a node without the user'

const STANDALONE_GOLDEN: OutputRow[] = [
  ['redis.uri', 'uri', 'text', 'Connection string', 'redis://app:xS3cret-Pw@db1.example.test:6379/0', true],
  [
    'redis.cli',
    'command',
    'shell',
    'redis-cli',
    "redis-cli -h 'db1.example.test' -p 6379 --user 'app' --pass 'xS3cret-Pw' -n 0",
    true
  ],
  [
    'redis.node',
    'snippet',
    'javascript',
    'node-redis',
    [
      "import { createClient } from 'redis'",
      '',
      'const client = createClient({',
      '  url: "redis://app:xS3cret-Pw@db1.example.test:6379/0"',
      '})',
      'await client.connect()'
    ].join('\n'),
    true
  ],
  [
    'redis.ioredis',
    'snippet',
    'javascript',
    'ioredis',
    [
      "import Redis from 'ioredis'",
      '',
      'const redis = new Redis({',
      '  host: "db1.example.test",',
      '  port: 6379,',
      '  username: "app",',
      '  password: "xS3cret-Pw",',
      '  db: 0',
      '})'
    ].join('\n'),
    true
  ],
  ['redis.create', 'script', 'redis', 'Create script (redis-cli)', ACL, true]
]

const CLUSTER_GOLDEN: OutputRow[] = [
  ['redis.uri', 'uri', 'text', 'Connection string', 'rediss://app:xS3cret-Pw@db1.example.test:6379', true],
  [
    'redis.cli',
    'command',
    'shell',
    'redis-cli',
    "redis-cli -h 'db1.example.test' -p 6379 --user 'app' --pass 'xS3cret-Pw' --tls -c",
    true
  ],
  [
    'redis.node',
    'snippet',
    'javascript',
    'node-redis',
    [
      "import { createCluster } from 'redis'",
      '',
      'const cluster = createCluster({',
      '  rootNodes: [{ url: "rediss://db1.example.test:6379" }, { url: "rediss://db2.example.test:6379" }],',
      '  defaults: { username: "app", password: "xS3cret-Pw" }',
      '})',
      'await cluster.connect()'
    ].join('\n'),
    true
  ],
  [
    'redis.ioredis',
    'snippet',
    'javascript',
    'ioredis',
    [
      "import { Cluster } from 'ioredis'",
      '',
      'const cluster = new Cluster([{ host: "db1.example.test", port: 6379 }, { host: "db2.example.test", port: 6379 }], {',
      '  redisOptions: { username: "app", password: "xS3cret-Pw", tls: {} }',
      '})'
    ].join('\n'),
    true
  ],
  ['redis.create', 'script', 'redis', 'Create script (redis-cli)', `${CLUSTER_NOTE}\n${ACL}`, true]
]

const SENTINEL_GOLDEN: OutputRow[] = [
  [
    'redis.sentinel',
    'snippet',
    'javascript',
    'Sentinel (ioredis)',
    [
      "import Redis from 'ioredis'",
      '',
      'const redis = new Redis({',
      '  sentinels: [{ host: "db1.example.test", port: 26379 }, { host: "db2.example.test", port: 26379 }],',
      '  name: "primary",',
      '  username: "app",',
      '  password: "xS3cret-Pw",',
      '  db: 3',
      '})'
    ].join('\n'),
    true
  ],
  [
    'redis.create',
    'script',
    'redis',
    'Create script (redis-cli)',
    `${SENTINEL_NOTE}\nACL SETUSER app on >xS3cret-Pw +@read`,
    true
  ]
]

// The master is the node with the lowest position: every output goes to it, as for a standalone server.
const REPLICA_SET = connectionInput('redis', {
  instance: { topology: 'replica_set' },
  nodes: TWO_NODES(6379),
  database: 'cache',
  user: { roles: ['+@all -@dangerous'] },
  password: PASSWORD
})

const REPLICA_SET_GOLDEN: OutputRow[] = [
  ...STANDALONE_GOLDEN.slice(0, -1),
  ['redis.create', 'script', 'redis', 'Create script (redis-cli)', `${REPLICA_SET_NOTE}\n${ACL}`, true]
]

function build(overrides: Parameters<typeof connectionInput>[1]): ReturnType<typeof buildConnectionOutputs> {
  return buildConnectionOutputs(connectionInput('redis', overrides))
}

describe('Redis outputs', () => {
  it('writes every output of plan section 5 for a standalone server, in order, for the node with the lowest position', () => {
    expect(rows(buildConnectionOutputs(STANDALONE))).toEqual(STANDALONE_GOLDEN)
  })

  it('writes the cluster outputs: TLS, no database, every node in order, redis-cli -c', () => {
    expect(rows(buildConnectionOutputs(CLUSTER))).toEqual(CLUSTER_GOLDEN)
  })

  it('writes the standalone outputs for a replica set, at the first node, the master, with the note in the create script', () => {
    expect(rows(buildConnectionOutputs(REPLICA_SET))).toEqual(REPLICA_SET_GOLDEN)
  })

  it('selects the database index of a replica set, and names no Sentinel master even when the instance has a name', () => {
    const outputs = build({ instance: { topology: 'replica_set', replicaSetName: 'primary' }, database: '4' })

    expect(outputById(outputs, 'redis.uri').text).toBe('redis://app:xS3cret-Pw@db1.example.test:6379/4')
    expect(outputById(outputs, 'redis.cli').text.endsWith(' -n 4')).toBe(true)
    expect(outputs.map((row) => row.id)).not.toContain('redis.sentinel')
    expect(outputs.map((row) => row.text).join('\n')).not.toContain('primary')
  })

  it('writes only the Sentinel snippet and the create script for a Sentinel topology, as a Sentinel node serves no data', () => {
    expect(rows(buildConnectionOutputs(SENTINEL))).toEqual(SENTINEL_GOLDEN)
  })

  it.each([
    ['a standalone server', STANDALONE, STANDALONE_GOLDEN],
    ['a cluster', CLUSTER, CLUSTER_GOLDEN],
    ['a replica set', REPLICA_SET, REPLICA_SET_GOLDEN],
    ['a Sentinel', SENTINEL, SENTINEL_GOLDEN]
  ])('writes the same outputs for %s with the mask where the password goes, before the reveal', (_label, input, golden) => {
    const before = rows(buildConnectionOutputs({ ...input, password: null }))

    expect(before).toEqual(golden.map((row) => masked(row, PASSWORD)))
    expect(before.map((row) => row[4]).join('\n')).not.toContain('S3cret')
  })

  it('writes the mask as the whole password in the URI and the command', () => {
    const outputs = buildConnectionOutputs({ ...STANDALONE, password: null })

    expect(outputById(outputs, 'redis.uri').text).toBe(`redis://app:${MASK}@db1.example.test:6379/0`)
    expect(outputById(outputs, 'redis.cli').text).toContain(`--pass '${MASK}'`)
    expect(outputById(outputs, 'redis.create').text).toBe(`ACL SETUSER app on >${MASK} ~cache:* +@all -@dangerous`)
  })

  it('uses rediss:// and --tls and tls: {} for an instance with TLS, and none of them without', () => {
    const withTls = build({ instance: { tls: true } })
    const without = build({ instance: { tls: false } })

    expect(outputById(withTls, 'redis.uri').text.startsWith('rediss://')).toBe(true)
    expect(outputById(withTls, 'redis.cli').text).toContain(' --tls -n 0')
    expect(outputById(withTls, 'redis.ioredis').text).toContain('  db: 0,\n  tls: {}\n})')
    expect(outputById(without, 'redis.uri').text.startsWith('redis://')).toBe(true)
    expect(outputById(without, 'redis.cli').text).not.toContain('--tls')
    expect(outputById(without, 'redis.ioredis').text).not.toContain('tls')
  })

  it('writes the Sentinel snippet with TLS, and a default master name when the instance names none', () => {
    const outputs = build({ instance: { topology: 'sentinel', tls: true, replicaSetName: null } })

    expect(outputById(outputs, 'redis.sentinel').text).toContain('  name: "mymaster",')
    expect(outputById(outputs, 'redis.sentinel').text).toContain('  db: 0,\n  tls: {}\n})')
  })

  it('names an IPv6 node with brackets in a URL and without them where a program takes the host alone', () => {
    const outputs = build({ nodes: [{ host: '[2001:db8::1]', port: 6379, position: 0 }] })

    expect(outputById(outputs, 'redis.uri').text).toBe('redis://app:xS3cret-Pw@[2001:db8::1]:6379/0')
    expect(outputById(outputs, 'redis.cli').text).toContain("-h '2001:db8::1'")
    expect(outputById(outputs, 'redis.ioredis').text).toContain('host: "2001:db8::1"')

    const cluster = build({ instance: { topology: 'cluster' }, nodes: [{ host: '[2001:db8::1]', port: 6379, position: 0 }] })

    expect(outputById(cluster, 'redis.node').text).toContain('url: "redis://[2001:db8::1]:6379"')
    expect(outputById(cluster, 'redis.ioredis').text).toContain('{ host: "2001:db8::1", port: 6379 }')
  })
})

describe('Redis outputs: the database index and the key prefix', () => {
  const index = (overrides: Parameters<typeof connectionInput>[1]): string =>
    /\/(\d+)$/.exec(outputById(build(overrides), 'redis.uri').text)?.[1] ?? 'none'
  const acl = (overrides: Parameters<typeof connectionInput>[1]): string => outputById(build(overrides), 'redis.create').text

  it('is the digits of the application database, and a key prefix when it is anything else', () => {
    expect(index({ database: '5' })).toBe('5')
    expect(acl({ database: '5' })).toBe('ACL SETUSER app on >xS3cret-Pw')
    expect(index({ database: 'cache' })).toBe('0')
    expect(acl({ database: 'cache' })).toBe('ACL SETUSER app on >xS3cret-Pw ~cache:*')
  })

  it.each([
    ['zero', '0', true],
    ['the highest index', '99999', true],
    ['six digits', '100000', false],
    ['a leading zero', '05', false],
    ['two zeros', '00', false],
    ['a sign', '+5', false],
    ['a minus', '-5', false],
    ['a decimal', '5.0', false],
    ['digits and a letter', '5a', false],
    ['an exponent', '1e3', false],
    ['a fullwidth digit', '５', false]
  ])('reads %s as %s', (_label, database, isIndex) => {
    expect(index({ database })).toBe(isIndex ? database : '0')
    expect(acl({ database }).includes('~')).toBe(!isIndex)
  })

  it('has no index and no key pattern for a management account, unless params.db gives it one', () => {
    expect(index({ database: null })).toBe('0')
    expect(acl({ database: null })).toBe('ACL SETUSER app on >xS3cret-Pw')
    expect(index({ database: null, instance: { params: { db: 7 } } })).toBe('7')
    expect(index({ database: null, instance: { params: { db: '8' } } })).toBe('8')
    expect(index({ database: '2', instance: { params: { db: 7 } } })).toBe('2')
    expect(index({ database: 'cache', instance: { params: { db: 7 } } })).toBe('7')
  })

  it.each([
    ['a negative number', -1],
    ['a decimal', 1.5],
    ['a number past the index range', 100000],
    ['text with a leading zero', '07'],
    ['text that is not digits', 'seven'],
    ['an empty string', ''],
    ['null', null],
    ['a boolean', true],
    ['an array that holds digits', ['7']],
    ['an object', { toString: () => '7' }]
  ])('ignores params.db that is %s', (_label, db) => {
    expect(index({ database: null, instance: { params: { db } } })).toBe('0')
  })

  it('reaches every output that carries the index', () => {
    const outputs = build({ database: '4' })

    expect(outputById(outputs, 'redis.cli').text.endsWith(' -n 4')).toBe(true)
    expect(outputById(outputs, 'redis.ioredis').text).toContain('  db: 4\n})')
    expect(outputById(outputs, 'redis.node').text).toContain('/4"')
  })

  it('has no index at all in a cluster, which has database 0 only and refuses SELECT', () => {
    const outputs = build({ instance: { topology: 'cluster' }, database: '4' })

    expect(outputById(outputs, 'redis.uri').text).toBe('redis://app:xS3cret-Pw@db1.example.test:6379')
    expect(outputById(outputs, 'redis.cli').text).not.toContain(' -n ')
    expect(outputById(outputs, 'redis.create').text).toBe(`${CLUSTER_NOTE}\nACL SETUSER app on >xS3cret-Pw`)
  })

  it('ends the key prefix with : once, and escapes the glob characters of the prefix', () => {
    expect(acl({ database: 'app' })).toContain(' ~app:*')
    expect(acl({ database: 'app:' })).toContain(' ~app:*')
    expect(splitRedisArguments(acl({ database: 'a*b?c[d]e\\f' }))).toEqual([
      'ACL',
      'SETUSER',
      'app',
      'on',
      '>xS3cret-Pw',
      '~a\\*b\\?c\\[d\\]e\\\\f:*'
    ])
  })

  it('writes the pattern ~<prefix>:* of the plan for a prefix such as the environment user name', () => {
    expect(acl({ database: 'qpanel_dev', user: { username: 'qpanel_dev', roles: ['+@all'] } })).toBe(
      'ACL SETUSER qpanel_dev on >xS3cret-Pw ~qpanel_dev:* +@all'
    )
  })
})

describe('Redis outputs: the ACL script', () => {
  const acl = (overrides: Parameters<typeof connectionInput>[1]): string => outputById(build(overrides), 'redis.create').text

  it('splits each rule on whitespace of any kind and any length, and writes every word, in order', () => {
    expect(
      acl({ database: null, user: { roles: ['+@all   -@dangerous', '\u2003+get\u2003\u2003~key:*  ', '-get', '+get'] } })
    ).toBe('ACL SETUSER app on >xS3cret-Pw +@all -@dangerous +get ~key:* -get +get')
  })

  it('splits on a tab and a line break too, if a rule with one ever reaches the builder', () => {
    const text = outputById(
      buildUnchecked('redis', { database: null }, { roles: ['+@all\t\t-@dangerous', '\t+get\t~key:*  '] }),
      'redis.create'
    ).text

    expect(text).toBe('ACL SETUSER app on >xS3cret-Pw +@all -@dangerous +get ~key:*')
  })

  it('keeps every token of every selector: a repeated one closes its own selector or grants inside it', () => {
    expect(splitRedisArguments(acl({ database: null, user: { roles: ['(+get ~a)', '(+set ~a)'] } }))?.slice(5)).toEqual([
      '(+get',
      '~a)',
      '(+set',
      '~a)'
    ])
    expect(
      splitRedisArguments(acl({ database: 'cache', user: { roles: ['+get', '(~cache:* +set +get +ttl)'] } }))?.slice(5)
    ).toEqual(['~cache:*', '+get', '(~cache:*', '+set', '+get', '+ttl)'])
  })

  it('does not write twice the on that a rule starts with, which the script has just written', () => {
    expect(acl({ database: null, user: { roles: ['on ~app:* +@all -@dangerous'] } })).toBe(
      'ACL SETUSER app on >xS3cret-Pw ~app:* +@all -@dangerous'
    )
    expect(acl({ database: null, user: { roles: ['  on  ', '+get'] } })).toBe('ACL SETUSER app on >xS3cret-Pw +get')
  })

  it('keeps an on anywhere else, where it can undo an off', () => {
    expect(acl({ database: null, user: { roles: ['off', 'on'] } })).toBe('ACL SETUSER app on >xS3cret-Pw off on')
    expect(acl({ database: null, user: { roles: ['on on'] } })).toBe('ACL SETUSER app on >xS3cret-Pw on')
    expect(acl({ database: null, user: { roles: ['+get on'] } })).toBe('ACL SETUSER app on >xS3cret-Pw +get on')
  })

  it('writes a word that is not plain in double quotes, and leaves the bare characters of a rule bare', () => {
    expect(acl({ database: null, user: { roles: ['+@all ~a:* &ch* %R~k <old #cafe -@dangerous'] } })).toBe(
      'ACL SETUSER app on >xS3cret-Pw +@all ~a:* &ch* %R~k <old #cafe -@dangerous'
    )
    expect(splitRedisArguments(acl({ database: null, user: { roles: ['~key"q\'x +get'] } }))).toEqual([
      'ACL',
      'SETUSER',
      'app',
      'on',
      '>xS3cret-Pw',
      '~key"q\'x',
      '+get'
    ])
  })

  it('counts the entries it did not write: blank ones, and ones with a line break (an empty one never gets here)', () => {
    expect(
      outputById(buildUnchecked('redis', { database: null }, { roles: ['+get', '   ', 'a\nb', 'c\rd', '\t'] }), 'redis.create')
        .text
    ).toBe('ACL SETUSER app on >xS3cret-Pw +get\n# not written, not one non-blank line (entries: 4)')
  })

  it('writes on, and the password, for an account with no rule', () => {
    expect(acl({ database: null, user: { roles: [] } })).toBe('ACL SETUSER app on >xS3cret-Pw')
  })

  it.each([
    ['a user name with a space', { user: { username: 'a b' } }],
    ['a user name with a no-break space', { user: { username: 'a b' } }],
    ['a password with a space', { password: 'xa b' }],
    ['a key prefix with a space', { database: 'my cache' }]
  ])('writes no ACL SETUSER, and says why in a comment, for %s', (_label, overrides) => {
    const text = acl({ user: { roles: ['+get'] }, ...overrides })

    expect(text).toBe(
      '# ACL SETUSER is not written: a user name, password or key prefix with whitespace cannot be set through it'
    )
    expect(text).not.toContain('SETUSER app')
    expect(text.split('\n')).toHaveLength(1)
  })

  it.each([
    ['a user name with a tab', { username: 'a\tb' }],
    ['a user name with a line break', { username: 'a\nb' }],
    ['a password with a line break', { password: 'xa\nb' }],
    ['a key prefix with a tab', { database: 'my\tcache' }]
  ])('writes no ACL SETUSER for %s either, if one ever reaches the builder', (_label, replaced) => {
    const text = outputById(buildUnchecked('redis', { user: { roles: ['+get'] } }, replaced), 'redis.create').text

    expect(text).toBe(
      '# ACL SETUSER is not written: a user name, password or key prefix with whitespace cannot be set through it'
    )
    expect(text.split('\n')).toHaveLength(1)
  })

  it('does write it for a whitespace-free user name, password and prefix, next to ones that are not', () => {
    expect(acl({ database: 'cache', user: { username: 'a-b' }, password: 'xa-b' })).toBe('ACL SETUSER a-b on >xa-b ~cache:*')
  })

  it('does not look at the password for whitespace when it is not revealed, as the mask has none', () => {
    expect(acl({ password: null, database: null })).toBe(`ACL SETUSER app on >${MASK}`)
  })
})

describe('Redis outputs: the ACL is per node', () => {
  const create = (overrides: Parameters<typeof connectionInput>[1]): string => outputById(build(overrides), 'redis.create').text
  const topology = (value: DbTopology): Parameters<typeof connectionInput>[1] => ({ instance: { topology: value } })

  it('starts the create script of a cluster with a comment that says to run it on every node', () => {
    expect(create({ ...topology('cluster'), database: null, user: { roles: ['+get'] } })).toBe(
      `${CLUSTER_NOTE}\nACL SETUSER app on >xS3cret-Pw +get`
    )
  })

  it('starts the create script of a Sentinel setup with a comment that says to run it on the master and on every replica', () => {
    expect(create({ ...topology('sentinel'), database: null, user: { roles: ['+get'] } })).toBe(
      `${SENTINEL_NOTE}\nACL SETUSER app on >xS3cret-Pw +get`
    )
  })

  it('starts the create script of a replica set with a comment that says to run it on the master and on every replica', () => {
    expect(create({ ...topology('replica_set'), database: null, user: { roles: ['+get'] } })).toBe(
      `${REPLICA_SET_NOTE}\nACL SETUSER app on >xS3cret-Pw +get`
    )
  })

  it.each(['standalone', 'sharded'] as const)('adds no note for a %s topology, where one server holds the data', (value) => {
    expect(create({ ...topology(value), database: null, user: { roles: ['+get'] } })).toBe('ACL SETUSER app on >xS3cret-Pw +get')
  })

  it('keeps the note when the password is not revealed, and keeps the entries comment after the command', () => {
    expect(create({ ...topology('cluster'), database: null, password: null, user: { roles: ['+get', '   '] } })).toBe(
      `${CLUSTER_NOTE}\nACL SETUSER app on >${MASK} +get\n# not written, not one non-blank line (entries: 1)`
    )
  })

  it('writes the note only with a command to apply: a script that refuses the ACL has no note', () => {
    for (const value of ['cluster', 'replica_set', 'sentinel'] as const) {
      expect(create({ ...topology(value), user: { username: 'a b', roles: ['+get'] } })).toBe(
        '# ACL SETUSER is not written: a user name, password or key prefix with whitespace cannot be set through it'
      )
    }
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'puts no user text in the note, and writes the same command as a standalone server: %s',
    (_label, text) => {
      const hostile = { database: text, user: { username: text, roles: ['+get'] }, password: text }
      const standalone = create(hostile)

      for (const [value, note] of [
        ['cluster', CLUSTER_NOTE],
        ['replica_set', REPLICA_SET_NOTE],
        ['sentinel', SENTINEL_NOTE]
      ] as const) {
        const [first, ...rest] = create({ ...topology(value), ...hostile }).split('\n')

        if (/\s/.test(text)) {
          expect(rest).toEqual([])
          expect(first).toBe(standalone)
        } else {
          expect(first).toBe(note)
          expect(rest.join('\n')).toBe(standalone)
        }
      }
    }
  )
})

describe('Redis outputs: the driver snippets', () => {
  it('construct node-redis with the connection string, and connect', async () => {
    const calls: unknown[][] = []

    await runSnippet(outputById(buildConnectionOutputs(STANDALONE), 'redis.node').text, {
      createClient: (options: unknown) => {
        calls.push(['createClient', options])

        return {
          connect: () => {
            calls.push(['connect'])

            return Promise.resolve()
          }
        }
      }
    })

    expect(calls).toEqual([['createClient', { url: 'redis://app:xS3cret-Pw@db1.example.test:6379/0' }], ['connect']])
  })

  it('construct the node-redis cluster with every node, the credentials as defaults, and connect', async () => {
    const calls: unknown[][] = []

    await runSnippet(outputById(buildConnectionOutputs(CLUSTER), 'redis.node').text, {
      createCluster: (options: unknown) => {
        calls.push(['createCluster', options])

        return {
          connect: () => {
            calls.push(['connect'])

            return Promise.resolve()
          }
        }
      }
    })

    expect(calls).toEqual([
      [
        'createCluster',
        {
          rootNodes: [{ url: 'rediss://db1.example.test:6379' }, { url: 'rediss://db2.example.test:6379' }],
          defaults: { username: 'app', password: PASSWORD }
        }
      ],
      ['connect']
    ])
  })

  it('construct ioredis, as a client, a cluster and a Sentinel client', async () => {
    const calls: unknown[][] = []

    class Redis {
      constructor(...args: unknown[]) {
        calls.push(['Redis', ...args])
      }
    }

    class Cluster {
      constructor(...args: unknown[]) {
        calls.push(['Cluster', ...args])
      }
    }

    await runSnippet(
      outputById(buildConnectionOutputs({ ...STANDALONE, instance: { ...STANDALONE.instance, tls: true } }), 'redis.ioredis')
        .text,
      { Redis }
    )
    await runSnippet(outputById(buildConnectionOutputs(CLUSTER), 'redis.ioredis').text, { Cluster })
    await runSnippet(outputById(buildConnectionOutputs(SENTINEL), 'redis.sentinel').text, { Redis })

    expect(calls).toEqual([
      ['Redis', { host: 'db1.example.test', port: 6379, username: 'app', password: PASSWORD, db: 0, tls: {} }],
      [
        'Cluster',
        [
          { host: 'db1.example.test', port: 6379 },
          { host: 'db2.example.test', port: 6379 }
        ],
        { redisOptions: { username: 'app', password: PASSWORD, tls: {} } }
      ],
      [
        'Redis',
        {
          sentinels: [
            { host: 'db1.example.test', port: 26379 },
            { host: 'db2.example.test', port: 26379 }
          ],
          name: 'primary',
          username: 'app',
          password: PASSWORD,
          db: 3
        }
      ]
    ])
  })
})

describe('Redis outputs: hostile text in the user and the password', () => {
  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is carried exactly, in every place: %s',
    async (_label, text) => {
      const outputs = buildConnectionOutputs(
        connectionInput('redis', { database: text, user: { username: text, roles: ['+get'] }, password: text })
      )
      const uri = outputById(outputs, 'redis.uri').text
      const parts = /^redis:\/\/([^:@/]*):([^@/]*)@db1\.example\.test:6379\/0$/.exec(uri)

      // The URI: user and password decode to the text, and nothing else got in.
      expect(parts?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text])
      expect(uri).toMatch(/^[A-Za-z0-9\-_.~%:/@]*$/)

      // redis-cli: the shell hands the program exactly the text.
      expect(shellCall(outputById(outputs, 'redis.cli').text, 'redis-cli').args).toEqual([
        '-h',
        'db1.example.test',
        '-p',
        '6379',
        '--user',
        text,
        '--pass',
        text,
        '-n',
        '0'
      ])

      // The snippets build the client with exactly the text.
      const seen: unknown[] = []

      await runSnippet(outputById(outputs, 'redis.node').text, {
        createClient: (options: unknown) => {
          seen.push(options)

          return { connect: () => Promise.resolve() }
        }
      })
      await runSnippet(outputById(outputs, 'redis.ioredis').text, {
        Redis: class {
          constructor(options: unknown) {
            seen.push(options)
          }
        }
      })
      expect(seen).toEqual([{ url: uri }, { host: 'db1.example.test', port: 6379, username: text, password: text, db: 0 }])

      // The ACL line: redis-cli splits it into exactly these words, or, with whitespace in a name, there is no line at all.
      const created = outputById(outputs, 'redis.create').text
      const glob = text.replace(/[\\*?[\]]/g, '\\$&')

      if (/\s/.test(text)) {
        expect(created).toBe(
          '# ACL SETUSER is not written: a user name, password or key prefix with whitespace cannot be set through it'
        )
      } else {
        expect(splitRedisArguments(created)).toEqual([
          'ACL',
          'SETUSER',
          text,
          'on',
          `>${text}`,
          `~${glob}${text.endsWith(':') ? '' : ':'}*`,
          '+get'
        ])
      }
    }
  )
})
