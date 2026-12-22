import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { primaryNode, resolveConnection, type ResolvedConnection, textParam } from '../src/connection/resolve.mts'
import { ConnectionInputError, MASK, type NodeChoice, type NodeDescription } from '../src/connection/types.mts'
import type { DbTopology } from '../src/db/schema.mts'
import { connectionInput, CONTROL_TEXTS } from './support/connection.mts'

function captureError(action: () => unknown): unknown {
  try {
    action()
  } catch (error) {
    return error
  }

  return undefined
}

function expectInputError(action: () => unknown, message: string): void {
  const caught = captureError(action)

  expect(caught).toBeInstanceOf(ConnectionInputError)
  expect((caught as ConnectionInputError).name).toBe('ConnectionInputError')
  expect((caught as ConnectionInputError).message).toBe(message)
  expect((caught as ConnectionInputError).cause).toBeUndefined()
}

const NODE_HOST_MESSAGE = 'Node host is not a valid host name or address'
const NODE_PORT_MESSAGE = 'Node port must be an integer from 1 to 65535'

describe('resolveConnection: what it returns', () => {
  it('returns the instance, the nodes, the database, the user and the password it was given', () => {
    const resolved = resolveConnection(
      connectionInput('mongodb', {
        instance: {
          topology: 'replica_set',
          replicaSetName: 'rs0',
          tls: true,
          srvHost: 'seed.example.test',
          params: { authSource: 'admin' }
        },
        database: 'shop',
        user: { username: 'app', hostPattern: '10.%', roles: ['readWrite@shop', 'root'], authDatabase: 'admin' },
        password: 'xS3cret-Pw'
      })
    )

    expect(resolved).toEqual({
      engine: 'mongodb',
      topology: 'replica_set',
      replicaSetName: 'rs0',
      tls: true,
      srvHost: 'seed.example.test',
      params: { authSource: 'admin' },
      nodes: [{ host: 'db1.example.test', port: 27017 }],
      database: 'shop',
      username: 'app',
      hostPattern: '10.%',
      roles: ['readWrite@shop', 'root'],
      authDatabase: 'admin',
      password: 'xS3cret-Pw'
    })
  })

  it('keeps a password of null as null, and never the mask', () => {
    expect(resolveConnection(connectionInput('postgres', { password: null })).password).toBeNull()
    expect(resolveConnection(connectionInput('postgres', { password: MASK })).password).toBe(MASK)
  })

  it('sorts the nodes by position, keeps input order for equal positions, and drops every field but host and port', () => {
    const resolved = resolveConnection(
      connectionInput('mongodb', {
        nodes: [
          { host: 'c.example.test', port: 3, position: 2 },
          { host: 'a1.example.test', port: 1, position: 0 },
          { host: 'b.example.test', port: 2, position: 1 },
          { host: 'a2.example.test', port: 4, position: 0 },
          { host: 'neg.example.test', port: 5, position: -1 }
        ]
      })
    )

    expect(resolved.nodes).toEqual([
      { host: 'neg.example.test', port: 5 },
      { host: 'a1.example.test', port: 1 },
      { host: 'a2.example.test', port: 4 },
      { host: 'b.example.test', port: 2 },
      { host: 'c.example.test', port: 3 }
    ])
    expect(Object.keys(resolved.nodes[0] as object)).toEqual(['host', 'port'])
  })

  it('does not reorder the list it was given', () => {
    const nodes = [
      { host: 'b.example.test', port: 2, position: 1 },
      { host: 'a.example.test', port: 1, position: 0 }
    ]

    resolveConnection(connectionInput('mongodb', { nodes }))

    expect(nodes.map((node) => node.host)).toEqual(['b.example.test', 'a.example.test'])
  })

  it('turns an empty string into null for every optional text', () => {
    const resolved = resolveConnection(
      connectionInput('mongodb', {
        instance: { replicaSetName: '', srvHost: '' },
        database: '',
        user: { hostPattern: '', authDatabase: '' }
      })
    )

    expect(resolved.replicaSetName).toBeNull()
    expect(resolved.srvHost).toBeNull()
    expect(resolved.database).toBeNull()
    expect(resolved.hostPattern).toBeNull()
    expect(resolved.authDatabase).toBeNull()
  })

  it('leaves out an empty role and keeps the rest in order', () => {
    expect(resolveConnection(connectionInput('postgres', { user: { roles: ['', 'LOGIN', '', 'free role'] } })).roles).toEqual([
      'LOGIN',
      'free role'
    ])
  })

  it('reads tls as on only for true', () => {
    expect(resolveConnection(connectionInput('redis', { instance: { tls: true } })).tls).toBe(true)
    expect(resolveConnection(connectionInput('redis', { instance: { tls: false } })).tls).toBe(false)
    expect(resolveConnection(connectionInput('redis', { instance: { tls: 'yes' as unknown as boolean } })).tls).toBe(false)
  })

  it('accepts a DNS seed list for MongoDB in place of the nodes', () => {
    expect(
      resolveConnection(connectionInput('mongodb', { instance: { srvHost: 'seed.example.test' }, nodes: [] })).nodes
    ).toEqual([])
  })
})

describe('resolveConnection: what it refuses', () => {
  it('an engine or a topology it does not know', () => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { instance: { engine: 'oracle' as never } })),
      'Instance engine is not a known database engine'
    )
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { instance: { topology: 'galaxy' as never } })),
      'Instance topology is not a known topology'
    )
  })

  it.each([
    ['null', null],
    ['an array', []],
    ['text', 'authSource=admin'],
    ['a number', 1]
  ])('params that are %s', (_label, params) => {
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { instance: { params: params as never } })),
      'Instance params must be an object'
    )
  })

  it('an instance with no nodes, unless it is a MongoDB instance with a DNS seed list', () => {
    for (const engine of ['postgres', 'mysql', 'redis'] as const) {
      expectInputError(() => resolveConnection(connectionInput(engine, { nodes: [] })), 'The instance has no nodes')
      expectInputError(
        () => resolveConnection(connectionInput(engine, { nodes: [], instance: { srvHost: 'seed.example.test' } })),
        'The instance has no nodes'
      )
    }

    expectInputError(() => resolveConnection(connectionInput('mongodb', { nodes: [] })), 'The instance has no nodes')
  })

  it.each([
    ['an empty host', ''],
    ['a host with a space', 'db 1'],
    ['a host with a slash', 'db/1'],
    ['a host with an at sign', 'user@db'],
    ['a host with a port', 'db:5432'],
    ['a host with a quote', "db'1"],
    ['a host with a line break', 'db\n1'],
    ['a host with a semicolon', 'db;1'],
    ['a host with a dollar sign', 'db$1'],
    ['a non-ASCII host', 'caffè.example.test'],
    ['a host that starts with a hyphen and an option', '-oProxyCommand=id'],
    ['a host that starts with a hyphen', '-db1.example.test'],
    ['a host that is a hyphen', '-'],
    ['empty brackets', '[]'],
    ['brackets with no colon', '[db]'],
    ['an IPv6 address with a letter past f', '[::g]'],
    ['an IPv6 address with a space', '[:: 1]'],
    ['an unclosed bracket', '[::1'],
    ['an unopened bracket', '::1]'],
    // one colon, so it is not taken for a bare IPv6 address: only the missing `[` refuses it
    ['an unopened bracket after one colon', 'x:1]'],
    ['text after a bracketed address', '[::1]x'],
    ['text before a bracketed address', 'x[::1]'],
    ['a port after a bracketed address', '[::1]:5432'],
    ['a bare IPv6 address with a letter past f', '::g'],
    ['a bare IPv6 address with a zone id', 'fe80::1%eth0'],
    ['a bare IPv6 address with a space', ':: 1'],
    ['two colons around a name', 'db:x:1'],
    ['a name and a port made of hex digits', 'db:54']
  ])('%s as a node host', (_label, host) => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { nodes: [{ host, port: 5432, position: 0 }] })),
      NODE_HOST_MESSAGE
    )
  })

  it.each(['::', '::1', '2001:db8::1', '::ffff:10.0.0.1', 'ABCD::1', '1:2:3:4:5:6:7:8'])(
    'takes the bare IPv6 address %s, as the services store it, and puts it in brackets',
    (host) => {
      expect(resolveConnection(connectionInput('postgres', { nodes: [{ host, port: 5432, position: 0 }] })).nodes).toEqual([
        { host: `[${host}]`, port: 5432 }
      ])
    }
  )

  it.each(['mongodb', 'postgres', 'mysql', 'redis'] as const)(
    'writes for a bare IPv6 node of %s what it writes for the bracketed one',
    (engine) => {
      for (const topology of ['standalone', 'cluster', 'sentinel', 'replica_set'] as const) {
        const outputs = (host: string): unknown =>
          buildConnectionOutputs(connectionInput(engine, { instance: { topology }, nodes: [{ host, port: 7000, position: 0 }] }))

        expect(outputs('2001:db8::5')).toEqual(outputs('[2001:db8::5]'))
      }
    }
  )

  it('a node host that is not text', () => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { nodes: [{ host: 5 as never, port: 5432, position: 0 }] })),
      NODE_HOST_MESSAGE
    )
  })

  it.each([
    'db1',
    'db1.example.test',
    'DB-1_a.example.test',
    'db-',
    'db-1-',
    '10.0.0.1',
    '[::1]',
    '[2001:db8::1]',
    '[::ffff:10.0.0.1]',
    '[ABCDEF::1]'
  ])('accepts %s as a node host', (host) => {
    expect(resolveConnection(connectionInput('postgres', { nodes: [{ host, port: 5432, position: 0 }] })).nodes).toEqual([
      { host, port: 5432 }
    ])
  })

  it.each([0, -1, 65536, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '5432' as never, null as never])(
    '%s as a node port',
    (port) => {
      expectInputError(
        () => resolveConnection(connectionInput('postgres', { nodes: [{ host: 'db1.example.test', port, position: 0 }] })),
        NODE_PORT_MESSAGE
      )
    }
  )

  it('accepts the first and the last port', () => {
    for (const port of [1, 65535]) {
      expect(
        resolveConnection(connectionInput('postgres', { nodes: [{ host: 'db1.example.test', port, position: 0 }] })).nodes
      ).toEqual([{ host: 'db1.example.test', port }])
    }
  })

  it.each([1.5, Number.NaN, '0' as never, undefined as never])('%s as a node position', (position) => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { nodes: [{ host: 'db1.example.test', port: 5432, position }] })),
      'Node position must be an integer'
    )
  })

  it('checks every node, not only the first', () => {
    expectInputError(
      () =>
        resolveConnection(
          connectionInput('mongodb', {
            nodes: [
              { host: 'db1.example.test', port: 27017, position: 0 },
              { host: 'db 2', port: 27017, position: 1 }
            ]
          })
        ),
      NODE_HOST_MESSAGE
    )
  })

  it.each(['seed example', 'seed.example.test:27017', '[::1]', 'seed/example', "seed'example", 'caffè.test'])(
    'the DNS seed host %s',
    (srvHost) => {
      expectInputError(
        () => resolveConnection(connectionInput('mongodb', { instance: { srvHost } })),
        'Instance SRV host is not a valid host name'
      )
    }
  )

  it('text that is not text, where text is needed', () => {
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { instance: { srvHost: 5 as never } })),
      'Instance SRV host must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { instance: { replicaSetName: 5 as never } })),
      'Instance replica set name must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { database: 5 as never })),
      'Database name must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mysql', { user: { hostPattern: 5 as never } })),
      'Host pattern must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { user: { authDatabase: 5 as never } })),
      'Authentication database must be text or null'
    )
    expectInputError(() => resolveConnection(connectionInput('mongodb', { user: { roles: [5 as never] } })), 'Role must be text')
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { user: { username: 5 as never } })),
      'User name must be non-empty text'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { password: 5 as never })),
      'Password must be non-empty text or null'
    )
  })

  it('an empty user name, and an empty password (a stored secret is never empty)', () => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { user: { username: '' } })),
      'User name must be non-empty text'
    )
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { password: '' })),
      'Password must be non-empty text or null'
    )
  })

  it.each([
    ['a NUL', 'a\0b'],
    ['a lone high surrogate', 'a\ud800b'],
    ['a lone low surrogate', 'a\udc00b'],
    ['an escape character', 'a\u001bb'],
    ['a tab', 'a\tb'],
    ['a line feed', 'a\nb'],
    ['a carriage return', 'a\rb'],
    ['a C0 control character', 'a\u0001b'],
    ['a delete character', 'a\u007fb'],
    ['the first C1 control character', 'a\u0080b'],
    ['the last C1 control character', 'a\u009fb']
  ])('text with %s, in each field that takes text', (_label, text) => {
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { user: { username: text } })),
      'User name must be non-empty text'
    )
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { password: text })),
      'Password must be non-empty text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('postgres', { database: text })),
      'Database name must be text or null'
    )
    expectInputError(() => resolveConnection(connectionInput('postgres', { user: { roles: [text] } })), 'Role must be text')
    expectInputError(
      () => resolveConnection(connectionInput('mysql', { user: { hostPattern: text } })),
      'Host pattern must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { user: { authDatabase: text } })),
      'Authentication database must be text or null'
    )
    expectInputError(
      () => resolveConnection(connectionInput('mongodb', { instance: { replicaSetName: text } })),
      'Instance replica set name must be text or null'
    )
  })

  it.each(CONTROL_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'the control characters of %s, in the DNS seed list and the text params, as well',
    (_label, text) => {
      expectInputError(
        () => resolveConnection(connectionInput('mongodb', { instance: { srvHost: text } })),
        'Instance SRV host must be text or null'
      )
      expectInputError(
        () => resolveConnection(connectionInput('postgres', { nodes: [{ host: text, port: 5432, position: 0 }] })),
        NODE_HOST_MESSAGE
      )
      for (const key of ['authSource', 'charset', 'collation']) {
        expectInputError(
          () => resolveConnection(connectionInput('mongodb', { instance: { params: { [key]: text } } })),
          `Instance param ${key} must be text without control characters`
        )
      }
    }
  )

  // Found by a property test: a lone surrogate in `authSource` reached `encodeURIComponent` and threw a URIError.
  it.each(['a\ud800b', 'a\udfffb', '\ud800'])('a lone surrogate (%j) in the authSource of a MongoDB instance', (text) => {
    expectInputError(
      () => buildConnectionOutputs(connectionInput('mongodb', { instance: { params: { authSource: text } } })),
      'Instance param authSource must be text without control characters'
    )
  })

  it('params that are not text are still ignored, and so is a param with a control character that no builder reads', () => {
    expect(
      resolveConnection(
        connectionInput('mongodb', { instance: { params: { authSource: 5, charset: null, other: 'a\u001bb' } } })
      ).params
    ).toEqual({ authSource: 5, charset: null, other: 'a\u001bb' })
  })

  it('never puts the value in the message', () => {
    const secret = 'xVeryRecognizable\0Value'
    const error = captureError(() =>
      resolveConnection(connectionInput('postgres', { password: secret, user: { username: secret } }))
    )

    expect((error as Error).message).not.toContain('Recognizable')
  })

  it('accepts well-formed Unicode: accents, kana, an emoji and a surrogate pair', () => {
    const resolved = resolveConnection(
      connectionInput('postgres', { user: { username: 'caffè-ユーザー-😀' }, password: 'pässwörd-😀' })
    )

    expect(resolved.username).toBe('caffè-ユーザー-😀')
    expect(resolved.password).toBe('pässwörd-😀')
  })
})

describe('primaryNode', () => {
  it('is the node with the lowest position', () => {
    const resolved = resolveConnection(
      connectionInput('postgres', {
        nodes: [
          { host: 'b.example.test', port: 2, position: 1 },
          { host: 'a.example.test', port: 1, position: 0 }
        ]
      })
    )

    expect(primaryNode(resolved)).toEqual({ host: 'a.example.test', port: 1 })
  })

  it('throws for a connection that was built by hand with no node, which resolveConnection never returns', () => {
    const byHand: ResolvedConnection = { ...resolveConnection(connectionInput('postgres')), nodes: [] }

    expectInputError(() => primaryNode(byHand), 'The instance has no nodes')
  })
})

describe('textParam', () => {
  it('is the text at the key', () => {
    expect(textParam({ authSource: 'admin' }, 'authSource')).toBe('admin')
  })

  it('is null for a missing key, an empty string and a value that is not text', () => {
    expect(textParam({}, 'authSource')).toBeNull()
    expect(textParam({ authSource: '' }, 'authSource')).toBeNull()
    expect(textParam({ authSource: 5 }, 'authSource')).toBeNull()
    expect(textParam({ authSource: null }, 'authSource')).toBeNull()
    expect(textParam({ authSource: ['admin'] }, 'authSource')).toBeNull()
    expect(textParam({ other: 'admin' }, 'authSource')).toBeNull()
  })
})

describe('resolveConnection: the choice of nodes', () => {
  // One node per role, `n<position>` its host.
  const nodesOf = (...roles: (string | null | undefined)[]): NodeDescription[] =>
    roles.map((nodeRole, position) => ({
      host: `n${position}`,
      port: 5432,
      position,
      ...(nodeRole === undefined ? {} : { nodeRole })
    }))

  const hosts = (nodes: NodeDescription[], nodeChoice?: NodeChoice, topology: DbTopology = 'cluster'): string[] =>
    resolveConnection(
      connectionInput('postgres', { instance: { topology }, nodes, ...(nodeChoice === undefined ? {} : { nodeChoice }) })
    ).nodes.map((node) => node.host)

  const mixed = nodesOf('replica', 'proxy', 'witness', 'quorum', 'primary', null, undefined, 'router')

  it.each([['left out', undefined] as const, ['first', 'first'] as const])(
    'keeps the order of the positions, whatever the roles, when the choice is %s',
    (_label, choice) => {
      expect(hosts(mixed, choice)).toEqual(['n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7'])
    }
  )

  it('puts the node that takes writes first, then what forwards to it, then the others as listed', () => {
    expect(hosts(mixed, 'by_role')).toEqual(['n4', 'n1', 'n7', 'n0', 'n3', 'n5', 'n6'])
  })

  it('reads master as a writer, router, proxy and mongos as front, in either case', () => {
    expect(hosts(nodesOf('data', 'mongos', 'MASTER'), 'by_role')).toEqual(['n2', 'n1', 'n0'])
    expect(hosts(nodesOf('data', 'Router', 'Primary'), 'by_role')).toEqual(['n2', 'n1', 'n0'])
    expect(hosts(nodesOf('data', 'proxy'), 'by_role')).toEqual(['n1', 'n0'])
  })

  it('orders by position before it looks at the roles', () => {
    const nodes = nodesOf('data', 'data', 'primary').reverse()

    expect(hosts(nodes, 'by_role')).toEqual(['n2', 'n0', 'n1'])
  })

  it.each(['witness', 'arbiter', 'arbitrator', 'sentinel', 'Witness'])('leaves out a %s, which holds no data', (role) => {
    expect(hosts(nodesOf(role, 'data'), 'by_role')).toEqual(['n1'])
  })

  it('keeps only the Sentinels of a Sentinel deployment, which are what a client asks', () => {
    expect(hosts(nodesOf('data', 'sentinel', 'primary', 'Sentinel'), 'by_role', 'sentinel')).toEqual(['n1', 'n3'])
  })

  it('keeps every node of a Sentinel deployment, as listed, when none is marked as a Sentinel', () => {
    expect(hosts(nodesOf('data', 'primary', 'witness'), 'by_role', 'sentinel')).toEqual(['n0', 'n1', 'n2'])
  })

  it('refuses an instance of which no node holds data', () => {
    expectInputError(() => hosts(nodesOf('arbiter', 'witness'), 'by_role'), 'The instance has no node that holds data')
  })

  it('takes a MongoDB DNS seed list with no nodes', () => {
    const resolved = resolveConnection(
      connectionInput('mongodb', { instance: { srvHost: 'seed.example.test' }, nodes: [], nodeChoice: 'by_role' })
    )

    expect(resolved.nodes).toEqual([])
  })

  it.each(['by-role', '', null])('refuses the choice %j', (choice) => {
    expectInputError(() => hosts(nodesOf('data'), choice as NodeChoice), 'Node choice is not a known choice')
  })

  it('reads a role that is not text as an unknown one', () => {
    const nodes = [{ ...(nodesOf('data')[0] as NodeDescription), nodeRole: 7 as unknown as string }]

    expect(hosts(nodes, 'by_role')).toEqual(['n0'])
  })

  it('names the writer in every single-host output', () => {
    const nodes = nodesOf('replica', 'primary')
    const uri = (nodeChoice: NodeChoice): string | undefined =>
      buildConnectionOutputs(connectionInput('postgres', { nodes, nodeChoice }))[0]?.text

    expect(uri('first')).toContain('@n0:5432/')
    expect(uri('by_role')).toContain('@n1:5432/')
  })
})
