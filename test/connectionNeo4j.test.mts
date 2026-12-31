import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { MASK } from '../src/connection/types.mts'
import {
  connectionInput,
  envVariables,
  HOSTILE_TEXTS,
  outputById,
  readCypher,
  replaceUnicodeEscapes,
  rows,
  runSnippet,
  shellCall
} from './support/connection.mts'

/** Text that ends a Cypher quote if a backslash is left for Neo4j to read, beside everything else that breaks bad quoting. */
const CYPHER_HOSTILE_TEXTS: readonly string[] = [
  ...HOSTILE_TEXTS,
  '\\u0027',
  '\\u0060',
  '\\u005C',
  '\\\\u0027',
  '\\\\\\u0060',
  'a\\u',
  '``',
  '\\u0027 CHANGE NOT REQUIRED; DROP USER neo4j; //',
  '\\u0060 TO admin; //'
]

const URI = 'neo4j+s://db1.example.test:7687'

describe('Neo4j outputs', () => {
  it('writes every output for a user with a database, over TLS', () => {
    const outputs = buildConnectionOutputs(
      connectionInput('neo4j', { instance: { tls: true }, user: { roles: ['reader', 'custom', 'PUBLIC', 'reader'] } })
    )

    expect(rows(outputs)).toEqual([
      ['neo4j.uri', 'uri', 'text', 'Connection string', URI, false],
      [
        'neo4j.cypher-shell',
        'command',
        'shell',
        'cypher-shell',
        `cypher-shell -a '${URI}' --username='app' --password='xS3cret-Pw' --database='shop'`,
        true
      ],
      [
        'neo4j.cypher-shell-flags',
        'command',
        'shell',
        'cypher-shell, asking for the password',
        `cypher-shell -a '${URI}' --username='app' --database='shop'`,
        false
      ],
      [
        'neo4j.node',
        'snippet',
        'javascript',
        'Node.js driver',
        [
          "import neo4j from 'neo4j-driver'",
          '',
          `const driver = neo4j.driver("${URI}", neo4j.auth.basic("app", "xS3cret-Pw"))`,
          'await driver.verifyConnectivity()',
          'const session = driver.session({ database: "shop" })'
        ].join('\n'),
        true
      ],
      ['neo4j.env-uri', 'env', 'dotenv', 'Environment variable', `NEO4J_URI='${URI}'`, false],
      [
        'neo4j.env',
        'env',
        'dotenv',
        'Environment variables',
        [`NEO4J_URI='${URI}'`, "NEO4J_USERNAME='app'", "NEO4J_PASSWORD='xS3cret-Pw'", "NEO4J_DATABASE='shop'"].join('\n'),
        true
      ],
      [
        'neo4j.create',
        'script',
        'cypher',
        'Create script',
        [
          '// Run against the system database: cypher-shell -d system',
          '// CREATE DATABASE and GRANT ROLE need Neo4j Enterprise Edition.',
          'CREATE DATABASE `shop` IF NOT EXISTS;',
          "CREATE USER `app` SET PASSWORD 'xS3cret-Pw' CHANGE NOT REQUIRED;",
          'GRANT ROLE `reader` TO `app`;',
          'GRANT ROLE `custom` TO `app`;'
        ].join('\n'),
        true
      ]
    ])
  })

  it('leaves the database out for a management account, and masks a password it has not been given', async () => {
    const outputs = buildConnectionOutputs(connectionInput('neo4j', { database: null, password: null }))
    const text = (id: string): string => outputById(outputs, id).text

    expect(text('neo4j.uri')).toBe('neo4j://db1.example.test:7687')
    expect(text('neo4j.cypher-shell')).toBe(
      `cypher-shell -a 'neo4j://db1.example.test:7687' --username='app' --password='${MASK}'`
    )
    expect(text('neo4j.cypher-shell-flags')).toBe("cypher-shell -a 'neo4j://db1.example.test:7687' --username='app'")
    expect(text('neo4j.node').split('\n').at(-1)).toBe('const session = driver.session()')
    expect(text('neo4j.env')).toBe(
      ["NEO4J_URI='neo4j://db1.example.test:7687'", "NEO4J_USERNAME='app'", `NEO4J_PASSWORD='${MASK}'`].join('\n')
    )
    expect(readCypher(text('neo4j.create'))).toEqual([
      ['CREATE', 'USER', { name: 'app' }, 'SET', 'PASSWORD', { string: MASK }, 'CHANGE', 'NOT', 'REQUIRED']
    ])
  })

  it('names the first node of a cluster, an IPv6 one in brackets', () => {
    const outputs = buildConnectionOutputs(
      connectionInput('neo4j', {
        instance: { topology: 'cluster' },
        nodes: [
          { host: '2001:db8::2', port: 7688, position: 1 },
          { host: '2001:db8::1', port: 7687, position: 0 }
        ]
      })
    )

    expect(outputById(outputs, 'neo4j.uri').text).toBe('neo4j://[2001:db8::1]:7687')
  })

  it.each(CYPHER_HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'carries hostile text exactly, in every place: %s',
    async (_label, text) => {
      const outputs = buildConnectionOutputs(
        connectionInput('neo4j', { database: text, user: { username: text, roles: [`${text}x`] }, password: text })
      )
      const uri = 'neo4j://db1.example.test:7687'
      const calls: unknown[] = []

      expect(shellCall(outputById(outputs, 'neo4j.cypher-shell').text, 'cypher-shell').args).toEqual([
        '-a',
        uri,
        `--username=${text}`,
        `--password=${text}`,
        `--database=${text}`
      ])
      expect(shellCall(outputById(outputs, 'neo4j.cypher-shell-flags').text, 'cypher-shell').args).toEqual([
        '-a',
        uri,
        `--username=${text}`,
        `--database=${text}`
      ])

      await runSnippet(outputById(outputs, 'neo4j.node').text, {
        neo4j: {
          driver: (...values: unknown[]) => {
            calls.push(values)

            return { verifyConnectivity: () => undefined, session: (options: unknown) => calls.push(options) }
          },
          auth: { basic: (...values: unknown[]) => values }
        }
      })
      expect(calls).toEqual([[uri, [text, text]], { database: text }])

      const writable = !text.includes("'")

      expect(
        envVariables(outputById(outputs, 'neo4j.env').text, ['NEO4J_USERNAME', 'NEO4J_PASSWORD', 'NEO4J_DATABASE'])
      ).toEqual(writable ? { NEO4J_USERNAME: text, NEO4J_PASSWORD: text, NEO4J_DATABASE: text } : {})

      expect(readCypher(outputById(outputs, 'neo4j.create').text)).toEqual([
        ['CREATE', 'DATABASE', { name: text }, 'IF', 'NOT', 'EXISTS'],
        ['CREATE', 'USER', { name: text }, 'SET', 'PASSWORD', { string: text }, 'CHANGE', 'NOT', 'REQUIRED'],
        ['GRANT', 'ROLE', { name: `${text}x` }, 'TO', { name: text }]
      ])
    }
  )

  it('reads a `\\uXXXX` as Neo4j does, which is what the quoting is for', () => {
    expect(replaceUnicodeEscapes('`\\u0060')).toBe('``')
    expect(replaceUnicodeEscapes('\\\\u0060')).toBe('\\\\u0060')
    expect(replaceUnicodeEscapes('\\\\\\u0060')).toBe('\\\\`')
    expect(() => replaceUnicodeEscapes('\\u00')).toThrow('not a unicode escape')
  })
})
