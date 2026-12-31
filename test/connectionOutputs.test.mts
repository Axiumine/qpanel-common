import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { ConnectionInputError, MASK } from '../src/connection/types.mts'
import { DB_ENGINES, DB_TOPOLOGIES } from '../src/db/schema.mts'
import { connectionInput, outputById, secretFragments } from './support/connection.mts'

// Nothing in the fixtures but the password contains any three-character piece of it, or of its percent-encoding.
const PASSWORD = 'xZq7~Vw9K@j'

const IDS = {
  mongodb: [
    'mongodb.uri',
    'mongodb.mongosh',
    'mongodb.mongosh-flags',
    'mongodb.node',
    'mongodb.mongoose',
    'mongodb.compass',
    'mongodb.env-uri',
    'mongodb.env',
    'mongodb.create'
  ],
  postgres: [
    'postgres.uri',
    'postgres.dsn',
    'postgres.psql',
    'postgres.env',
    'postgres.env-uri',
    'postgres.jdbc',
    'postgres.pool',
    'postgres.create'
  ],
  mysql: ['mysql.uri', 'mysql.cli', 'mysql.jdbc', 'mysql.mysql2', 'mysql.env', 'mysql.env-uri', 'mysql.create'],
  redis: ['redis.uri', 'redis.cli', 'redis.node', 'redis.ioredis', 'redis.create'],
  neo4j: [
    'neo4j.uri',
    'neo4j.cypher-shell',
    'neo4j.cypher-shell-flags',
    'neo4j.node',
    'neo4j.env-uri',
    'neo4j.env',
    'neo4j.create'
  ],
  qdrant: ['qdrant.url', 'qdrant.curl', 'qdrant.node', 'qdrant.env', 'qdrant.create']
} as const

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const child of Object.values(value)) deepFreeze(child)

    Object.freeze(value)
  }

  return value
}

describe('buildConnectionOutputs', () => {
  it.each(DB_ENGINES.map((engine) => [engine] as const))(
    'writes the outputs of plan section 5 for %s, under their ids',
    (engine) => {
      expect(buildConnectionOutputs(connectionInput(engine)).map((output) => output.id)).toEqual(IDS[engine])
    }
  )

  it.each(DB_ENGINES.map((engine) => [engine] as const))(
    'gives %s outputs unique ids, a label and a text each, and a known kind and language',
    (engine) => {
      const outputs = buildConnectionOutputs(connectionInput(engine))

      expect(new Set(outputs.map((output) => output.id)).size).toBe(outputs.length)

      for (const output of outputs) {
        expect(output.id.startsWith(`${engine}.`)).toBe(true)
        expect(output.label).not.toBe('')
        expect(output.text).not.toBe('')
        expect(['uri', 'command', 'env', 'snippet', 'script']).toContain(output.kind)
        expect(['text', 'shell', 'dotenv', 'javascript', 'sql', 'redis', 'cypher']).toContain(output.language)
        expect(Object.keys(output)).toEqual(['id', 'kind', 'language', 'label', 'text', 'secret'])
      }
    }
  )

  it.each(DB_ENGINES.map((engine) => [engine] as const))(
    'is pure: the same input gives the same outputs, and the input is not touched',
    (engine) => {
      const input = deepFreeze(connectionInput(engine, { user: { roles: ['x'] } }))

      expect(buildConnectionOutputs(input)).toEqual(buildConnectionOutputs(input))
    }
  )

  it.each(DB_ENGINES.map((engine) => [engine] as const))(
    'keeps the ids, the kinds and the labels, and the text of the outputs without the password, whether or not it is revealed (%s)',
    (engine) => {
      const revealed = buildConnectionOutputs(connectionInput(engine, { password: PASSWORD }))
      const hidden = buildConnectionOutputs(connectionInput(engine, { password: null }))

      expect(hidden.map(({ id, kind, language, label, secret }) => [id, kind, language, label, secret])).toEqual(
        revealed.map(({ id, kind, language, label, secret }) => [id, kind, language, label, secret])
      )

      for (const [index, output] of revealed.entries()) {
        const counterpart = hidden[index]

        if (!output.secret) expect(counterpart?.text).toBe(output.text)
      }
    }
  )

  it.each(DB_ENGINES.map((engine) => [engine] as const))(
    'writes the mask in every output that holds the password, and no piece of the password, before the reveal (%s)',
    (engine) => {
      const hidden = buildConnectionOutputs(connectionInput(engine, { password: null }))
      const revealed = buildConnectionOutputs(connectionInput(engine, { password: PASSWORD }))

      for (const output of hidden) {
        if (output.secret) expect(output.text).toContain(MASK)
        else expect(output.text).not.toContain(MASK)

        for (const fragment of secretFragments(PASSWORD)) expect(output.text).not.toContain(fragment)
      }

      // After the reveal, each secret output carries the password (as it is or percent-encoded) and none carries the mask.
      for (const output of revealed) {
        expect(output.text).not.toContain(MASK)

        if (output.secret) expect([PASSWORD, encodeURIComponent(PASSWORD)].some((form) => output.text.includes(form))).toBe(true)
        else expect(secretFragments(PASSWORD).some((fragment) => output.text.includes(fragment))).toBe(false)
      }
    }
  )

  it('flags only the commands that ask for the password, and the addresses without it, as not holding it', () => {
    const notSecret = DB_ENGINES.flatMap((engine) =>
      buildConnectionOutputs(connectionInput(engine)).filter((output) => !output.secret)
    )

    expect(notSecret.map((output) => output.id)).toEqual([
      'mongodb.mongosh-flags',
      'neo4j.uri',
      'neo4j.cypher-shell-flags',
      'neo4j.env-uri',
      'qdrant.url'
    ])
  })

  it('never echoes the password in the error for an input it refuses', () => {
    for (const engine of DB_ENGINES) {
      const input = connectionInput(engine, { password: PASSWORD, nodes: [{ host: 'db 1', port: 1, position: 0 }] })

      expect(() => buildConnectionOutputs(input)).toThrow(ConnectionInputError)

      try {
        buildConnectionOutputs(input)
      } catch (error) {
        expect((error as Error).message).not.toContain(PASSWORD)
      }
    }
  })

  it('builds for every engine, every topology, with and without TLS and with and without a database, whatever the node count', () => {
    for (const engine of DB_ENGINES) {
      for (const topology of DB_TOPOLOGIES) {
        for (const tls of [false, true]) {
          for (const database of ['shop', null]) {
            for (const nodes of [1, 3]) {
              const input = connectionInput(engine, {
                instance: { topology, tls, replicaSetName: topology === 'replica_set' ? 'rs0' : null },
                database,
                nodes: Array.from({ length: nodes }, (_unused, index) => ({
                  host: `db${String(index)}.example.test`,
                  port: 1000 + index,
                  position: index
                }))
              })
              const outputs = buildConnectionOutputs(input)

              expect(outputs.length).toBeGreaterThan(0)
              expect(buildConnectionOutputs({ ...input, password: null }).map((output) => output.id)).toEqual(
                outputs.map((output) => output.id)
              )
            }
          }
        }
      }
    }
  })

  it('sends the input to the builder of its own engine', () => {
    expect(
      outputById(buildConnectionOutputs(connectionInput('postgres')), 'postgres.uri').text.startsWith('postgresql://')
    ).toBe(true)
    expect(outputById(buildConnectionOutputs(connectionInput('mysql')), 'mysql.uri').text.startsWith('mysql://')).toBe(true)
    expect(outputById(buildConnectionOutputs(connectionInput('redis')), 'redis.uri').text.startsWith('redis://')).toBe(true)
    expect(outputById(buildConnectionOutputs(connectionInput('neo4j')), 'neo4j.uri').text.startsWith('neo4j://')).toBe(true)
    expect(outputById(buildConnectionOutputs(connectionInput('qdrant')), 'qdrant.url').text.startsWith('http://')).toBe(true)
    expect(outputById(buildConnectionOutputs(connectionInput('mongodb')), 'mongodb.uri').text.startsWith('mongodb://')).toBe(
      true
    )
  })

  it('is ConnectionInputError, an Error with a name, for an input it refuses', () => {
    const error = new ConnectionInputError('Instance has no nodes')

    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('ConnectionInputError')
    expect(error.message).toBe('Instance has no nodes')
    expect(MASK).toBe('********')
  })
})
