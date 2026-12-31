import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import type { NodeChoice } from '../src/connection/types.mts'
import { DB_TOPOLOGIES, type DbEngine } from '../src/db/schema.mts'
import { connectionInput } from './support/connection.mts'

/**
 * SHA-256 of every output of an engine, over each topology with and without TLS, as version 0.17.3 wrote them: before a node
 * could be chosen by its role. The default must not change by one byte (parent ADR-034). Change a digest only with the output
 * it stands for. MongoDB's is that of 0.35.1, which writes `tls=false` for an instance without TLS (parent ADR-108).
 * Neo4j and Qdrant came later: their own tests pin their text.
 */
const AS_IN_0_17_3: Readonly<Record<Exclude<DbEngine, 'neo4j' | 'qdrant'>, string>> = {
  mongodb: 'd9ee2e65408f9a2df583c06ba471a793896e765ae9fbb07e024116391a3b68c9',
  postgres: 'de8059f55dbe51b58bb0728e993833df83435768bc6882b5a9e46692fc46f074',
  mysql: '4e95ba93116c32997cbf7c315ab700a3a743b00e8b8077388c90261af7c114a1',
  redis: '282e864588a37a9d129ab78907406e6347eb33f7ce304a8ff2bccc1a15786a74'
}

// Listed out of order, with the roles `by_role` would move or leave out.
const NODES = [
  { host: 'n2.example.test', port: 7002, position: 2, nodeRole: 'primary' },
  { host: 'n0.example.test', port: 7000, position: 0, nodeRole: 'witness' },
  { host: '2001:db8::1', port: 7001, position: 1, nodeRole: 'replica' }
]

function digest(engine: DbEngine, nodeChoice?: NodeChoice): string {
  const built = DB_TOPOLOGIES.flatMap((topology) =>
    [false, true].map((tls) =>
      buildConnectionOutputs(
        connectionInput(engine, {
          instance: { topology, tls, replicaSetName: 'rs0' },
          nodes: NODES,
          user: { roles: ['readWrite'] },
          ...(nodeChoice === undefined ? {} : { nodeChoice })
        })
      )
    )
  )

  return createHash('sha256').update(JSON.stringify(built)).digest('hex')
}

describe.each(Object.entries(AS_IN_0_17_3) as [DbEngine, string][])('the outputs of %s', (engine, expected) => {
  it('are the pinned ones when no choice of nodes is made, whatever their roles', () => {
    expect(digest(engine)).toBe(expected)
  })

  it('are the same when the first node is asked for', () => {
    expect(digest(engine, 'first')).toBe(expected)
  })

  it('differ when the nodes are chosen by role', () => {
    expect(digest(engine, 'by_role')).not.toBe(expected)
  })
})
