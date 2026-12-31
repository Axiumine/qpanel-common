import type { DbEngine } from '../db/schema.mjs'
import { mongodbOutputs } from './mongodb.mjs'
import { mysqlOutputs } from './mysql.mjs'
import { neo4jOutputs } from './neo4j.mjs'
import { postgresOutputs } from './postgres.mjs'
import { qdrantOutputs } from './qdrant.mjs'
import { redisOutputs } from './redis.mjs'
import { resolveConnection, type ResolvedConnection } from './resolve.mjs'
import type { ConnectionInput, ConnectionOutput } from './types.mjs'

const BUILDERS: Readonly<Record<DbEngine, (resolved: ResolvedConnection) => ConnectionOutput[]>> = {
  mongodb: mongodbOutputs,
  postgres: postgresOutputs,
  mysql: mysqlOutputs,
  redis: redisOutputs,
  neo4j: neo4jOutputs,
  qdrant: qdrantOutputs
}

/**
 * Every output for one database user or account: connection strings, CLI commands, env blocks, driver snippets and the create
 * script, for the engine of `input.instance`.
 *
 * With `input.password === null` each output carries `MASK` where the password goes, never a part of it. The same ids come
 * back either way, so the SPA builds the masked outputs, calls `revealSecret` once, and builds them again.
 *
 * Pure and synchronous, and it runs in the browser. Throws `ConnectionInputError` (a fixed message, never the value) for
 * input it cannot write safely: no nodes, a host that is not a host name, a port out of range, an empty user name or password.
 */
export function buildConnectionOutputs(input: ConnectionInput): ConnectionOutput[] {
  const resolved = resolveConnection(input)

  return BUILDERS[resolved.engine](resolved)
}
