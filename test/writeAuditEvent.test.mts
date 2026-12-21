import { type CompiledQuery, DummyDriver, PostgresAdapter, PostgresIntrospector, PostgresQueryCompiler } from 'kysely'
import { describe, expect, it } from 'vitest'

import { writeAuditEvent } from '../src/audit/writeAuditEvent.mts'
import { createDatabaseFromDialect } from '../src/db/createDatabase.mts'

function recordingDatabase(): { db: ReturnType<typeof createDatabaseFromDialect>; queries: CompiledQuery[] } {
  const queries: CompiledQuery[] = []
  const driver = new (class extends DummyDriver {
    override acquireConnection() {
      return Promise.resolve({
        executeQuery: (query: CompiledQuery) => {
          queries.push(query)

          return Promise.resolve({ rows: [] })
        },
        streamQuery: () => {
          throw new Error('streamQuery is not used')
        }
      })
    }
  })()

  return {
    queries,
    db: createDatabaseFromDialect({
      createAdapter: () => new PostgresAdapter(),
      createDriver: () => driver,
      createIntrospector: (db) => new PostgresIntrospector(db),
      createQueryCompiler: () => new PostgresQueryCompiler()
    })
  }
}

describe('writeAuditEvent', () => {
  it('inserts one row of audit_event, the detail as JSON text', async () => {
    const { db, queries } = recordingDatabase()

    await writeAuditEvent(db, {
      action: 'secret_revealed',
      entityType: 'secret',
      entityId: 'abc',
      client: { ip: '192.0.2.5', userAgent: 'Browser/1' },
      detail: { count: 2 }
    })

    expect(queries.map(({ sql }) => sql)).toEqual([
      'insert into "qpanel"."audit_event" ("action", "entity_type", "entity_id", "ip", "user_agent", "detail") ' +
        'values ($1, $2, $3, $4, $5, $6)'
    ])
    expect(queries[0]?.parameters).toEqual(['secret_revealed', 'secret', 'abc', '192.0.2.5', 'Browser/1', '{"count":2}'])
  })

  it('writes the nulls of a caller and a subject that are not known', async () => {
    const { db, queries } = recordingDatabase()

    await writeAuditEvent(db, {
      action: 'login_failed',
      entityType: null,
      entityId: null,
      client: { ip: null, userAgent: null },
      detail: {}
    })

    expect(queries[0]?.parameters).toEqual(['login_failed', null, null, null, null, '{}'])
  })
})
