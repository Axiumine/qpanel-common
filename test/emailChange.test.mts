import { createHash } from 'node:crypto'

import {
  type CompiledQuery,
  type DatabaseConnection,
  DummyDriver,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler
} from 'kysely'
import { describe, expect, it } from 'vitest'

import { createDatabaseFromDialect } from '../src/db/createDatabase.mts'
import {
  deleteEmailChangeToken,
  EMAIL_CHANGE_TTL_SECONDS,
  issueEmailChangeToken,
  type PendingEmailChange,
  readEmailChangeToken
} from '../src/db/emailChange.mts'

/** A driver that hands back `rows` for every query and remembers what it was asked. */
class RowsDriver extends DummyDriver {
  readonly queries: CompiledQuery[] = []
  readonly #rows: Record<string, unknown>[]

  constructor(rows: Record<string, unknown>[]) {
    super()
    this.#rows = rows
  }

  override acquireConnection(): Promise<DatabaseConnection> {
    return Promise.resolve({
      executeQuery: (query) => {
        this.queries.push(query)

        return Promise.resolve({ rows: this.#rows as never })
      },
      streamQuery: () => {
        throw new Error('streamQuery is not used')
      }
    })
  }
}

/** A database over that driver, with the plugins of a real one, so the SQL is the SQL a server would get. */
function recording(rows: Record<string, unknown>[] = []) {
  const driver = new RowsDriver(rows)
  const db = createDatabaseFromDialect({
    createAdapter: () => new PostgresAdapter(),
    createDriver: () => driver,
    createIntrospector: (kysely) => new PostgresIntrospector(kysely),
    createQueryCompiler: () => new PostgresQueryCompiler()
  })
  const sent = () => driver.queries.map((query) => ({ sql: query.sql, parameters: query.parameters }))

  return { db, sent }
}

const sha = (value: string): string => createHash('sha256').update(value).digest('hex')
const fixed = (byte: number) => (size: number) => Buffer.alloc(size, byte)

const passwordChangedAt = new Date('2026-11-29T08:15:30.123Z')
const adminUpdatedAt = new Date('2026-11-30T09:16:31.456Z')
const change: PendingEmailChange = {
  newEmail: 'new@example.com',
  oldEmail: 'old@example.com',
  passwordChangedAt,
  adminUpdatedAt
}

const INSERT = [
  'insert into "qpanel"."email_change"',
  '("token_digest", "old_email", "new_email", "password_changed_at", "admin_updated_at", "expires_at")',
  'values ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))',
  'on conflict ("id_admin") do update set',
  '"token_digest" = $7, "old_email" = $8, "new_email" = $9, "password_changed_at" = $10, "admin_updated_at" = $11,',
  '"expires_at" = now() + make_interval(secs => $12), "created_at" = now()'
].join(' ')

describe('issueEmailChangeToken', () => {
  it('lives for 24 hours', () => {
    expect(EMAIL_CHANGE_TTL_SECONDS).toBe(86_400)
  })

  it('writes the one pending row, or replaces it, with the digest of the token and never the token', async () => {
    const { db, sent } = recording()
    const token = await issueEmailChangeToken(db, change, fixed(7))
    const values = [sha(token), 'old@example.com', 'new@example.com', passwordChangedAt, adminUpdatedAt, 86_400]

    expect(token).toBe(Buffer.alloc(32, 7).toString('base64url'))
    expect(sent()).toEqual([{ sql: INSERT, parameters: [...values, ...values] }])
    expect(JSON.stringify(sent())).not.toContain(token)
  })

  it('stores the four fields and nothing else the caller handed over', async () => {
    const { db, sent } = recording()
    const row = { ...change, passwordHash: 'a stored hash' }

    await issueEmailChangeToken(db, row, fixed(1))

    expect(sent()[0]?.sql).toBe(INSERT)
    expect(sent()[0]?.parameters).not.toContain('a stored hash')
  })

  it('mints a random token by default', async () => {
    const { db } = recording()
    const first = await issueEmailChangeToken(db, change)

    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(await issueEmailChangeToken(db, change)).not.toBe(first)
  })
})

describe('readEmailChangeToken', () => {
  it('looks up the digest of a token that has not expired, and locks the row', async () => {
    const { db, sent } = recording([{ ...change }])

    const pending = await db.transaction().execute((trx) => readEmailChangeToken(trx, 'the-token'))

    expect(pending).toStrictEqual(change)
    expect(sent()).toEqual([
      {
        sql: [
          'select "new_email", "old_email", "password_changed_at", "admin_updated_at" from "qpanel"."email_change"',
          'where "token_digest" = $1 and "expires_at" > now() for update'
        ].join(' '),
        parameters: [sha('the-token')]
      }
    ])
  })

  it('answers null when no row names the token', async () => {
    const { db } = recording()

    expect(await db.transaction().execute((trx) => readEmailChangeToken(trx, 'unknown'))).toBeNull()
  })
})

describe('deleteEmailChangeToken', () => {
  it('deletes the row of that token and no other', async () => {
    const { db, sent } = recording()

    await deleteEmailChangeToken(db, 'the-token')

    expect(sent()).toEqual([
      { sql: 'delete from "qpanel"."email_change" where "token_digest" = $1', parameters: [sha('the-token')] }
    ])
  })
})
