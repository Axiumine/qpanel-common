import type { Kysely } from 'kysely'

import type { Database } from '../db/schema.mjs'
import type { ClientInfo } from '../http/client.mjs'

/** One row of `audit_event`. `TAction` is the service's own list of actions: the column is free text. */
export interface AuditEvent<TAction extends string = string> {
  readonly action: TAction
  /** What the row is about (`admin`, `secret`, …), with its id as text, or `null` for both. */
  readonly entityType: string | null
  readonly entityId: string | null
  readonly client: ClientInfo
  /** ⚠️ Never a password, a token or a hash: the table is append-only, so whatever goes in stays for good. */
  readonly detail: Readonly<Record<string, string | number | boolean>>
}

/**
 * Appends one row to `audit_event`. Takes a `Kysely` so it can run inside a transaction (`Transaction` extends it): the row
 * then commits or rolls back with the change it describes. The app role can insert and read this table, never update or delete.
 */
export async function writeAuditEvent<TAction extends string>(db: Kysely<Database>, event: AuditEvent<TAction>): Promise<void> {
  await db
    .insertInto('auditEvent')
    .values({
      action: event.action,
      entityType: event.entityType,
      entityId: event.entityId,
      ip: event.client.ip,
      userAgent: event.client.userAgent,
      detail: JSON.stringify(event.detail)
    })
    .execute()
}
