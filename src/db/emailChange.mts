import { type Kysely, sql, type Transaction } from 'kysely'

import { sha256Hex } from '../session/digest.mjs'
import { generateOneShotToken, type RandomBytes } from '../session/oneShotTokens.mjs'
import type { Database } from './schema.mjs'

/** How long a pending email change lives: 24 hours (ADR-009). */
export const EMAIL_CHANGE_TTL_SECONDS = 24 * 60 * 60

/**
 * A pending email change: the address it moves the admin to, and the state of the `admin` row it was asked against. The
 * token proves a request made with the password that was current then, for the address that was current then. The side that
 * confirms applies it only while the row still says both, so that a password change or another email change made meanwhile
 * ends it.
 *
 * ⚠️ **`adminUpdatedAt` is what ends a link that an address going away and coming back would bring to life.** The row's `email`
 * alone cannot tell "still the address this was asked against" from "the address, again, after two more changes": a link for
 * A to X would apply again once the admin went A, B, A. The row's `updated_at` moves at every write of the row (the only ones are
 * an email change and a password change), so a link applies only while it holds the value of the request.
 */
export interface PendingEmailChange {
  /** The address the change moves the admin to. */
  newEmail: string
  /** `admin.email` when the change was requested. */
  oldEmail: string
  /** `admin.password_changed_at` when the change was requested. */
  passwordChangedAt: Date
  /** `admin.updated_at` when the change was requested. */
  adminUpdatedAt: Date
}

/**
 * Mints an email-change token, stores `change` in the `email_change` table under the SHA-256 of the token for 24 hours of the
 * database's clock, and answers the raw token, for the link mailed to the new address (ADR-009). ⚠️ **The row holds the digest**:
 * a read of the table yields nothing that confirms a change.
 *
 * ⚠️ **There is one pending change at most**: the row's key is the admin's id, and a new one replaces the old one, whose link
 * stops working.
 *
 * The four fields are stored and nothing else of `change`.
 */
export async function issueEmailChangeToken(
  db: Kysely<Database>,
  change: PendingEmailChange,
  random?: RandomBytes
): Promise<string> {
  const token = generateOneShotToken(random)
  const { newEmail, oldEmail, passwordChangedAt, adminUpdatedAt } = change
  const row = {
    tokenDigest: sha256Hex(token),
    oldEmail,
    newEmail,
    passwordChangedAt,
    adminUpdatedAt,
    expiresAt: sql<Date>`now() + make_interval(secs => ${EMAIL_CHANGE_TTL_SECONDS})`
  }

  await db
    .insertInto('emailChange')
    .values(row)
    .onConflict((conflict) => conflict.column('idAdmin').doUpdateSet({ ...row, createdAt: sql<Date>`now()` }))
    .execute()

  return token
}

/**
 * The pending email change a token names, or `null` when the token is unknown, used, replaced or expired. ⚠️ **It does not
 * consume the token**, and it locks the row until the transaction ends: call it in the transaction that updates the `admin` row,
 * and call `deleteEmailChangeToken` once nothing is left to redo (ADR-009, ADR-031). The change applies to the `admin` row, locked,
 * only while `password_changed_at` is `passwordChangedAt` and either `email` and `updated_at` are `oldEmail` and `adminUpdatedAt`,
 * or `email` is already `newEmail`: the second opening of a link whose change committed and whose sessions did not all end.
 *
 * ⚠️ **Lock order: the pending change first, then the `admin` row.** A transaction that holds a lock on `admin` (a row or the
 * table) must not then read for update, write or delete `email_change`, or the two can deadlock.
 */
export async function readEmailChangeToken(trx: Transaction<Database>, token: string): Promise<PendingEmailChange | null> {
  const row = await trx
    .selectFrom('emailChange')
    .select(['newEmail', 'oldEmail', 'passwordChangedAt', 'adminUpdatedAt'])
    .where('tokenDigest', '=', sha256Hex(token))
    .where('expiresAt', '>', sql<Date>`now()`)
    .forUpdate()
    .executeTakeFirst()

  return row ?? null
}

/** Deletes the pending email change of a token. A newer one, which has another token, stays. */
export async function deleteEmailChangeToken(db: Kysely<Database>, token: string): Promise<void> {
  await db.deleteFrom('emailChange').where('tokenDigest', '=', sha256Hex(token)).execute()
}
