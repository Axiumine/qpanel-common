import { randomBytes } from 'node:crypto'

import { constantTimeEquals, sha256Hex } from './digest.mjs'
import type { Keyspace } from './keyspace.mjs'

/**
 * How long the first-run setup token lives: a week. The service mints one at boot while the `admin` table is empty and
 * prints it once; a restart mints (and stores) a new one. Every Redis key here has a TTL, so "until setup" is a week
 * rather than for ever, and an unclaimed instance does not keep a credential in Redis indefinitely.
 */
export const SETUP_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60

/** How long a pending email change lives: 24 hours (ADR-009). */
export const EMAIL_CHANGE_TTL_SECONDS = 24 * 60 * 60

/** The bytes of randomness in a one-shot token: 256 bits, so a fast hash is enough to store it. */
export const ONE_SHOT_TOKEN_BYTES = 32

/** Source of random bytes. `node:crypto`'s by default; injected by tests and by nothing else. */
export type RandomBytes = (size: number) => Buffer

/** The commands one-shot tokens are stored with, and nothing else, on one key. */
export interface OneShotStore {
  set(key: string, value: string, options: { expiration: { type: 'EX'; value: number } }): Promise<unknown>
  get(key: string): Promise<string | null | undefined>
  del(key: string): Promise<unknown>
}

/**
 * A new token: 32 random bytes as base64url, which is URL- and log-safe and carries no padding. The raw token goes to the
 * person (the console for the setup token, a link in a mail for an email change) and nowhere else.
 */
export function generateOneShotToken(random: RandomBytes = randomBytes): string {
  return random(ONE_SHOT_TOKEN_BYTES).toString('base64url')
}

/**
 * Mints the first-run setup token, stores its SHA-256 at `<prefix>setup-token` and answers the raw token, to be printed
 * once to the service's own log (ADR-008). The store holds only the digest: a read of Redis cannot claim the instance.
 * A second call replaces the first: only the latest token works.
 */
export async function issueSetupToken(store: Pick<OneShotStore, 'set'>, keys: Keyspace, random?: RandomBytes): Promise<string> {
  const token = generateOneShotToken(random)

  await store.set(keys.setupToken(), sha256Hex(token), { expiration: { type: 'EX', value: SETUP_TOKEN_TTL_SECONDS } })

  return token
}

/**
 * Whether `token` is the setup token. ⚠️ **It does not consume it**: `setupAdmin` inserts the `admin` row in a transaction
 * first (a second insert fails on the singleton constraint) and calls `deleteSetupToken` after it commits, so a failed
 * insert does not burn the token. The comparison is constant-time, and an absent token never matches.
 */
export async function checkSetupToken(store: Pick<OneShotStore, 'get'>, keys: Keyspace, token: string): Promise<boolean> {
  const stored = await store.get(keys.setupToken())

  return typeof stored === 'string' && constantTimeEquals(stored, sha256Hex(token))
}

/** Deletes the setup token. Called once the admin row exists. */
export async function deleteSetupToken(store: Pick<OneShotStore, 'del'>, keys: Keyspace): Promise<void> {
  await store.del(keys.setupToken())
}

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
 * Mints an email-change token, stores `change` as JSON at `<prefix>email-change:<sha256(token)>` for 24 hours and answers
 * the raw token, for the link mailed to the new address (ADR-009). ⚠️ **The key is the digest**: a read of the keyspace
 * yields nothing that confirms a change. Several tokens can be pending at once; each lives and dies on its own.
 *
 * The four fields are stored and nothing else of `change`. An invalid `passwordChangedAt` or `adminUpdatedAt` throws `RangeError`
 * and stores nothing.
 */
export async function issueEmailChangeToken(
  store: Pick<OneShotStore, 'set'>,
  keys: Keyspace,
  change: PendingEmailChange,
  random?: RandomBytes
): Promise<string> {
  const token = generateOneShotToken(random)
  const { newEmail, oldEmail, passwordChangedAt, adminUpdatedAt } = change
  const value = JSON.stringify({
    newEmail,
    oldEmail,
    passwordChangedAt: passwordChangedAt.toISOString(),
    adminUpdatedAt: adminUpdatedAt.toISOString()
  })

  await store.set(keys.emailChange(token), value, { expiration: { type: 'EX', value: EMAIL_CHANGE_TTL_SECONDS } })

  return token
}

/** The stored text as a pending change, or `null` for anything else: the bare address that 0.4.0 stored among it. */
function parseEmailChange(text: string): PendingEmailChange | null {
  try {
    const { newEmail, oldEmail, passwordChangedAt, adminUpdatedAt } = JSON.parse(text) as Record<string, unknown>

    if (
      typeof newEmail !== 'string' ||
      typeof oldEmail !== 'string' ||
      typeof passwordChangedAt !== 'string' ||
      typeof adminUpdatedAt !== 'string'
    ) {
      return null
    }

    const changedAt = new Date(passwordChangedAt)
    const updatedAt = new Date(adminUpdatedAt)

    return Number.isNaN(changedAt.getTime()) || Number.isNaN(updatedAt.getTime())
      ? null
      : { newEmail, oldEmail, passwordChangedAt: changedAt, adminUpdatedAt: updatedAt }
  } catch {
    return null
  }
}

/**
 * The pending email change a token names, or `null` when the token is unknown, used or expired, or what is stored is not a
 * pending change. ⚠️ **It does not consume the token** (ADR-009: look it up, update the row, then delete the key): a
 * failed update does not burn it. The caller compares `oldEmail`, `passwordChangedAt` and `adminUpdatedAt` with the `admin` row it
 * holds locked, and calls `deleteEmailChangeToken` once the row is updated. A value stored by an earlier release, which has no
 * `adminUpdatedAt`, reads as `null`: that link was good for 24 hours and is not worth a lookup of its own.
 */
export async function readEmailChangeToken(
  store: Pick<OneShotStore, 'get'>,
  keys: Keyspace,
  token: string
): Promise<PendingEmailChange | null> {
  // A miss is `null`, which reads as no pending change like every other text that is not one.
  return parseEmailChange(String(await store.get(keys.emailChange(token))))
}

/** Deletes a pending email change. Called once the `admin` row carries the new address. */
export async function deleteEmailChangeToken(store: Pick<OneShotStore, 'del'>, keys: Keyspace, token: string): Promise<void> {
  await store.del(keys.emailChange(token))
}
