import { randomBytes } from 'node:crypto'

import { constantTimeEquals, sha256Hex } from './digest.mjs'
import type { Keyspace } from './keyspace.mjs'

/**
 * How long the first-run setup token lives: a week. The service mints one at boot while the `admin` table is empty and
 * prints it once; a restart mints (and stores) a new one. Every Redis key here has a TTL, so "until setup" is a week
 * rather than for ever, and an unclaimed instance does not keep a credential in Redis indefinitely.
 */
export const SETUP_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60

/** The bytes of randomness in a one-shot token: 256 bits, so a fast hash is enough to store it. */
export const ONE_SHOT_TOKEN_BYTES = 32

/** Source of random bytes. `node:crypto`'s by default; injected by tests and by nothing else. */
export type RandomBytes = (size: number) => Buffer

/** The commands the setup token is stored with, and nothing else, on one key. */
export interface OneShotStore {
  set(key: string, value: string, options: { expiration: { type: 'EX'; value: number } }): Promise<unknown>
  get(key: string): Promise<string | null | undefined>
  del(key: string): Promise<unknown>
}

/**
 * A new one-shot token: 32 random bytes as base64url, which is URL- and log-safe and carries no padding. The raw token goes to
 * the person (the console for the setup token, a link in a mail for an email change, which `db/emailChange` keeps) and nowhere
 * else.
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
