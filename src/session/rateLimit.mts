import { RateLimitError } from './errors.mjs'
import type { Keyspace } from './keyspace.mjs'

/** The three commands the limiter issues, and nothing else, on one key. */
export interface RateLimitStore {
  incr(key: string): Promise<number>
  ttl(key: string): Promise<number>
  expire(key: string, seconds: number): Promise<unknown>
}

/**
 * One fixed-window counter: `limit` hits per `windowSeconds`, counted per identity under `bucket`.
 *
 * ⚠️ **A bucket name is never a prefix of another.** `refresh:token` and `refresh:family`, never `refresh` beside
 * `refresh:family`: an admin counting `rl:refresh:` would otherwise count both.
 */
export interface RateLimitPolicy {
  readonly bucket: string
  readonly limit: number
  readonly windowSeconds: number
}

/**
 * The limits of the qPanel services. The numbers are tunables, decided here once so that a service never invents its own.
 *
 * - `loginIp`: failed and successful logins per client address. The address is the caller's to resolve (behind nginx, the
 *   forwarded address of a trusted proxy): never pass a socket address that is nginx's own.
 * - `loginEmail`: logins per address, already lower-cased and trimmed. ⚠️ Set high on purpose: anyone who knows the
 *   admin's email can spend it, so a low ceiling would let a stranger lock the only admin out. bcrypt at 14 rounds is what
 *   makes 50 guesses an hour hopeless.
 * - `refreshToken`: rotation attempts per presented token, before the session is read. The only limiter that meters a
 *   token that resolves to nothing (garbage, expired, tombstoned). A minute, not an hour: it is the one structure an
 *   attacker creates at will, one key per distinct token.
 * - `refreshFamily`: pairs one lineage may *mint* per hour. Mints, not requests: a request that mints nothing must not
 *   count, or an eight-tab wake-from-sleep burst spends the allowance in a second.
 * - `revealSecret`: `revealSecret` calls per admin per minute (docs/security.md: about 30).
 * - `setup`: first-run `setupAdmin` attempts per client address.
 * - `emailChange`: email-change requests per admin per hour: each one sends two mails.
 * - `passwordChange`: `changePassword` attempts per admin per hour, counted before the password is looked at, so a refused caller
 *   costs one Redis `INCR` and no bcrypt. A session that stole the admin's access token gets ten guesses at the current password
 *   an hour, not the fifty of a login.
 * - `emailConfirm`: `confirmEmailChange` attempts per client address per hour. The token is 256 bits, so the limit is not what
 *   keeps a guess from succeeding: it keeps an address from hashing and looking up tokens for ever. The bucket `email-confirm`
 *   is no prefix of `email-change`, nor the other way round.
 */
export const RATE_LIMITS = {
  loginIp: { bucket: 'login:ip', limit: 20, windowSeconds: 900 },
  loginEmail: { bucket: 'login:email', limit: 50, windowSeconds: 3600 },
  refreshToken: { bucket: 'refresh:token', limit: 20, windowSeconds: 60 },
  refreshFamily: { bucket: 'refresh:family', limit: 20, windowSeconds: 3600 },
  revealSecret: { bucket: 'reveal', limit: 30, windowSeconds: 60 },
  setup: { bucket: 'setup', limit: 10, windowSeconds: 3600 },
  emailChange: { bucket: 'email-change', limit: 5, windowSeconds: 3600 },
  passwordChange: { bucket: 'password-change', limit: 10, windowSeconds: 3600 },
  emailConfirm: { bucket: 'email-confirm', limit: 20, windowSeconds: 3600 }
} as const satisfies Record<string, RateLimitPolicy>

/**
 * Counts one hit and throws `RateLimitError` when the identity is over the policy's ceiling.
 *
 * **Fixed window, not sliding**: a window needs one integer, where a sliding one needs a sorted set and a trim per call.
 * The cost is the boundary burst (`2 × limit` across two windows), the right trade for limits that exist to make
 * automation expensive.
 *
 * ⚠️ **`INCR` first, then arm the window by hand.** `INCR` on a missing key creates it with no TTL. Arming on every call
 * would push the expiry forward and never let the key die under sustained traffic; arming only when the counter reads 1
 * leaves it immortal if the process dies between the two commands, which locks that identity out for good. Reading the
 * TTL covers both: it is skipped on the first call of a window and repairs a lost `EXPIRE` on any later one.
 *
 * ⚠️ **The identity is hashed into the key and the bucket is not.** The limiter only tests equality, so a digest costs one
 * `sha256` and a `KEYS` dump or the append-only file stops being a list of the addresses and emails that tried. Never pass
 * a password or a token as the identity.
 */
export async function assertUnderRateLimit(
  store: RateLimitStore,
  keys: Keyspace,
  policy: RateLimitPolicy,
  identity: string
): Promise<void> {
  const key = keys.rateLimit(policy.bucket, identity)
  const count = await store.incr(key)

  if (count === 1 || (await store.ttl(key)) < 0) await store.expire(key, policy.windowSeconds)

  if (count > policy.limit) throw new RateLimitError()
}
