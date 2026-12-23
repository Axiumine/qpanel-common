import { RateLimitError } from './errors.mjs'
import type { Keyspace } from './keyspace.mjs'

/** The three commands the limiter issues, and nothing else, on one key. */
export interface RateLimitStore {
  incr(key: string): Promise<number>
  ttl(key: string): Promise<number>
  expire(key: string, seconds: number): Promise<unknown>
}

/** What the read-only check issues: one `GET` on the counter's key. */
export interface RateLimitReader {
  get(key: string): Promise<string | null | undefined>
}

/** What clearing a counter issues: one `DEL` on its key. */
export interface RateLimitClearer {
  del(key: string): Promise<unknown>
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
 * - `loginIp`: every login attempt, failed or not, per client network (`networkIdentity`: an IPv4 address, or the 64-bit prefix of an IPv6
 *   one), counted before the password is looked at: it is what caps the bcrypt work one host can ask for. The address is the
 *   caller's to resolve (behind nginx, the forwarded address of a trusted proxy): never pass a socket address that is nginx's own.
 * - `loginFailure`: **failed** logins per email and client network together (`pairIdentity`). ⚠️ Keyed on the pair on purpose:
 *   a counter of the email alone would let anyone who knows the admin's address spend it, and lock the only admin out from
 *   every host. Here a host can only lock out its own network. Read before the password is looked at (`assertBelowRateLimit`),
 *   counted after it failed (`recordRateLimitHit`).
 * - `loginGlobal`: **failed** logins per email, from every network together. A slow ceiling that a typing admin never reaches, so
 *   it is not a lever: guessing from many networks at once is capped at 300 an hour in all, which bcrypt at 14 rounds makes
 *   hopeless. Keyed on the email, so that spraying made-up addresses never spends the admin's allowance.
 * - `loginEmail`: **deprecated, removed in the next release.** Every attempt per email, for every caller together: one host that
 *   knew the admin's email could keep the login refused for everyone. Replaced by `loginFailure` and `loginGlobal`.
 * - `refreshToken`: rotation attempts per presented token, before the session is read. The only limiter that meters a
 *   token that resolves to nothing (garbage, expired, tombstoned). A minute, not an hour: it is the one structure an
 *   attacker creates at will, one key per distinct token.
 * - `refreshFamily`: pairs one lineage may *mint* per hour. Mints, not requests: a request that mints nothing must not
 *   count, or an eight-tab wake-from-sleep burst spends the allowance in a second.
 * - `revealSecret`: `revealSecret` calls per admin per minute (docs/security.md: about 30).
 * - `setup`: first-run `setupAdmin` attempts per client address.
 * - `setupStatus`: `setupStatus` queries per client network per minute. It needs no session and runs one query on a pool of a few
 *   connections: a loop of them from one host would hold the pool the login needs. The SPA asks once when it loads.
 * - `emailChange`: email-change requests per admin per hour: each one sends two mails.
 * - `passwordChange`: `changePassword` attempts per admin per hour, counted before the password is looked at, so a refused caller
 *   costs one Redis `INCR` and no bcrypt. A session that stole the admin's access token gets ten guesses at the current password
 *   an hour, not the fifty of a login.
 * - `emailConfirm`: `confirmEmailChange` attempts per client address per hour. The token is 256 bits, so the limit is not what
 *   keeps a guess from succeeding: it keeps an address from hashing and looking up tokens for ever. The bucket `email-confirm`
 *   is no prefix of `email-change`, nor the other way round.
 * - `sshKnock`: port knocks the panel sends, per admin per minute: each one puts packets on the network towards a stored host.
 * - `geoSearch`: place searches sent to OpenStreetMap's geocoder, for everyone together: its usage policy allows one a second.
 */
export const RATE_LIMITS = {
  loginIp: { bucket: 'login:ip', limit: 20, windowSeconds: 900 },
  loginEmail: { bucket: 'login:email', limit: 50, windowSeconds: 3600 },
  loginFailure: { bucket: 'login:failure', limit: 10, windowSeconds: 3600 },
  loginGlobal: { bucket: 'login:global', limit: 300, windowSeconds: 3600 },
  refreshToken: { bucket: 'refresh:token', limit: 20, windowSeconds: 60 },
  refreshFamily: { bucket: 'refresh:family', limit: 20, windowSeconds: 3600 },
  revealSecret: { bucket: 'reveal', limit: 30, windowSeconds: 60 },
  setup: { bucket: 'setup', limit: 10, windowSeconds: 3600 },
  setupStatus: { bucket: 'setup-status', limit: 60, windowSeconds: 60 },
  emailChange: { bucket: 'email-change', limit: 5, windowSeconds: 3600 },
  passwordChange: { bucket: 'password-change', limit: 10, windowSeconds: 3600 },
  passwordConfirm: { bucket: 'password-confirm', limit: 10, windowSeconds: 3600 },
  emailConfirm: { bucket: 'email-confirm', limit: 20, windowSeconds: 3600 },
  sshKnock: { bucket: 'ssh-knock', limit: 10, windowSeconds: 60 },
  geoSearch: { bucket: 'geo-search', limit: 1, windowSeconds: 1 }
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
  if ((await countHit(store, keys, policy, identity)) > policy.limit) throw new RateLimitError()
}

/** One `INCR` and, when the window is not armed, its `EXPIRE`: the counting half of `assertUnderRateLimit`. Answers the new count. */
async function countHit(store: RateLimitStore, keys: Keyspace, policy: RateLimitPolicy, identity: string): Promise<number> {
  const key = keys.rateLimit(policy.bucket, identity)
  const count = await store.incr(key)

  if (count === 1 || (await store.ttl(key)) < 0) await store.expire(key, policy.windowSeconds)

  return count
}

/**
 * Counts one hit and refuses nothing: the second half of a limit that counts **failures**. A service reads the counter first
 * (`assertBelowRateLimit`), does its work, and records a hit only when the work failed. The window is armed as in
 * `assertUnderRateLimit`, so the same two things hold: a window never moves once armed, and a lost `EXPIRE` is repaired.
 */
export async function recordRateLimitHit(
  store: RateLimitStore,
  keys: Keyspace,
  policy: RateLimitPolicy,
  identity: string
): Promise<void> {
  await countHit(store, keys, policy, identity)
}

/**
 * Throws `RateLimitError` when the counter of `identity` has already reached the policy's ceiling, and counts nothing: one
 * `GET`. With `recordRateLimitHit`, a policy of `limit` allows `limit` recorded hits a window and refuses from then on.
 *
 * ⚠️ **Read, work, record is not atomic**: requests that arrive together all read the same count. That is the price of
 * counting only what failed; the work a burst can cause is capped by a limit that counts every attempt (`loginIp`).
 */
export async function assertBelowRateLimit(
  store: RateLimitReader,
  keys: Keyspace,
  policy: RateLimitPolicy,
  identity: string
): Promise<void> {
  const recorded = Number(await store.get(keys.rateLimit(policy.bucket, identity)))

  if (recorded >= policy.limit) throw new RateLimitError()
}

/** Forgets what was counted for `identity`: one `DEL`. A successful login clears the failures of its own email and network. */
export async function clearRateLimit(
  store: RateLimitClearer,
  keys: Keyspace,
  policy: RateLimitPolicy,
  identity: string
): Promise<void> {
  await store.del(keys.rateLimit(policy.bucket, identity))
}

/**
 * One identity out of two values that must both match: `JSON.stringify` of the pair, which no two pairs share (the identity is
 * hashed into the key, never stored or shown). `loginFailure` counts per `pairIdentity(email, networkIdentity(address))`.
 */
export function pairIdentity(first: string, second: string): string {
  return JSON.stringify([first, second])
}

/**
 * The eight 16-bit groups of an IPv6 address, or `null` when `address` is not one. The URL parser does the reading (it accepts
 * every spelling: `::`, leading zeros, a dotted IPv4 tail) and writes it back with at most one `::` and no dotted tail, which
 * is what makes the split below enough. A zone id (`%eth0`) is dropped first.
 */
function ipv6Hextets(address: string): number[] | null {
  const host = URL.parse(`http://[${address.replace(/%.*/, '')}]`)?.hostname

  if (host === undefined) return null

  // Either side of the `::`, when there is one, and the whole address as the first side when there is none: the groups written,
  // and as many zeros between them as make eight (none for an address with all eight written).
  const halves = host.slice(1, -1).split('::')
  const groups = (half: readonly string[]): string[] =>
    half
      .join()
      .split(':')
      .filter((group) => group !== '')
  const front = groups(halves.slice(0, 1))
  const back = groups(halves.slice(1))
  const zeros = Array.from({ length: 8 - front.length - back.length }, () => '0')

  return [...front, ...zeros, ...back].map((group) => parseInt(group, 16))
}

/**
 * What a limit counts a client by. An IPv4 address stands for itself. An IPv6 address stands for its first 64 bits, written
 * `2001:db8:0:1::/64`: a host or a household is handed a whole /64, so an identity per full address would give it as many
 * counters as it likes, and no limit would hold. An IPv4-mapped IPv6 address is the IPv4 address it wraps (a dual-stack socket
 * reports an IPv4 client that way), and anything else (`unknown`, a name) comes back as it was given.
 */
export function networkIdentity(address: string): string {
  const hextets = ipv6Hextets(address)

  if (hextets === null) return address

  if (hextets.slice(0, 6).join() === '0,0,0,0,0,65535') {
    return hextets
      .slice(6)
      .flatMap((hextet) => [hextet >> 8, hextet & 0xff])
      .join('.')
  }

  return `${hextets
    .slice(0, 4)
    .map((hextet) => hextet.toString(16))
    .join(':')}::/64`
}
