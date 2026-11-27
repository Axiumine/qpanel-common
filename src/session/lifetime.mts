import { randomInt } from 'node:crypto'

/**
 * How long a session may live, and how wide the concurrent-refresh race is. Decided with the blueprint (ADR-006) and
 * read by code that branches on them, so each one is killable by mutation without a suppression.
 */

/** The absolute age cap, in days, of a session whose login left "remember me" unchecked: a shared-device login dies overnight. */
export const SESSION_CAP_DAYS_DEFAULT = 1

/** The absolute age cap, in days, of a session whose login ticked "remember me". */
export const SESSION_CAP_DAYS_REMEMBERED = 30

/**
 * How long after a refresh token is consumed a second presentation of it is a lost race rather than theft, in seconds.
 * The race is one request round trip wide (every tab shares one cookie jar), so ten covers it several times over.
 *
 * ⚠️ **Too narrow logs the legitimate user out of everything; too wide tells a replayer to retry instead of tripping the
 * revocation** (it gains no tokens either way: the grace branch mints nothing). Raising it needs a written reason.
 */
export const GRACE_SECONDS = 10

/** The shortest and the longest an access token lives, in seconds: 30 and 90 minutes. */
export const ACCESS_TOKEN_MIN_SECONDS = 30 * 60
export const ACCESS_TOKEN_MAX_SECONDS = 90 * 60

/** One day in milliseconds: the unit `sessionCapDays` is counted in, converted where the cap is compared. */
export const MILLISECONDS_PER_DAY = 24 * 60 * 60 * 1000

/**
 * How long a session index lives: the **longer** of the two caps, in seconds. Never the cap of the session being
 * written: one unremembered login after a remembered one would otherwise pull the whole key's TTL down to a day and
 * orphan the thirty-day session, live and listed nowhere.
 */
export const SESSION_INDEX_TTL_SECONDS = (SESSION_CAP_DAYS_REMEMBERED * MILLISECONDS_PER_DAY) / 1000

/** A source of integers in `[min, max)`. `node:crypto`'s `randomInt` by default; injected by tests and by nothing else. */
export type RandomInt = (min: number, max: number) => number

/** The life of one access token: a whole number of seconds between 30 and 90 minutes, both included. */
export function accessTokenTtlSeconds(random: RandomInt = randomInt): number {
  return random(ACCESS_TOKEN_MIN_SECONDS, ACCESS_TOKEN_MAX_SECONDS + 1)
}

/**
 * The cap a login resolves from its `rememberMe` argument. ⚠️ Only the boolean `true` buys the long one: `'true'`, `1`,
 * `null` and an absent argument all take the short one, so a malformed argument fails towards the shorter session.
 */
export function resolveSessionCapDays(rememberMe: unknown): number {
  return rememberMe === true ? SESSION_CAP_DAYS_REMEMBERED : SESSION_CAP_DAYS_DEFAULT
}

/**
 * The instant a session stops being usable, in epoch milliseconds: the login it descends from plus its cap. Both
 * arguments are the strings Redis stores them as. ⚠️ `originalLogin`, never the current token's mint: a rotation carries
 * it forward untouched, which is what makes the cap absolute rather than a sliding window a refreshing client extends
 * for ever.
 */
export function sessionCapDeadline(originalLogin: string, sessionCapDays: string): number {
  return Number(originalLogin) + Number(sessionCapDays) * MILLISECONDS_PER_DAY
}

/**
 * How much of a session's cap is left, in whole seconds, rounded up and never below one. ⚠️ **Up, never down**: a TTL
 * half a second short ends a session that is still inside its cap, one half a second long keeps a key for a session
 * the next refresh refuses anyway. ⚠️ **Never zero or negative**: Redis reads a non-positive TTL as "delete now", which
 * is right for a session past its cap and the wrong shape to depend on.
 */
export function sessionCapRemainingSeconds(originalLogin: string, sessionCapDays: string, now: number): number {
  return Math.max(1, Math.ceil((sessionCapDeadline(originalLogin, sessionCapDays) - now) / 1000))
}
