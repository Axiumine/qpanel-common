import type { Keyspace } from './keyspace.mjs'
import type { SessionStore } from './sessionData.mjs'

/**
 * Whether the admin typed the password lately (Phase 21). `revealSecret` hands out a stored credential, and a session that someone else
 * holds (a browser left unlocked, a stolen access token) must not be enough for that: it also needs a password typed within the last
 * ten minutes. A login counts (the password was just typed), and so does the `confirmPassword` mutation of the resource service.
 *
 * The record is one hash per login (`Keyspace.passwordCheck(familyId)`, field `at`, epoch milliseconds) with a TTL of the window, so
 * nothing outlives its use, and a rotation keeps the family and so the record. It is not sealed: a Redis writer who could stamp it
 * could not write a session to reveal anything with (ADR-053), and a stamp only ever lets a live, sealed session ask again less often.
 */

/** The window, in seconds. The owner's default (2026-12-14); a longer window is a weaker control, a shorter one a prompt that nags. */
export const PASSWORD_CHECK_SECONDS = 600

/** Records that the password was typed now, for the login `familyId` names. Two commands on one key: the value, then the TTL. */
export async function stampPasswordCheck(
  store: Pick<SessionStore, 'hSet' | 'expire'>,
  keys: Keyspace,
  familyId: string,
  now: number
): Promise<void> {
  const key = keys.passwordCheck(familyId)

  await store.hSet(key, { at: String(now) })
  await store.expire(key, PASSWORD_CHECK_SECONDS)
}

/**
 * Whether the password was typed within `PASSWORD_CHECK_SECONDS` before `now`. ⚠️ **The value is checked as well as the TTL**: a stamp
 * whose `EXPIRE` was lost, a clock that went back, or a value that is not a plain integer all read as "not lately", never as "yes".
 */
export async function hasRecentPasswordCheck(
  store: Pick<SessionStore, 'hGet'>,
  keys: Keyspace,
  familyId: string,
  now: number
): Promise<boolean> {
  const at = await store.hGet(keys.passwordCheck(familyId), 'at')

  if (!/^\d+$/.test(String(at))) return false

  const age = now - Number(at)

  return age >= 0 && age <= PASSWORD_CHECK_SECONDS * 1000
}
