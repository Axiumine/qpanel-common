import { randomUUID } from 'node:crypto'

import { RefreshRaceRetryError, RefreshRefusedError } from './errors.mjs'
import type { Keyspace, SigningKeyspace } from './keyspace.mjs'
import {
  accessTokenTtlSeconds,
  GRACE_SECONDS,
  resolveSessionCapDays,
  sessionCapDeadline,
  sessionCapRemainingSeconds
} from './lifetime.mjs'
import { stampPasswordCheck } from './passwordCheck.mjs'
import { assertUnderRateLimit, RATE_LIMITS } from './rateLimit.mjs'
import { revokeSessionFamily } from './revoke.mjs'
import {
  indexSession,
  readSessionHash,
  type RefreshSessionData,
  type SessionClaims,
  type SessionStore,
  unindexSession
} from './sessionData.mjs'
import { ACCESS_TOKEN_PREFIX, REFRESH_TOKEN_PREFIX } from './tokenPrefixes.mjs'

export { ACCESS_TOKEN_PREFIX, REFRESH_TOKEN_PREFIX }

/**
 * The clock and the randomness of a session, injected by tests and by nothing else: production code passes none and gets
 * `Date.now`, `crypto.randomUUID` and a `crypto.randomInt` access lifetime. `Math.random` is banned in this package.
 */
export interface SessionEnv {
  now: () => number
  uuid: () => string
  accessTtlSeconds: () => number
}

const SYSTEM_ENV: SessionEnv = { now: Date.now, uuid: randomUUID, accessTtlSeconds: accessTokenTtlSeconds }

/** The two **bare** tokens a login or a rotation answers with: the access token goes in the response body, the refresh token in the cookie. */
export interface SessionTokens {
  accessToken: string
  refreshToken: string
}

export interface LoginInput {
  /** The admin's id: `admin.id`, as a string. */
  adminId: string
  /** What the access hash carries besides `adminId`. */
  claims: SessionClaims
  /** The `rememberMe` argument of the login. Only the boolean `true` buys the 30-day cap. */
  rememberMe: unknown
}

type Lineage = Pick<RefreshSessionData, 'familyId' | 'originalLogin' | 'sessionCapDays'>

/** The pair about to be written: the bare tokens, and the keys they live under. */
interface Pair extends SessionTokens {
  prefixedRefreshToken: string
  keyAccess: string
  keyRefresh: string
}

function mintPair(keys: Keyspace, uuid: () => string): Pair {
  const accessToken = uuid()
  const refreshToken = uuid()
  const prefixedRefreshToken = `${REFRESH_TOKEN_PREFIX}${refreshToken}`

  return {
    accessToken,
    refreshToken,
    prefixedRefreshToken,
    keyAccess: keys.session(`${ACCESS_TOKEN_PREFIX}${accessToken}`),
    keyRefresh: keys.session(prefixedRefreshToken)
  }
}

/**
 * Writes one access/refresh pair, files the refresh session under its account and its lineage, and gives every key its
 * TTL. Shared by login and rotation, so a session minted by either has exactly one shape.
 *
 * - **The access hash is `claims`, `adminId` and `familyId`**, in that order: a claim named `adminId` or `familyId` never
 *   wins. `familyId` is what lets a logout that holds only the access token end the whole login (`logoutAccessSession`);
 *   it is an opaque random uuid, not a credential.
 * - **The refresh hash is the lineage and `accessKey`**: everything else is re-read from the database on the next refresh,
 *   so a stale email cannot survive in it.
 * - **Both hashes are signed** (`keys.sessions`, S-01): a hash a Redis writer made is no session, and `readSessionHash` is the one
 *   door a session is read through.
 * - **Every TTL is derived from the cap**: the refresh key, the lineage set and the index field live exactly as long as the
 *   session, and an access token never outlives it either (`min(access lifetime, what is left)`), so "1 day" and "30 days"
 *   are hard limits and no key is left behind by an idle session.
 */
async function writePair(
  store: SessionStore,
  keys: SigningKeyspace,
  pair: Pair,
  adminId: string,
  claims: SessionClaims,
  lineage: Lineage,
  env: SessionEnv
): Promise<void> {
  const remaining = sessionCapRemainingSeconds(lineage.originalLogin, lineage.sessionCapDays, env.now())
  const refreshData: RefreshSessionData = { adminId, ...lineage, accessKey: pair.keyAccess }

  await Promise.all([
    store.hSet(pair.keyAccess, keys.sessions.seal(pair.keyAccess, { ...claims, adminId, familyId: lineage.familyId })),
    store.hSet(pair.keyRefresh, keys.sessions.seal(pair.keyRefresh, { ...refreshData }))
  ])
  await Promise.all([
    store.expire(pair.keyAccess, Math.min(env.accessTtlSeconds(), remaining)),
    store.expire(pair.keyRefresh, remaining)
  ])
  await indexSession(store, keys, pair.prefixedRefreshToken, { adminId, ...lineage }, env.now())

  // The set has to outlive every member it names, or a live session would have no record of its family.
  const keyFamily = keys.family(lineage.familyId)

  await store.sAdd(keyFamily, [pair.keyAccess, pair.keyRefresh])
  await store.expire(keyFamily, remaining)
}

/** A half-written pair must leave nothing behind: a session stored without its TTL would never expire. */
async function deletePair(store: Pick<SessionStore, 'del'>, pair: Pair): Promise<void> {
  await Promise.all([store.del(pair.keyAccess), store.del(pair.keyRefresh)])
}

/**
 * Mints a session for a successful login: a new lineage, an access token and a refresh token, both stored. The caller
 * has already checked the password (and the rate limits); this stores what it proved.
 *
 * - **`familyId` is a fresh `randomUUID()`, never derived from a token.** It is an opaque handle, not a credential, which
 *   is what lets a tombstone name it in the clear. Deriving it from a token would put the token back into a key name.
 * - **`originalLogin` is stamped once, here.** No rotation moves it.
 *
 * ⚠️ On a failure the pair is deleted before the error is rethrown: a session stored without its TTL never expires. The login also records
 * that the password was typed now (`stampPasswordCheck`): the first ten minutes of a session reveal without asking again.
 */
export async function createSession(
  store: SessionStore,
  keys: SigningKeyspace,
  input: LoginInput,
  env: Partial<SessionEnv> = {}
): Promise<SessionTokens> {
  const resolved: SessionEnv = { ...SYSTEM_ENV, ...env }
  const lineage: Lineage = {
    familyId: resolved.uuid(),
    originalLogin: String(resolved.now()),
    sessionCapDays: String(resolveSessionCapDays(input.rememberMe))
  }
  const pair = mintPair(keys, resolved.uuid)

  try {
    await writePair(store, keys, pair, input.adminId, input.claims, lineage, resolved)
    // A login is a password just typed: a reveal that asks for it again (`passwordCheck.mts`) does not ask again for ten minutes.
    await stampPasswordCheck(store, keys, lineage.familyId, resolved.now())
  } catch (error) {
    await deletePair(store, pair)

    throw error
  }

  return { accessToken: pair.accessToken, refreshToken: pair.refreshToken }
}

/** What a refresh token resolves to: the session, and the claims the next access token will carry. */
export interface ResolvedSession extends RefreshSessionData {
  /** `refresh:<uuid>`, as `verifySignedRefreshToken` returned it. */
  refreshToken: string
  /** Re-read from the database by the caller's `readClaims`, so a stale email or a since-changed account cannot survive. */
  claims: SessionClaims
}

export interface ResolveRefreshInput {
  /** The refresh token as `verifySignedRefreshToken` returns it: with the `refresh:` prefix, which is hashed into every key. */
  refreshToken: string
  /** Re-reads the account and answers what the access hash carries besides `adminId`. */
  readClaims: (adminId: string) => Promise<SessionClaims>
}

/**
 * Claims the right to rotate one refresh token, atomically. Two requests presenting the same live token can both reach
 * this point before either has consumed anything (the real consumption is ten Redis round trips away), and both would
 * mint an independent successor: an ordinary multi-tab refresh burst quietly doubling into two live sessions.
 *
 * ⚠️ **`INCR` is the whole compare-and-swap, and it needs no script**: the first of two concurrent callers to reach a
 * key nobody touched reads `1`, the second more. The claim key is not the session key: marking the real session here
 * would move the consumption a rotation earlier than `rotateSession` documents and break its rollback. ⚠️ **The window
 * is `GRACE_SECONDS`**, the one the post-consumption race uses, and the TTL is repaired when a process died between the
 * `INCR` and the `EXPIRE`: without it that one token would be unrotatable for ever.
 */
async function claimRefreshRotation(store: SessionStore, keys: Keyspace, prefixedRefreshToken: string): Promise<boolean> {
  const key = keys.refreshClaim(prefixedRefreshToken)
  const attempts = await store.incr(key)

  if (attempts === 1 || (await store.ttl(key)) < 0) await store.expire(key, GRACE_SECONDS)

  return attempts === 1
}

/**
 * Runs `work`, what a request does while it holds the claim on `prefixedRefreshToken`, and gives the claim back if it
 * throws: nothing consumed the token, so the next attempt has to reach the real answer (the same refusal, the lineage
 * meter's, a rotation) and not be told for `GRACE_SECONDS` to retry a rotation nobody is running. A client that retries
 * such a race a few times and then gives up would otherwise take a mere 429 for a lost session.
 *
 * ⚠️ **A failure to give it back is dropped**: the claim ends by its own TTL, and the caller needs the first error, not
 * this one. ⚠️ The claim carries no owner: a request that fails more than `GRACE_SECONDS` after it claimed can give back a
 * claim that is already somebody else's. That window lets in a second rotation, and `rotateSession` still lets only one of
 * the two consume the token.
 */
async function releasingClaimOnFailure<T>(
  store: Pick<SessionStore, 'del'>,
  keys: Keyspace,
  prefixedRefreshToken: string,
  work: () => Promise<T>
): Promise<T> {
  try {
    return await work()
  } catch (error) {
    await store.del(keys.refreshClaim(prefixedRefreshToken)).catch(() => undefined)

    throw error
  }
}

/**
 * Explains a refresh token that no live session backs. Runs only on a miss, so the resolving path pays nothing for it.
 *
 * - **No marker** (or one with no lineage): an ordinary expired or revoked session: `missing`.
 * - **Consumed within `GRACE_SECONDS`**: the loser of a multi-tab race. Told to retry, and **the family is not touched**:
 *   revoking here would log a legitimate user out of everything because two tabs loaded at the same moment.
 * - **Consumed before that**: a replay. The whole lineage dies, and the caller gets the same answer an expired session
 *   gets, so a replayer learns nothing from the response.
 *
 * ⚠️ **A marker with no `consumedAt` takes the replay exit, not the grace one**: `Number(undefined)` is `NaN` and every
 * comparison against `NaN` is false, so a malformed marker fails towards revoking.
 */
async function explainMissingSession(
  store: SessionStore,
  keys: Keyspace,
  prefixedRefreshToken: string,
  now: number
): Promise<RefreshRaceRetryError | RefreshRefusedError> {
  const { familyId, consumedAt, adminId } = { ...(await store.hGetAll(keys.tombstone(prefixedRefreshToken))) }

  if (familyId === undefined) return new RefreshRefusedError('missing')

  if (now - Number(consumedAt) <= GRACE_SECONDS * 1000) return new RefreshRaceRetryError()

  const revoked = (await revokeSessionFamily(store, keys, familyId)) > 0

  return new RefreshRefusedError('replayed', familyId, adminId, revoked)
}

/**
 * A stored non-negative integer written as a string. ⚠️ The anchors and the `+` are the guard: `originalLogin` and `sessionCapDays` are read
 * back with `Number()` and compared, `Number('')` is `0`, and every comparison against `NaN` is false, so a malformed field would make the
 * cap check answer "not expired" for ever. A missing field goes through the same regex via `String(undefined)`: one exit, no second branch.
 */
const isStoredInteger = (value: string | undefined): value is string => /^\d+$/.test(String(value))

/**
 * Turns a verified refresh token into the session a refresh endpoint rotates, or throws. There is no outcome in which it
 * answers without a live session behind the token. The order of the steps is the security content, and every one is
 * load-bearing:
 *
 * 1. **The attempt is metered first** (`refreshToken` bucket), before the session is read: the one limiter that meters a
 *    token resolving to nothing. The signature has already been checked by the caller, so a request with no valid cookie
 *    never gets here.
 * 2. **A miss consults the tombstone** (`explainMissingSession`): expired, lost race, or replay.
 * 3. **A hit is claimed** before anything else runs: the loser is told to retry (`RefreshRaceRetryError`) instead of reading
 *    the account and minting a second session for a token this request is about to rotate too. Whatever throws from here on
 *    gives the claim back (`releasingClaimOnFailure`).
 * 4. **A session without its lineage is refused (`malformed`), not defaulted**: inventing a `familyId` would file every
 *    such session into one family, where a single reuse event revokes unrelated sessions.
 * 5. **The absolute cap is checked before the account is read**, and it is measured from `originalLogin`. A session past it
 *    takes its whole family down with it: a session this old is the shape a quietly stolen refresh token has.
 *
 * Throws `RateLimitError`, `RefreshRaceRetryError` or `RefreshRefusedError`. A `RefreshRefusedError` that walked a lineage
 * carries its `familyId` and `adminId`, for the service's audit log, and `revoked`, which says whether the walk removed a
 * session: only then is there something to audit (a replay of the same token again finds nothing left).
 */
export async function resolveRefreshSession(
  store: SessionStore,
  keys: Keyspace,
  input: ResolveRefreshInput,
  env: Partial<SessionEnv> = {}
): Promise<ResolvedSession> {
  const { now } = { ...SYSTEM_ENV, ...env }
  const { refreshToken } = input

  await assertUnderRateLimit(store, keys, RATE_LIMITS.refreshToken, refreshToken)

  const hash = await readSessionHash(store, keys, refreshToken)

  if (Object.keys(hash).length === 0) throw await explainMissingSession(store, keys, refreshToken, now())

  if (!(await claimRefreshRotation(store, keys, refreshToken))) throw new RefreshRaceRetryError()

  return releasingClaimOnFailure(store, keys, refreshToken, async () => {
    const { adminId, familyId, originalLogin, sessionCapDays, accessKey } = hash

    if (!adminId || !familyId || !accessKey || !isStoredInteger(originalLogin) || !isStoredInteger(sessionCapDays)) {
      throw new RefreshRefusedError('malformed')
    }

    if (now() > sessionCapDeadline(originalLogin, sessionCapDays)) {
      const revoked = (await revokeSessionFamily(store, keys, familyId)) > 0

      throw new RefreshRefusedError('capReached', familyId, adminId, revoked)
    }

    return {
      adminId,
      familyId,
      originalLogin,
      sessionCapDays,
      accessKey,
      refreshToken,
      claims: await input.readClaims(adminId)
    }
  })
}

/**
 * Deletes the refresh key a rotation was made with, which is what consumes the token. `DEL` is atomic and says how many
 * keys it removed: `0` means something else ended the session first, and the rotation has no session to succeed.
 */
async function consumeRefreshKey(store: Pick<SessionStore, 'del'>, refreshKey: string): Promise<void> {
  if ((await store.del(refreshKey)) === 0) throw new RefreshRefusedError('missing')
}

export interface RotateSessionInput {
  /** What `resolveRefreshSession` answered. */
  session: ResolvedSession
  /** `access:<uuid>`: the access token the request arrived with, when it had one. A page reload has none, which is the ordinary case. */
  presentedAccessToken?: string
}

/**
 * Mints a new access/refresh pair for a resolved session and **deletes the refresh token the call was made with**. The
 * caller sets the refresh cookie from the answer (`setLoginCookies(ctx, refreshToken)`).
 *
 * - **It rotates, it does not re-issue.** Both old keys go: the refresh key, and the access token that pair carried, so a
 *   stolen pair is worthless the moment the legitimate client refreshes. The access half is found through the key the
 *   session records (`accessKey`) and not only through the header, which is what makes a headerless refresh (the ordinary
 *   page reload) rotate both halves.
 * - **The lineage is propagated, never re-minted**: `familyId` is what makes the chain revocable as one unit, and
 *   `originalLogin` is what makes the cap absolute.
 * - **The lineage is metered before anything is minted** (`refreshFamily` bucket, twenty pairs an hour), so a refused
 *   rotation leaves no state to unwind.
 * - **The old token is tombstoned before it is deleted, and the new pair is filed into the family first.** Both orders are
 *   load-bearing: a marker written after the delete can be lost to a process death, and a replay of such a token then
 *   looks like ordinary expiry.
 * - ⚠️ **The deletion of the old refresh key is the consumption, and its answer is checked.** A session can end between
 *   `resolveRefreshSession` and here (sign out everywhere, a password or email change, a logout, a family revocation). `DEL`
 *   then answers `0`: the new pair is deleted and the call throws `RefreshRefusedError('missing')`. A revocation that deletes
 *   the old key **after** this command did reads the account index and the family set again afterwards, and finds the new
 *   pair there, filed before. The tombstone is left as written, so the old token stays one whose later presentation revokes
 *   the lineage.
 *
 * ⚠️ **On a failure up to and including that deletion, both freshly written keys are deleted and the claim is given back
 * before the error is thrown**, so a half-written rotation leaves nothing behind and can be tried again. ⚠️ **After it,
 * nothing throws**: the predecessor really is gone and cannot be handed back, so the new pair is the only session the
 * caller has left and must reach it. A failure of the last write (the index row of the consumed token) is dropped: that
 * field has its own TTL, and a revocation tolerates a stale one.
 *
 * ⚠️ The rollback does not unwind the tombstone, the family entry or the index field, deliberately: they name keys the
 * rollback has just deleted, so they grant nothing, and each has its own TTL.
 *
 * Throws `RateLimitError` or `RefreshRefusedError`, and the store's own errors.
 */
export async function rotateSession(
  store: SessionStore,
  keys: SigningKeyspace,
  input: RotateSessionInput,
  env: Partial<SessionEnv> = {}
): Promise<SessionTokens> {
  const resolved: SessionEnv = { ...SYSTEM_ENV, ...env }
  const { session, presentedAccessToken } = input

  return releasingClaimOnFailure(store, keys, session.refreshToken, async () => {
    await assertUnderRateLimit(store, keys, RATE_LIMITS.refreshFamily, session.familyId)

    const pair = mintPair(keys, resolved.uuid)
    const lineage: Lineage = {
      familyId: session.familyId,
      originalLogin: session.originalLogin,
      sessionCapDays: session.sessionCapDays
    }

    try {
      await writePair(store, keys, pair, session.adminId, session.claims, lineage, resolved)

      const tombstone = keys.tombstone(session.refreshToken)

      await store.hSet(tombstone, { familyId: session.familyId, consumedAt: String(resolved.now()), adminId: session.adminId })
      await store.expire(tombstone, sessionCapRemainingSeconds(session.originalLogin, session.sessionCapDays, resolved.now()))

      // Two names can reach the access token this rotation supersedes, and only one is reliable: the header may be absent.
      // Both are used, as a set: one `del` per distinct key, never two commands for one key.
      const accessKeysToRetire = new Set<string>([session.accessKey])

      if (presentedAccessToken !== undefined) accessKeysToRetire.add(keys.session(presentedAccessToken))

      await Promise.all([...accessKeysToRetire].map((key) => store.del(key)))

      await consumeRefreshKey(store, keys.session(session.refreshToken))
    } catch (error) {
      await deletePair(store, pair)

      throw error
    }

    await unindexSession(store, keys, session.refreshToken, session.adminId).catch(() => undefined)

    return { accessToken: pair.accessToken, refreshToken: pair.refreshToken }
  })
}
