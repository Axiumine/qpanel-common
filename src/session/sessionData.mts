import { hashSessionToken } from './digest.mjs'
import type { Keyspace } from './keyspace.mjs'
import { SESSION_INDEX_TTL_SECONDS, sessionCapRemainingSeconds } from './lifetime.mjs'
import { ACCESS_TOKEN_PREFIX } from './tokenPrefixes.mjs'

/**
 * The Redis commands the session keyspace is touched with, and nothing else, every one of them on a single key. A
 * parameter rather than an import: `redis` is a dependency of the services (they pass `@axiumine/koa-utils`'
 * `redisClient`, a cluster client), not of this library, and a structural type lets a unit test pass a stub.
 *
 * ⚠️ **`hExpire` is why the Redis floor is 7.4**: hash-field TTLs exist in no earlier release. The floor is 8.10.3 here
 * (`qpanel-db-setup/docs/redis.md`), so nothing probes for it.
 */
export interface SessionStore {
  hSet(key: string, value: Record<string, string>): Promise<unknown>
  hGetAll(key: string): Promise<Record<string, string>>
  hGet(key: string, field: string): Promise<string | null | undefined>
  hKeys(key: string): Promise<string[]>
  hDel(key: string, field: string): Promise<unknown>
  hExpire(key: string, fields: string, seconds: number): Promise<unknown>
  sAdd(key: string, members: string[]): Promise<unknown>
  sMembers(key: string): Promise<string[]>
  del(key: string): Promise<unknown>
  expire(key: string, seconds: number): Promise<unknown>
  ttl(key: string): Promise<number>
  incr(key: string): Promise<number>
}

/**
 * What a service stores in the access hash besides `adminId`: whatever its resolvers need per request without a database
 * read (the email, today). Every value is a string, because every Redis hash value is.
 */
export type SessionClaims = Readonly<Record<string, string>>

/**
 * What the resource and logout services read from the access hash: the claims, and `adminId` always. `familyId` (the login
 * the session descends from, an opaque uuid and not a credential) is there for every hash written by 0.2.0 or later; an
 * access hash minted by 0.1.0 lacks it, and such a hash expires within 90 minutes.
 */
export type AccessSession = Record<string, string> & { adminId: string; familyId?: string }

/**
 * What the refresh hash holds. ⚠️ **Every field is a string, and every lineage field is required**: a refresh hash
 * without `familyId` would file unrelated sessions into one revocable set, so `resolveRefreshSession` refuses it
 * (`malformed`) instead of defaulting.
 */
export interface RefreshSessionData {
  adminId: string
  /** A fresh `randomUUID()` per login, carried unchanged through every rotation. The handle a whole lineage is revoked by. Not a credential. */
  familyId: string
  /** When the login happened, epoch milliseconds. No rotation ever moves it: that is what makes the cap absolute. */
  originalLogin: string
  /** The cap in days, resolved from `rememberMe` at login and frozen into the lineage. */
  sessionCapDays: string
  /** The Redis key (prefix and digest included) of the access session minted beside this one. A key, never a token. */
  accessKey: string
}

/**
 * Reads a session hash by the one shape a session has: the digest of the prefixed token. Answers `{}` for a miss, and an
 * ordinary object either way (the client's reply has no prototype; the spread also turns a nullish reply into `{}`).
 *
 * ⚠️ **A hash that is not signed for this key, with these fields, is a miss** (`SessionVerifier.open`, S-01): one a Redis writer made,
 * one that was changed, one copied from another key, one written before the signature existed. The signature is not in the answer.
 */
export async function readSessionHash(
  store: Pick<SessionStore, 'hGetAll'>,
  keys: Keyspace,
  prefixedToken: string
): Promise<Record<string, string>> {
  const key = keys.session(prefixedToken)

  return keys.sessions.open(key, { ...(await store.hGetAll(key)) })
}

/**
 * The access session behind `Authorization: Bearer access:<uuid>`, or `undefined` when there is none. A hash without an
 * `adminId` is none: nothing this package wrote lacks one, so a hash that does is not a session.
 *
 * ⚠️ **A token that is not an `access:` token is none, and nothing is read for it.** A refresh hash holds an `adminId` too:
 * without this guard a refresh token sent as a bearer would be read as an access session.
 */
export async function readAccessSession(
  store: Pick<SessionStore, 'hGetAll'>,
  keys: Keyspace,
  prefixedAccessToken: string
): Promise<AccessSession | undefined> {
  if (!prefixedAccessToken.startsWith(ACCESS_TOKEN_PREFIX)) return undefined

  const hash = await readSessionHash(store, keys, prefixedAccessToken)

  return hash['adminId'] ? (hash as AccessSession) : undefined
}

/**
 * Ends the access token that a refresh session minted beside itself, given the refresh session's **key**. A revocation
 * reaches a session through the index, which holds the digest of a refresh token and no token at all, so only the
 * `accessKey` the refresh hash records can name the access half.
 *
 * ⚠️ **Before the refresh session is deleted, never after**: the field lives inside the hash that is about to go. The
 * window the right order leaves is the harmless half of the pair (an access session gone, its refresh session still
 * listed and revoked again by the next call); the other order orphans a live access token in no index and no family.
 *
 * ⚠️ **A falsy value is "nothing to retire", and both falsy cases are real**: a refresh hash that expired between the
 * index read and this call answers `null`. Neither may become a `del` of the bare prefix.
 */
export async function retireAccessSession(store: Pick<SessionStore, 'hGet' | 'del'>, refreshSessionKey: string): Promise<void> {
  const accessKey = await store.hGet(refreshSessionKey, 'accessKey')

  if (!accessKey) return

  await store.del(accessKey)
}

/** What `indexSession` needs of a lineage. */
export type IndexedLineage = Pick<RefreshSessionData, 'adminId' | 'originalLogin' | 'sessionCapDays'>

/**
 * Files a refresh session under its account, so the account can end all its sessions without scanning the keyspace
 * (`SCAN` is O(keyspace) and wrong on a cluster, and the ACL of the qPanel users refuses it). One hash per account is one
 * key, one round trip, one slot. Only the refresh session is indexed: the access token is a derived credential that
 * expires in minutes, reached through `accessKey`.
 *
 * ⚠️ **The token goes in prefixed**, exactly as `Keyspace.session` takes it. The field is the digest of the session key
 * body, which is what lets a revocation rebuild the key to delete with no token in hand.
 *
 * ⚠️ **The `expire` is reissued on every write**: set once, it would take the whole index down thirty days after its
 * first login, however recently it logged in since. **The field carries the session's absolute cap as its own TTL**, so a
 * session that simply expires (it passes through neither rotation nor logout) leaves the index by itself. Rotation does
 * not extend it: the successor is written with the remainder its predecessor carried.
 */
export async function indexSession(
  store: Pick<SessionStore, 'hSet' | 'expire' | 'hExpire'>,
  keys: Keyspace,
  prefixedRefreshToken: string,
  lineage: IndexedLineage,
  now: number
): Promise<void> {
  const key = keys.sessionIndex(lineage.adminId)
  const field = hashSessionToken(prefixedRefreshToken)

  await store.hSet(key, { [field]: lineage.originalLogin })
  await store.expire(key, SESSION_INDEX_TTL_SECONDS)
  await store.hExpire(key, field, sessionCapRemainingSeconds(lineage.originalLogin, lineage.sessionCapDays, now))
}

/**
 * Removes one session from its account's index. ⚠️ **After the session key is gone, never before**: the other order
 * leaves a live session listed nowhere for the width of the gap, invisible to the one revocation that has to see it.
 * ⚠️ **The token goes in prefixed**, as in `indexSession`; anything else silently deletes nothing.
 */
export async function unindexSession(
  store: Pick<SessionStore, 'hDel'>,
  keys: Keyspace,
  prefixedRefreshToken: string,
  adminId: string
): Promise<void> {
  await store.hDel(keys.sessionIndex(adminId), hashSessionToken(prefixedRefreshToken))
}
