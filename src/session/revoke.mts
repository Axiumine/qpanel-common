import { hashSessionToken } from './digest.mjs'
import type { Keyspace } from './keyspace.mjs'
import { readAccessSession, retireAccessSession, type SessionStore } from './sessionData.mjs'

/**
 * Destroys every session key descended from one login. The set at `family:<familyId>` names **fully-qualified Redis
 * keys** (the digests `Keyspace.session` built, not the tokens), which is what lets this walk `del` its members directly.
 *
 * ⚠️ **One single-key `del` per member, never one `del` with N arguments.** The members hash to different slots, so a
 * multi-key delete works on one node and answers `CROSSSLOT` on a cluster.
 *
 * ⚠️ **The family key goes last**: it is the only record of what remains to delete. Removed first, a failure half-way
 * leaves a lineage nobody can finish revoking. A member that is already gone is a no-op, so a family whose sessions
 * expired by themselves revokes quietly. Answers how many members it named.
 */
export async function revokeSessionFamily(
  store: Pick<SessionStore, 'sMembers' | 'del'>,
  keys: Keyspace,
  familyId: string
): Promise<number> {
  const key = keys.family(familyId)
  const members = await store.sMembers(key)

  await Promise.all(members.map((member) => store.del(member)))
  await store.del(key)

  return members.length
}

/**
 * How many times `revokeAllSessions` and `revokeOtherSessions` re-read the index and revoke what appeared while they were
 * working. Each round is a full revoke of what the last one did not know, so a login has to land inside every round to
 * survive; unbounded would keep a request spinning against an account being logged into in a loop.
 */
export const REVOKE_INDEX_REREAD_ATTEMPTS = 3

/**
 * Ends every session an account holds, and answers how many the index named. An entry whose session already ended some other way
 * (a family revocation does not touch the index) still counts, until its own TTL removes it. The routine the platform revokes through:
 * a password reset, an email change and "sign out everywhere" are callers, and hand-written versions would be chances to get the
 * command shape subtly wrong in a way that fails open. A caller that must keep its own login (a password change made from a live
 * session) uses `revokeOtherSessions`, which is this routine with one family spared.
 *
 * ⚠️ **The index key goes last, after every session it names**, and only when nothing new appeared: a login landing
 * between the read and the delete would otherwise lose its index field while its session stayed live, an invisible
 * session that is the one outcome worse than not revoking at all. When the re-read finds newcomers, the routine `hDel`s
 * exactly the fields it revoked and goes round again. On exhaustion the key stays, holding what was not revoked: an
 * index naming a live session is recoverable, a deleted one is not. The count is what was actually revoked.
 *
 * ⚠️ **Both halves of every session go, the access half first**: only refresh sessions are indexed, and the name of the
 * access half is stored inside the refresh hash (`retireAccessSession`). A session whose access half cannot be retired
 * is still revoked.
 */
export async function revokeAllSessions(
  store: Pick<SessionStore, 'hKeys' | 'hGet' | 'del' | 'hDel'>,
  keys: Keyspace,
  adminId: string
): Promise<number> {
  return revokeIndexedSessions(store, keys, adminId, undefined)
}

/**
 * Ends every session an account holds **except the login family `keepFamilyId` names**, and answers how many it ended (the
 * kept ones are not counted). The routine behind "change my password, end my other sessions": the resource service holds the
 * caller's access token only, reads its `familyId` (`readAccessSession`) and passes it here, so the caller stays signed in
 * on this device and every other login of the account ends.
 *
 * It is `revokeAllSessions` with one difference per index field: before a session is revoked, one single-key `hGet` of its
 * refresh hash reads `familyId`, and a field whose family is `keepFamilyId` is **skipped: neither revoked nor `hDel`ed**.
 * Everything else, the access half first, the single-key commands, the bounded re-read for logins that landed meanwhile, is
 * shared with `revokeAllSessions`, so the two cannot drift apart.
 *
 * ⚠️ **The index key outlives the kept field**: the "index key last, only when nothing new appeared" rule of
 * `revokeAllSessions` holds only while nothing is kept. While a kept field remains the key is never deleted, and the routine
 * `hDel`s the fields it revoked instead, so the index names exactly the sessions that are still live. A kept session that
 * rotates during the revocation files its successor under the same family, which the next round recognises and skips.
 *
 * ⚠️ **It fails closed.** A field whose refresh hash is gone, or has no `familyId`, belongs to no family the caller could
 * name, so it is revoked. So is every session when `keepFamilyId` matches none (a caller whose access hash was minted by 0.1.0
 * has no `familyId` to pass, and uses `revokeAllSessions` instead of guessing one).
 */
export async function revokeOtherSessions(
  store: Pick<SessionStore, 'hKeys' | 'hGet' | 'del' | 'hDel'>,
  keys: Keyspace,
  adminId: string,
  keepFamilyId: string
): Promise<number> {
  return revokeIndexedSessions(store, keys, adminId, keepFamilyId)
}

/** The one loop behind `revokeAllSessions` (`keepFamilyId` undefined: nothing is spared) and `revokeOtherSessions`. */
async function revokeIndexedSessions(
  store: Pick<SessionStore, 'hKeys' | 'hGet' | 'del' | 'hDel'>,
  keys: Keyspace,
  adminId: string,
  keepFamilyId: string | undefined
): Promise<number> {
  const indexKey = keys.sessionIndex(adminId)
  const revoked = new Set<string>()
  const kept = new Set<string>()
  let pending = await store.hKeys(indexKey)

  for (let attempt = 0; attempt < REVOKE_INDEX_REREAD_ATTEMPTS && pending.length > 0; attempt++) {
    const batch = pending

    await Promise.all(
      batch.map(async (field) => {
        const key = keys.sessionFromIndexField(field)

        if (keepFamilyId !== undefined && (await store.hGet(key, 'familyId')) === keepFamilyId) {
          kept.add(field)

          return
        }

        await retireAccessSession(store, key)
        await store.del(key)
        revoked.add(field)
      })
    )

    pending = (await store.hKeys(indexKey)).filter((field) => !revoked.has(field) && !kept.has(field))

    if (pending.length === 0 && kept.size === 0) {
      await store.del(indexKey)

      return revoked.size
    }

    await Promise.all(batch.filter((field) => revoked.has(field)).map((field) => store.hDel(indexKey, field)))
  }

  return revoked.size
}

/**
 * Ends the session a refresh token names, and the access token that came with it. Answers `false` when no refresh session
 * was found (the session already ended: the caller answers "already done"), `true` otherwise.
 *
 * `presentedAccessToken` (`access:<uuid>`, optional: a client signing out after its access token expired has none) is
 * deleted whether or not the refresh session was found. The access half the refresh session names goes first, for the
 * crash-order reason `retireAccessSession` gives, and the index field last, for the one `unindexSession` gives.
 */
export async function logoutSession(
  store: Pick<SessionStore, 'hGet' | 'del' | 'hDel'>,
  keys: Keyspace,
  tokens: { prefixedRefreshToken: string; prefixedAccessToken?: string }
): Promise<boolean> {
  const refreshKey = keys.session(tokens.prefixedRefreshToken)
  const adminId = await store.hGet(refreshKey, 'adminId')

  await retireAccessSession(store, refreshKey)
  if (tokens.prefixedAccessToken !== undefined) await store.del(keys.session(tokens.prefixedAccessToken))
  await store.del(refreshKey)

  if (!adminId) return false

  await store.hDel(keys.sessionIndex(adminId), hashSessionToken(tokens.prefixedRefreshToken))

  return true
}

/**
 * Ends the whole login an access token belongs to, given the access token and nothing else: the logout of a client that
 * has no refresh cookie to present (it expired, was cleared, or never reached the service). Answers `false` when the token
 * names no session (the session already ended: the caller answers "already done"), `true` otherwise.
 *
 * What it ends is the **family** the access hash names (`familyId`, written by `createSession` and every rotation): the
 * access token, the refresh session of the same login, and every key a rotation filed under that family. Ending only the
 * access key, as `logoutSession` does without a refresh token, would leave the refresh session alive to its cap (1 or 30 days).
 *
 * The order is the security content:
 *
 * 1. **One `hGetAll` of the access hash**, the only read: it answers both "is there a session" and "which family".
 * 2. **`revokeSessionFamily` before the access key goes**, for the reason it gives: one single-key `del` per member, the
 *    family key last, so a failure half-way leaves the record that finishes the job. The access key is itself a member,
 *    so the family walk usually deletes it.
 * 3. **The access key is deleted last, whatever came before**: a no-op when the family walk already took it, and the one
 *    command that ends a hash with no `familyId`.
 *
 * ⚠️ **An access hash minted by 0.1.0 has no `familyId`**: it ends only itself and answers `true`. Such a hash expires within
 * 90 minutes and cannot be linked to its refresh session from here (the index holds digests of refresh tokens and no access
 * key). A hash with no `adminId` is no session: it answers `false`, and the access key is still deleted (harmless, idempotent).
 *
 * ⚠️ **A failure half-way throws the store's error**, with the family key still in place (it is the last of the family to go). A
 * retry with the same token finishes the job as long as the access hash survived; when the walk had already taken it, the
 * refresh session ends by its own TTL, or by `logoutSession` with the cookie. Nothing in an error names a token or a family.
 *
 * The account index is left alone, as `revokeSessionFamily` documents: its field carries its own TTL (the cap left), and
 * `revokeAllSessions` tolerates a stale one.
 */
export async function logoutAccessSession(
  store: Pick<SessionStore, 'hGetAll' | 'sMembers' | 'del'>,
  keys: Keyspace,
  prefixedAccessToken: string
): Promise<boolean> {
  const session = await readAccessSession(store, keys, prefixedAccessToken)

  if (session?.familyId) await revokeSessionFamily(store, keys, session.familyId)

  await store.del(keys.session(prefixedAccessToken))

  return session !== undefined
}
