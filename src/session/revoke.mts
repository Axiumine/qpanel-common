import { hashSessionToken } from './digest.mjs'
import type { Keyspace } from './keyspace.mjs'
import { retireAccessSession, type SessionStore } from './sessionData.mjs'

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
 * How many times `revokeAllSessions` re-reads the index and revokes what appeared while it was working. Each round is a
 * full revoke of what the last one did not know, so a login has to land inside every round to survive; unbounded would
 * keep a request spinning against an account being logged into in a loop.
 */
export const REVOKE_INDEX_REREAD_ATTEMPTS = 3

/**
 * Ends every session an account holds, and answers how many the index named. An entry whose session already ended some other way
 * (a family revocation does not touch the index) still counts, until its own TTL removes it. The one routine the platform revokes through:
 * a password change, an email change and "sign out everywhere" are three callers, and three hand-written versions would be
 * three chances to get the command shape subtly wrong in a way that fails open.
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
  const indexKey = keys.sessionIndex(adminId)
  const revoked = new Set<string>()
  let pending = await store.hKeys(indexKey)

  for (let attempt = 0; attempt < REVOKE_INDEX_REREAD_ATTEMPTS && pending.length > 0; attempt++) {
    const batch = pending

    await Promise.all(
      batch.map(async (field) => {
        const key = keys.sessionFromIndexField(field)

        await retireAccessSession(store, key)
        await store.del(key)
      })
    )
    batch.forEach((field) => revoked.add(field))

    pending = (await store.hKeys(indexKey)).filter((field) => !revoked.has(field))

    if (pending.length === 0) {
      await store.del(indexKey)

      return revoked.size
    }

    await Promise.all(batch.map((field) => store.hDel(indexKey, field)))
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
