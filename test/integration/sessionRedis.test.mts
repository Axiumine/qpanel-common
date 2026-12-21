import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { sha256Hex } from '../../src/session/digest.mts'
import { KeygripError, RateLimitError, RefreshRaceRetryError, RefreshRefusedError } from '../../src/session/errors.mts'
import {
  assertRedisNamespace,
  listKeygripHolders,
  readKek,
  readKeygrip,
  retireKeygrip,
  rewrapKeygrip,
  rotateKeygrip,
  seedKeygrip,
  undoKeygrip,
  unwrapKeygripKeys,
  watchKeygrip
} from '../../src/session/keygrip.mts'
import { createKeyspace, type SigningKeyspace } from '../../src/session/keyspace.mts'
import { createSession, resolveRefreshSession, rotateSession } from '../../src/session/lifecycle.mts'
import {
  checkSetupToken,
  deleteEmailChangeToken,
  deleteSetupToken,
  issueEmailChangeToken,
  issueSetupToken,
  readEmailChangeToken
} from '../../src/session/oneShotTokens.mts'
import { assertUnderRateLimit, RATE_LIMITS } from '../../src/session/rateLimit.mts'
import { logoutAccessSession, logoutSession, revokeAllSessions, revokeOtherSessions } from '../../src/session/revoke.mts'
import { readAccessSession } from '../../src/session/sessionData.mts'
import { openRedisTestRun, type RedisTestRun } from '../support/redis.mts'
import { OTHER_SIGNER, TEST_SIGNER } from '../support/sessionKeys.mts'

/**
 * The same helpers, against a real 3-master Redis Cluster as `qpanel_dev` under `qpanel_dev:test:<run>:`. What a unit
 * test cannot show and these do: that no command spans two slots (CROSSSLOT), that every key has a TTL, that hash-field
 * TTLs exist, and that two requests really cannot both claim one rotation.
 */
let run: RedisTestRun
const claims = (email: string) => ({ email })
const readFresh = () => Promise.resolve(claims('fresh@example.com'))

beforeAll(async () => {
  run = await openRedisTestRun()
})

afterAll(async () => {
  await run.close()
})

/** A keyspace of its own, so one test never sees another's keys. */
function freshKeys(): SigningKeyspace {
  return createKeyspace(run.fresh(), TEST_SIGNER)
}

// S-01 (ADR-053) against a real cluster: the session a Redis writer makes with `HSET` is refused, and so is the real one, copied.
describe('a session written to Redis by hand', () => {
  it('is no session, however well formed, and a real one copied under another token is none either', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('admin@example.com'), rememberMe: false })
    const realAccess = keys.session(`access:${login.accessToken}`)
    const copied = keys.session('access:copied-by-an-attacker')
    const forged = keys.session('access:forged-by-an-attacker')

    // What an attacker with the Redis password can do: read the real hash, and write whatever they like.
    await cluster.hSet(forged, { adminId: '7', email: 'admin@example.com', familyId: 'whatever' })
    await cluster.hSet(copied, await cluster.hGetAll(realAccess))
    await cluster.expire(forged, 60)
    await cluster.expire(copied, 60)

    expect(await readAccessSession(cluster, keys, 'access:forged-by-an-attacker')).toBeUndefined()
    expect(await readAccessSession(cluster, keys, 'access:copied-by-an-attacker')).toBeUndefined()
    expect(await readAccessSession(cluster, keys, `access:${login.accessToken}`)).toEqual({
      adminId: '7',
      email: 'admin@example.com',
      familyId: expect.any(String) as string
    })
    expect(
      await readAccessSession(cluster, createKeyspace(keys.prefix, OTHER_SIGNER), `access:${login.accessToken}`)
    ).toBeUndefined()
  })
})

describe('login, refresh, rotation, replay and logout on a cluster', () => {
  it('walks a session through its whole life', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('admin@example.com'), rememberMe: false })

    // the middleware's read: the access hash, by the digest of the prefixed token
    expect(await readAccessSession(cluster, keys, `access:${login.accessToken}`)).toEqual({
      adminId: '7',
      email: 'admin@example.com',
      familyId: expect.any(String) as string
    })

    // rotation
    const refreshToken = `refresh:${login.refreshToken}`
    const session = await resolveRefreshSession(cluster, keys, { refreshToken, readClaims: readFresh })
    const rotated = await rotateSession(cluster, keys, { session, presentedAccessToken: `access:${login.accessToken}` })

    expect(session.claims).toEqual(claims('fresh@example.com'))
    expect(await readAccessSession(cluster, keys, `access:${login.accessToken}`)).toBeUndefined()
    expect(await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toEqual({
      adminId: '7',
      email: 'fresh@example.com',
      familyId: session.familyId
    })

    // the old token: a lost race now, theft after the window (waited out by moving the tombstone's age instead of the clock)
    await expect(resolveRefreshSession(cluster, keys, { refreshToken, readClaims: readFresh })).rejects.toBeInstanceOf(
      RefreshRaceRetryError
    )

    const stale = await cluster.hGetAll(keys.tombstone(refreshToken))

    await cluster.hSet(keys.tombstone(refreshToken), { ...stale, consumedAt: String(Number(stale['consumedAt']) - 60_000) })

    const replay = await resolveRefreshSession(cluster, keys, { refreshToken, readClaims: readFresh }).catch((e: unknown) => e)

    expect(replay).toBeInstanceOf(RefreshRefusedError)
    expect(replay).toMatchObject({ reason: 'replayed', adminId: '7', familyId: session.familyId })
    expect(await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toBeUndefined()
    expect(await cluster.exists(keys.session(`refresh:${rotated.refreshToken}`))).toBe(0)
  })

  it('lets exactly one of several simultaneous refreshes of one token claim the rotation', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const refreshToken = `refresh:${login.refreshToken}`

    const outcomes = await Promise.allSettled(
      Array.from({ length: 8 }, () => resolveRefreshSession(cluster, keys, { refreshToken, readClaims: readFresh }))
    )

    expect(outcomes.filter((outcome) => outcome.status === 'fulfilled')).toHaveLength(1)
    for (const outcome of outcomes) {
      if (outcome.status === 'rejected') expect(outcome.reason).toBeInstanceOf(RefreshRaceRetryError)
    }
  })

  it('ends one session on logout and leaves the account its others', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const first = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const second = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: true })

    expect(
      await logoutSession(cluster, keys, {
        prefixedRefreshToken: `refresh:${first.refreshToken}`,
        prefixedAccessToken: `access:${first.accessToken}`
      })
    ).toBe(true)
    expect(await readAccessSession(cluster, keys, `access:${first.accessToken}`)).toBeUndefined()
    expect(await readAccessSession(cluster, keys, `access:${second.accessToken}`)).toBeDefined()
    expect(await logoutSession(cluster, keys, { prefixedRefreshToken: `refresh:${first.refreshToken}` })).toBe(false)
    expect(Object.keys(await cluster.hGetAll(keys.sessionIndex('7')))).toHaveLength(1)
  })

  it('ends the successor of a consumed refresh token on logout, and refuses a rotation of a session that was ended', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const refreshToken = `refresh:${login.refreshToken}`
    const rotated = await rotateSession(cluster, keys, {
      session: await resolveRefreshSession(cluster, keys, { refreshToken, readClaims: readFresh })
    })

    expect(await logoutSession(cluster, keys, { prefixedRefreshToken: refreshToken })).toBe(true)
    expect(await cluster.exists(keys.session(`refresh:${rotated.refreshToken}`))).toBe(0)
    expect(await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toBeUndefined()

    const second = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const session = await resolveRefreshSession(cluster, keys, {
      refreshToken: `refresh:${second.refreshToken}`,
      readClaims: readFresh
    })

    await revokeAllSessions(cluster, keys, '7')

    await expect(rotateSession(cluster, keys, { session })).rejects.toMatchObject({ reason: 'missing' })
    expect(await cluster.exists(keys.refreshClaim(`refresh:${second.refreshToken}`))).toBe(0)
  })

  it('ends the whole login from its access token alone, whichever slot each key hashes to, and no other login', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const other = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: true })
    const session = await resolveRefreshSession(cluster, keys, {
      refreshToken: `refresh:${login.refreshToken}`,
      readClaims: readFresh
    })
    // one rotation, so the family names two generations of keys: the first pair is already gone, the second is live
    const rotated = await rotateSession(cluster, keys, { session })
    const family = keys.family(session.familyId)
    const access = await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)

    expect(access?.familyId).toBe(session.familyId)
    expect(await cluster.exists(family)).toBe(1)

    expect(await logoutAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toBe(true)

    expect(await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toBeUndefined()
    expect(await cluster.exists(keys.session(`refresh:${rotated.refreshToken}`))).toBe(0)
    expect(await cluster.exists(family)).toBe(0)
    await expect(
      resolveRefreshSession(cluster, keys, { refreshToken: `refresh:${rotated.refreshToken}`, readClaims: readFresh })
    ).rejects.toMatchObject({ reason: 'missing' })

    // the account's other login is untouched, and a second logout with the same token has nothing left to end
    expect(await readAccessSession(cluster, keys, `access:${other.accessToken}`)).toBeDefined()
    expect(await cluster.exists(keys.session(`refresh:${other.refreshToken}`))).toBe(1)
    expect(await logoutAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toBe(false)
  })

  it("ends every other login of the account and spares the caller's, which still rotates and stays the only one indexed", async () => {
    const keys = freshKeys()
    const { cluster } = run
    const mine = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    const theirs = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: true })
    const third = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
    // what the resource service has: the caller's access token, and through it the family to keep
    const access = await readAccessSession(cluster, keys, `access:${mine.accessToken}`)

    expect(access?.familyId).toBeDefined()
    expect(Object.keys(await cluster.hGetAll(keys.sessionIndex('7')))).toHaveLength(3)

    expect(await revokeOtherSessions(cluster, keys, '7', access?.familyId ?? '')).toBe(2)

    for (const other of [theirs, third]) {
      expect(await readAccessSession(cluster, keys, `access:${other.accessToken}`)).toBeUndefined()
      expect(await cluster.exists(keys.session(`refresh:${other.refreshToken}`))).toBe(0)
      await expect(
        resolveRefreshSession(cluster, keys, { refreshToken: `refresh:${other.refreshToken}`, readClaims: readFresh })
      ).rejects.toMatchObject({ reason: 'missing' })
    }

    // the caller's login is whole: its access token reads, its refresh token resolves and rotates, and the index (kept) names only it
    expect(await readAccessSession(cluster, keys, `access:${mine.accessToken}`)).toBeDefined()
    expect(Object.keys(await cluster.hGetAll(keys.sessionIndex('7')))).toEqual([sha256Hex(`refresh:${mine.refreshToken}`)])

    const session = await resolveRefreshSession(cluster, keys, {
      refreshToken: `refresh:${mine.refreshToken}`,
      readClaims: readFresh
    })
    const rotated = await rotateSession(cluster, keys, { session })

    expect(session.familyId).toBe(access?.familyId)
    expect(await readAccessSession(cluster, keys, `access:${rotated.accessToken}`)).toMatchObject({ familyId: session.familyId })

    // nothing is left to end for the same family, and the index is still there for the next "end everything"
    expect(await revokeOtherSessions(cluster, keys, '7', session.familyId)).toBe(0)
    expect(await cluster.exists(keys.sessionIndex('7'))).toBe(1)
    expect(await revokeAllSessions(cluster, keys, '7')).toBe(1)
    expect(await cluster.exists(keys.sessionIndex('7'))).toBe(0)
    expect(await cluster.exists(keys.session(`refresh:${rotated.refreshToken}`))).toBe(0)
  })

  it('revokes every session of an account, whichever slot its keys hash to', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const logins = await Promise.all(
      Array.from({ length: 6 }, () =>
        createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: false })
      )
    )

    expect(await revokeAllSessions(cluster, keys, '7')).toBe(6)

    for (const login of logins) {
      expect(await readAccessSession(cluster, keys, `access:${login.accessToken}`)).toBeUndefined()
      expect(await cluster.exists(keys.session(`refresh:${login.refreshToken}`))).toBe(0)
    }

    expect(await cluster.exists(keys.sessionIndex('7'))).toBe(0)
    expect(await revokeAllSessions(cluster, keys, '7')).toBe(0)
  })

  it('gives every key a TTL, and every index field one of its own', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const login = await createSession(cluster, keys, { adminId: '7', claims: claims('a@example.com'), rememberMe: true })
    const session = await resolveRefreshSession(cluster, keys, {
      refreshToken: `refresh:${login.refreshToken}`,
      readClaims: readFresh
    })
    const rotated = await rotateSession(cluster, keys, { session })

    for (const key of run.touched().filter((touched) => touched.startsWith(keys.prefix))) {
      const ttl = await cluster.ttl(key)

      // -2: the key is gone (the old pair, deleted on purpose). Anything alive has a positive TTL.
      expect(ttl === -2 || ttl > 0, key.slice(keys.prefix.length, keys.prefix.length + 12)).toBe(true)
    }

    const [field] = await cluster.hKeys(keys.sessionIndex('7'))
    const fieldTtl = (await cluster.hTTL(keys.sessionIndex('7'), field ?? 'missing'))?.[0] ?? 0

    expect(fieldTtl).toBeGreaterThan(0)
    expect(fieldTtl).toBeLessThanOrEqual(30 * 86_400)
    expect(await cluster.ttl(keys.session(`refresh:${rotated.refreshToken}`))).toBeLessThanOrEqual(30 * 86_400)
  })
})

describe('rate limits on a cluster', () => {
  it('counts, refuses over the ceiling and arms a window that really expires', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const policy = { bucket: 'it', limit: 2, windowSeconds: 1 }

    await assertUnderRateLimit(cluster, keys, policy, 'who')
    await assertUnderRateLimit(cluster, keys, policy, 'who')
    await expect(assertUnderRateLimit(cluster, keys, policy, 'who')).rejects.toBeInstanceOf(RateLimitError)

    const key = keys.rateLimit('it', 'who')

    expect(await cluster.ttl(key)).toBeGreaterThan(0)
    expect(await cluster.ttl(key)).toBeLessThanOrEqual(1)

    await new Promise((resolve) => setTimeout(resolve, 1200))

    await expect(assertUnderRateLimit(cluster, keys, policy, 'who')).resolves.toBeUndefined()
  })

  it('uses the platform limits for the reveal bucket', async () => {
    const keys = freshKeys()

    for (let i = 0; i < RATE_LIMITS.revealSecret.limit; i++)
      await assertUnderRateLimit(run.cluster, keys, RATE_LIMITS.revealSecret, 'admin-1')

    await expect(assertUnderRateLimit(run.cluster, keys, RATE_LIMITS.revealSecret, 'admin-1')).rejects.toBeInstanceOf(
      RateLimitError
    )
  })
})

describe('one-shot tokens on a cluster', () => {
  it('stores the setup token as a digest with a week of life, and deletes it', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const token = await issueSetupToken(cluster, keys)

    expect(await checkSetupToken(cluster, keys, token)).toBe(true)
    expect(await cluster.get(keys.setupToken())).not.toBe(token)
    expect(await cluster.ttl(keys.setupToken())).toBeGreaterThan(600_000)
    expect(await cluster.ttl(keys.setupToken())).toBeLessThanOrEqual(604_800)

    await deleteSetupToken(cluster, keys)

    expect(await checkSetupToken(cluster, keys, token)).toBe(false)
  })

  it('stores an email change under the digest of its token for a day, and deletes it', async () => {
    const keys = freshKeys()
    const { cluster } = run
    const change = {
      newEmail: 'new@example.com',
      oldEmail: 'old@example.com',
      passwordChangedAt: new Date(),
      adminUpdatedAt: new Date()
    }
    const token = await issueEmailChangeToken(cluster, keys, change)

    expect(await readEmailChangeToken(cluster, keys, token)).toEqual(change)
    expect(await cluster.ttl(keys.emailChange(token))).toBeGreaterThan(80_000)
    expect(await cluster.ttl(keys.emailChange(token))).toBeLessThanOrEqual(86_400)

    await deleteEmailChangeToken(cluster, keys, token)

    expect(await readEmailChangeToken(cluster, keys, token)).toBeNull()
  })
})

describe('the Keygrip record on a cluster', () => {
  const kek = readKek(Buffer.alloc(32, 0x21).toString('base64'))

  it('is seeded, rotated and retired, and is the one key with no TTL', async () => {
    const keys = freshKeys()
    const { cluster } = run

    await expect(assertRedisNamespace(cluster, keys)).rejects.toBeInstanceOf(KeygripError)

    const seeded = await seedKeygrip(cluster, keys, kek)

    await expect(assertRedisNamespace(cluster, keys)).resolves.toBeUndefined()
    await expect(seedKeygrip(cluster, keys, kek)).rejects.toMatchObject({ code: 'KEYGRIP_RECORD_EXISTS' })

    const rotated = await rotateKeygrip(cluster, keys, kek)
    const retired = await retireKeygrip(cluster, keys, kek, 'k1')

    expect(rotated.keys.map((key) => key.id)).toEqual(['k2', 'k1'])
    expect(retired).toMatchObject({ version: 3, keys: [rotated.keys[0]] })
    expect(await readKeygrip(cluster, keys, kek)).toEqual(retired)
    expect(await cluster.ttl(keys.keygrip())).toBe(-1)
    expect(seeded.version).toBe(1)

    const stored = await cluster.hGetAll(keys.keygrip())

    expect(unwrapKeygripKeys(stored['wrapped'] ?? '', 3, kek)).toEqual(retired.keys)
    expect(JSON.stringify(stored)).not.toContain(retired.keys[0]?.material ?? 'x')
  })
})

describe('the Keygrip compare-and-set and watch on a cluster', () => {
  const kek = readKek(Buffer.alloc(32, 0x21).toString('base64'))
  const newKek = readKek(Buffer.alloc(32, 0x22).toString('base64'))

  it('lets one of two rotations made at once write, and refuses the other', async () => {
    const keys = freshKeys()
    const { cluster } = run

    await seedKeygrip(cluster, keys, kek)

    const results = await Promise.allSettled([rotateKeygrip(cluster, keys, kek), rotateKeygrip(cluster, keys, kek)])
    const refused = results.filter((result) => result.status === 'rejected')

    expect(refused).toHaveLength(1)
    expect(refused[0]?.reason).toMatchObject({ code: 'KEYGRIP_CONFLICT' })
    expect((await readKeygrip(cluster, keys, kek)).version).toBe(2)
    expect(await cluster.ttl(keys.keygripClaim(2))).toBe(-2)
  })

  it('refuses a version somebody else has claimed, and the claim expires', async () => {
    const keys = freshKeys()
    const { cluster } = run

    await seedKeygrip(cluster, keys, kek)
    await cluster.set(keys.keygripClaim(2), '1', { condition: 'NX', expiration: { type: 'EX', value: 60 } })

    await expect(rotateKeygrip(cluster, keys, kek)).rejects.toMatchObject({ code: 'KEYGRIP_CONFLICT' })
    expect(await cluster.ttl(keys.keygripClaim(2))).toBeGreaterThan(0)
  })

  it('undoes and rewraps the record', async () => {
    const keys = freshKeys()
    const { cluster } = run

    await seedKeygrip(cluster, keys, kek)
    await rotateKeygrip(cluster, keys, kek)

    const undone = await undoKeygrip(cluster, keys, kek)
    const rewrapped = await rewrapKeygrip(cluster, keys, kek, newKek)

    expect(undone.keys.map((key) => key.id)).toEqual(['k1', 'k2'])
    expect(rewrapped).toMatchObject({ version: 4, keys: undone.keys })
    expect(await readKeygrip(cluster, keys, newKek)).toEqual(rewrapped)
  })

  it('records who holds which version, under a TTL, until the watch stops', async () => {
    const keys = freshKeys()
    const { cluster } = run

    await seedKeygrip(cluster, keys, kek)

    let handed = (): void => undefined
    const taken = new Promise<void>((resolve) => {
      handed = resolve
    })
    const errors: unknown[] = []
    const watcher = watchKeygrip({
      client: cluster,
      keys,
      kek,
      service: 'resource',
      instance: 'test',
      intervalMs: 60_000,
      onChange: () => handed(),
      onError: (error) => errors.push(error)
    })

    await taken
    await expect.poll(async () => (await listKeygripHolders(cluster, keys)).map((holder) => holder.version)).toEqual([1])
    await expect.poll(() => cluster.ttl(keys.keygripHolders())).toBeGreaterThan(0)

    await watcher.stop()

    expect(await listKeygripHolders(cluster, keys)).toEqual([])
    expect(errors).toEqual([])
  })
})
