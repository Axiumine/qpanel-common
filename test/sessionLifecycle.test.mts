import { createHash } from 'node:crypto'

import { describe, expect, it, vi } from 'vitest'

import { RateLimitError, RefreshRaceRetryError, RefreshRefusedError } from '../src/session/errors.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import {
  ACCESS_TOKEN_PREFIX,
  createSession,
  REFRESH_TOKEN_PREFIX,
  type ResolvedSession,
  resolveRefreshSession,
  rotateSession,
  type SessionEnv
} from '../src/session/lifecycle.mts'
import { revokeAllSessions, revokeSessionFamily } from '../src/session/revoke.mts'
import { createSessionSigner } from '../src/session/sessionMac.mts'
import { fakeEnv, FakeRedis, withOverrides } from './support/fakeRedis.mts'
import { OTHER_MAC_KEY, seedSealed, TEST_MAC_KEY, TEST_SIGNER, unsealed } from './support/macKey.mts'

const keys = createKeyspace('qpanel_dev:', TEST_MAC_KEY)

/** The fields a service writes for `key`: the fields and their seal, which is a function of both. */
const sealedAs = (key: string, fields: Record<string, string>): Record<string, string> => TEST_SIGNER.seal(key, fields)
const sha = (value: string): string => createHash('sha256').update(value).digest('hex')
const uuid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const DAY = 86_400_000
const CLAIMS = { email: 'admin@example.com' }

function setup(options: Parameters<typeof fakeEnv>[1] = {}): { fake: FakeRedis; env: SessionEnv } {
  const fake = new FakeRedis()

  return { fake, env: fakeEnv(fake, options) }
}

describe('token prefixes', () => {
  it('are the ones koa-utils puts in a Bearer header and a refresh token', () => {
    expect(ACCESS_TOKEN_PREFIX).toBe('access:')
    expect(REFRESH_TOKEN_PREFIX).toBe('refresh:')
  })
})

describe('createSession', () => {
  it('mints a lineage and a pair, stores them with their TTLs and files them, in this order', async () => {
    const { fake, env } = setup()
    const tokens = await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: false }, env)

    const keyAccess = keys.session(`access:${uuid(2)}`)
    const keyRefresh = keys.session(`refresh:${uuid(3)}`)
    const index = keys.sessionIndex('7')
    const field = sha(`refresh:${uuid(3)}`)
    const family = keys.family(uuid(1))

    expect(tokens).toEqual({ accessToken: uuid(2), refreshToken: uuid(3) })
    expect(fake.calls).toEqual([
      ['hSet', keyAccess, sealedAs(keyAccess, { email: 'admin@example.com', adminId: '7', familyId: uuid(1) })],
      [
        'hSet',
        keyRefresh,
        sealedAs(keyRefresh, {
          adminId: '7',
          familyId: uuid(1),
          originalLogin: String(fake.now),
          sessionCapDays: '1',
          accessKey: keyAccess
        })
      ],
      ['expire', keyAccess, 3600],
      ['expire', keyRefresh, 86_400],
      ['hSet', index, { [field]: String(fake.now) }],
      ['expire', index, 2_592_000],
      ['hExpire', index, field, 86_400],
      ['sAdd', family, [keyAccess, keyRefresh]],
      ['expire', family, 86_400],
      // The login is a password just typed.
      ['hSet', keys.passwordCheck(uuid(1)), { at: String(fake.now) }],
      ['expire', keys.passwordCheck(uuid(1)), 600]
    ])
    expect(fake.ttlOf(keys.passwordCheck(uuid(1)))).toBe(600)
    expect(fake.ttlOf(keyAccess)).toBe(3600)
    expect(fake.ttlOf(keyRefresh)).toBe(86_400)
    expect(fake.ttlOf(family)).toBe(86_400)
    expect(fake.fieldTtlOf(index, field)).toBe(86_400)
  })

  it('gives a remembered login the 30-day cap on everything but the access token', async () => {
    const { fake, env } = setup()

    await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: true }, env)

    expect(fake.hash(keys.session(`refresh:${uuid(3)}`))?.['sessionCapDays']).toBe('30')
    expect(fake.ttlOf(keys.session(`refresh:${uuid(3)}`))).toBe(30 * 86_400)
    expect(fake.ttlOf(keys.session(`access:${uuid(2)}`))).toBe(3600)
    expect(fake.ttlOf(keys.family(uuid(1)))).toBe(30 * 86_400)
  })

  it('never lets an access token outlive the session cap', async () => {
    const { fake, env } = setup({ accessTtlSeconds: 200_000 })

    await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: false }, env)

    expect(fake.ttlOf(keys.session(`access:${uuid(2)}`))).toBe(86_400)
  })

  it('does not let a claim named adminId win', async () => {
    const { fake, env } = setup()

    await createSession(fake, keys, { adminId: '7', claims: { adminId: 'evil', email: 'a@x.it' }, rememberMe: false }, env)

    expect(unsealed(fake, keys.session(`access:${uuid(2)}`))).toEqual({ adminId: '7', email: 'a@x.it', familyId: uuid(1) })
  })

  it('does not let a claim named familyId win: the access hash names the lineage the refresh hash names', async () => {
    const { fake, env } = setup()

    await createSession(fake, keys, { adminId: '7', claims: { familyId: 'evil', email: 'a@x.it' }, rememberMe: false }, env)

    const access = unsealed(fake, keys.session(`access:${uuid(2)}`))

    expect(access).toEqual({ adminId: '7', email: 'a@x.it', familyId: uuid(1) })
    expect(access?.['familyId']).toBe(unsealed(fake, keys.session(`refresh:${uuid(3)}`))?.['familyId'])
  })

  it('takes the long cap only for the boolean true', async () => {
    const { fake, env } = setup()

    await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: 'true' }, env)

    expect(fake.hash(keys.session(`refresh:${uuid(3)}`))?.['sessionCapDays']).toBe('1')
  })

  it('stores strings only, so a real Redis accepts every field', async () => {
    const { fake, env } = setup()

    await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: true }, env)

    for (const [command, , value] of fake.calls) {
      if (command === 'hSet')
        for (const field of Object.values(value as Record<string, unknown>)) expect(typeof field).toBe('string')
    }
  })

  it.each([
    ['the access hash', 1],
    ['the refresh hash', 2],
    ['the index', 3],
    ['the record of the typed password', 4],
    ['an expire', 0],
    ['the expire of the record of the typed password', -1]
  ])('leaves nothing behind when %s fails to write', async (_name, nth) => {
    const { fake, env } = setup()

    if (nth === 0) fake.failOn('expire', 2)
    else if (nth === -1) fake.failOn('expire', 5)
    else fake.failOn('hSet', nth)

    await expect(createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: true }, env)).rejects.toThrow(
      'injected failure'
    )

    expect(fake.hash(keys.session(`access:${uuid(2)}`))).toBeUndefined()
    expect(fake.hash(keys.session(`refresh:${uuid(3)}`))).toBeUndefined()
    expect(fake.calls.slice(-2)).toEqual([
      ['del', keys.session(`access:${uuid(2)}`)],
      ['del', keys.session(`refresh:${uuid(3)}`)]
    ])
  })

  it('rethrows the original error after the rollback', async () => {
    const { fake, env } = setup()

    fake.failOn('sAdd')

    await expect(createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: false }, env)).rejects.toThrow(
      'injected failure'
    )
  })

  it('uses the system clock, uuids and access lifetime when given no env', async () => {
    const fake = new FakeRedis()

    fake.now = Date.now()

    const before = Date.now()
    const tokens = await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe: false })
    const after = Date.now()
    const refresh = unsealed(fake, keys.session(`refresh:${tokens.refreshToken}`))
    const accessTtl = fake.ttlOf(keys.session(`access:${tokens.accessToken}`)) ?? 0

    expect(tokens.accessToken).toMatch(UUID_V4)
    expect(tokens.refreshToken).toMatch(UUID_V4)
    expect(refresh?.['familyId']).toMatch(UUID_V4)
    expect(Number(refresh?.['originalLogin'])).toBeGreaterThanOrEqual(before)
    expect(Number(refresh?.['originalLogin'])).toBeLessThanOrEqual(after)
    expect(accessTtl).toBeGreaterThanOrEqual(1800)
    expect(accessTtl).toBeLessThanOrEqual(5400)
  })

  it('merges a partial env over the system one', async () => {
    const fake = new FakeRedis()

    fake.now = Date.now()

    const tokens = await createSession(
      fake,
      keys,
      { adminId: '7', claims: CLAIMS, rememberMe: false },
      { uuid: () => 'fixed-uuid' }
    )

    expect(tokens).toEqual({ accessToken: 'fixed-uuid', refreshToken: 'fixed-uuid' })
  })
})

/** Logs in and answers what the later steps need. */
async function login(fake: FakeRedis, env: SessionEnv, rememberMe = false) {
  const tokens = await createSession(fake, keys, { adminId: '7', claims: CLAIMS, rememberMe }, env)
  const refreshToken = `refresh:${tokens.refreshToken}`

  return {
    tokens,
    refreshToken,
    accessToken: `access:${tokens.accessToken}`,
    refreshKey: keys.session(refreshToken),
    accessKey: keys.session(`access:${tokens.accessToken}`)
  }
}

const freshClaims = { email: 'fresh@example.com' }
const readFresh = () => Promise.resolve(freshClaims)

describe('resolveRefreshSession', () => {
  it('meters the attempt, reads the session, claims the rotation and re-reads the claims', async () => {
    const { fake, env } = setup()
    const { refreshToken, refreshKey, accessKey } = await login(fake, env)
    const readClaims = vi.fn(readFresh)
    const meter = keys.rateLimit('refresh:token', refreshToken)
    const claim = keys.refreshClaim(refreshToken)

    fake.calls = []

    const session = await resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env)

    expect(fake.calls).toEqual([
      ['incr', meter],
      ['expire', meter, 60],
      ['hGetAll', refreshKey],
      ['incr', claim],
      ['expire', claim, 10]
    ])
    expect(readClaims).toHaveBeenCalledExactlyOnceWith('7')
    expect(session).toEqual({
      adminId: '7',
      familyId: uuid(1),
      originalLogin: String(fake.now),
      sessionCapDays: '1',
      accessKey,
      refreshToken,
      claims: freshClaims
    })
  })

  it('refuses a token nothing backs as missing, without revoking anything', async () => {
    const { fake, env } = setup()
    const readClaims = vi.fn(readFresh)

    const error = await resolveRefreshSession(fake, keys, { refreshToken: 'refresh:none', readClaims }, env).catch(
      (e: unknown) => e
    )

    expect(error).toBeInstanceOf(RefreshRefusedError)
    expect(error).toMatchObject({ reason: 'missing', familyId: undefined, adminId: undefined })
    expect(readClaims).not.toHaveBeenCalled()
  })

  it('meters a token that resolves to nothing, before it reads anything', async () => {
    const { fake, env } = setup()

    fake.seedString(keys.rateLimit('refresh:token', 'refresh:none'), '20')

    await expect(
      resolveRefreshSession(fake, keys, { refreshToken: 'refresh:none', readClaims: readFresh }, env)
    ).rejects.toBeInstanceOf(RateLimitError)
    expect(fake.commands).not.toContain('hGetAll')
  })

  it('lets twenty attempts per token through', async () => {
    const { fake, env } = setup()

    fake.seedString(keys.rateLimit('refresh:token', 'refresh:none'), '19')

    await expect(
      resolveRefreshSession(fake, keys, { refreshToken: 'refresh:none', readClaims: readFresh }, env)
    ).rejects.toBeInstanceOf(RefreshRefusedError)
  })

  describe('a token that was already rotated', () => {
    const familyId = 'fam'
    const token = 'refresh:old'

    function seedTombstone(fake: FakeRedis, fields: Record<string, string>): void {
      fake.seedHash(keys.tombstone(token), fields)
      fake.seedHash('member-1', { adminId: '7' })
      fake.seedHash('member-2', { adminId: '7' })
      void fake.sAdd(keys.family(familyId), ['member-1', 'member-2'])
    }

    it('is a lost race inside the grace window, boundary included, and revokes nothing', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { familyId, adminId: '7', consumedAt: String(fake.now - 10_000) })

      await expect(
        resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env)
      ).rejects.toBeInstanceOf(RefreshRaceRetryError)
      expect(fake.hash('member-1')).toBeDefined()
      expect(fake.members(keys.family(familyId))).toEqual(['member-1', 'member-2'])
    })

    it('is a lost race a moment after the rotation', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { familyId, adminId: '7', consumedAt: String(fake.now - 5000) })

      await expect(
        resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env)
      ).rejects.toBeInstanceOf(RefreshRaceRetryError)
    })

    it('is a replay one millisecond past the window: the lineage dies and the error names it', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { familyId, adminId: '7', consumedAt: String(fake.now - 10_001) })

      const error = await resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env).catch(
        (e: unknown) => e
      )

      expect(error).toBeInstanceOf(RefreshRefusedError)
      expect(error).toMatchObject({ reason: 'replayed', familyId, adminId: '7', revoked: true })
      expect(fake.hash('member-1')).toBeUndefined()
      expect(fake.hash('member-2')).toBeUndefined()
      expect(fake.members(keys.family(familyId))).toBeUndefined()
    })

    it('is a replay that removes nothing the second time, and says so, so the caller audits once', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { familyId, adminId: '7', consumedAt: String(fake.now - 10_001) })

      const replay = () =>
        resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env).catch((e: unknown) => e)
      const first = await replay()
      fake.advance(1000)
      const second = await replay()
      const third = await replay()

      expect(first).toMatchObject({ reason: 'replayed', familyId, adminId: '7', revoked: true })
      expect(second).toMatchObject({ reason: 'replayed', familyId, adminId: '7', revoked: false })
      expect(third).toMatchObject({ reason: 'replayed', revoked: false })
    })

    it('is a replay when the marker has no timestamp', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { familyId })

      const error = await resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env).catch(
        (e: unknown) => e
      )

      expect(error).toMatchObject({ reason: 'replayed', familyId, adminId: undefined, revoked: true })
      expect(fake.hash('member-1')).toBeUndefined()
    })

    it('is plain expiry when the marker names no lineage', async () => {
      const { fake, env } = setup()

      seedTombstone(fake, { consumedAt: String(fake.now) })

      const error = await resolveRefreshSession(fake, keys, { refreshToken: token, readClaims: readFresh }, env).catch(
        (e: unknown) => e
      )

      expect(error).toMatchObject({ reason: 'missing', familyId: undefined })
      expect(fake.hash('member-1')).toBeDefined()
    })
  })

  describe('the rotation claim', () => {
    it('lets one request in and tells the next to retry', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const claim = keys.refreshClaim(refreshToken)
      const readClaims = vi.fn(readFresh)

      await resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env)
      fake.calls = []

      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env)).rejects.toBeInstanceOf(
        RefreshRaceRetryError
      )
      expect(fake.calls.slice(-2)).toEqual([
        ['incr', claim],
        ['ttl', claim]
      ])
      expect(readClaims).toHaveBeenCalledTimes(1)
    })

    it('repairs a claim that lost its EXPIRE', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const claim = keys.refreshClaim(refreshToken)

      fake.seedString(claim, '1')
      fake.calls = []

      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)).rejects.toBeInstanceOf(
        RefreshRaceRetryError
      )
      expect(fake.calls.slice(-3)).toEqual([
        ['incr', claim],
        ['ttl', claim],
        ['expire', claim, 10]
      ])
    })

    it('leaves a claim alone when its TTL reads zero', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const claim = keys.refreshClaim(refreshToken)

      await fake.set(claim, '1', { expiration: { type: 'EX', value: 5 } })
      fake.calls = []

      const store = withOverrides(fake, { ttl: () => Promise.resolve(0) })

      await expect(resolveRefreshSession(store, keys, { refreshToken, readClaims: readFresh }, env)).rejects.toBeInstanceOf(
        RefreshRaceRetryError
      )
      expect(fake.calls.some(([command, target]) => command === 'expire' && target === claim)).toBe(false)
    })

    it('is given back when the account cannot be read, so the next attempt reaches the real answer', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const claim = keys.refreshClaim(refreshToken)
      const failing = () => Promise.reject(new Error('database down'))

      fake.calls = []

      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: failing }, env)).rejects.toThrow(
        'database down'
      )
      expect(fake.calls.at(-1)).toEqual(['del', claim])
      expect(fake.value(claim)).toBeUndefined()
      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)).resolves.toMatchObject({
        adminId: '7'
      })
    })

    it('answers with the first error when giving it back fails too', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const failing = () => Promise.reject(new Error('database down'))

      fake.failOn('del')

      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: failing }, env)).rejects.toThrow(
        'database down'
      )
      expect(fake.value(keys.refreshClaim(refreshToken))).toBe('1')
    })

    it('is never given back by the request that lost it', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)
      const claim = keys.refreshClaim(refreshToken)

      await resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)
      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)).rejects.toBeInstanceOf(
        RefreshRaceRetryError
      )

      expect(fake.value(claim)).toBe('2')
      expect(fake.commands).not.toContain('del')
    })

    it('lets the token be claimed again once the grace window has passed', async () => {
      const { fake, env } = setup()
      const { refreshToken } = await login(fake, env)

      await resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)
      fake.advance(11_000)

      await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)).resolves.toMatchObject({
        adminId: '7'
      })
    })
  })

  describe('a session without its lineage', () => {
    const complete = (fake: FakeRedis): Record<string, string> => ({
      adminId: '7',
      familyId: 'fam',
      originalLogin: String(fake.now),
      sessionCapDays: '1',
      accessKey: 'access-key'
    })

    it.each([
      ['adminId', undefined],
      ['adminId', ''],
      ['familyId', undefined],
      ['familyId', ''],
      ['accessKey', undefined],
      ['accessKey', ''],
      ['originalLogin', undefined],
      ['originalLogin', ''],
      ['originalLogin', 'abc'],
      ['originalLogin', 'x123'],
      ['originalLogin', '123x'],
      ['originalLogin', '-5'],
      ['originalLogin', '1.5'],
      ['originalLogin', ' 5'],
      ['sessionCapDays', undefined],
      ['sessionCapDays', ''],
      ['sessionCapDays', 'abc'],
      ['sessionCapDays', '1x'],
      ['sessionCapDays', 'x1'],
      ['sessionCapDays', '-1']
    ])('is refused as malformed when %s is %j', async (field, value) => {
      const { fake, env } = setup()
      const hash = complete(fake)
      const readClaims = vi.fn(readFresh)

      if (value === undefined) delete hash[field]
      else hash[field] = value

      seedSealed(fake, keys.session('refresh:bad'), hash)

      const error = await resolveRefreshSession(fake, keys, { refreshToken: 'refresh:bad', readClaims }, env).catch(
        (e: unknown) => e
      )

      expect(error).toBeInstanceOf(RefreshRefusedError)
      expect(error).toMatchObject({ reason: 'malformed', familyId: undefined })
      expect(readClaims).not.toHaveBeenCalled()
      expect(fake.value(keys.refreshClaim('refresh:bad'))).toBeUndefined()
    })

    // S-01: a refresh hash a Redis writer made is no session, whatever it says. The attempt is metered and the miss is explained, and
    // that is all: no claim is taken, the account is not read, and nothing is rotated.
    it.each([
      ['written by hand, with every field well-formed and no seal', (_key: string, hash: Record<string, string>) => hash],
      [
        'sealed with another key',
        (key: string, hash: Record<string, string>) => createSessionSigner(OTHER_MAC_KEY).seal(key, hash)
      ],
      [
        'changed after it was sealed: another admin',
        (key: string, hash: Record<string, string>) => ({ ...TEST_SIGNER.seal(key, hash), adminId: '8' })
      ],
      [
        'copied from the refresh key of another login',
        (_key: string, hash: Record<string, string>) => TEST_SIGNER.seal(keys.session('refresh:victim'), hash)
      ]
    ])('refuses a hash that is %s as a missing session', async (_name, make) => {
      const { fake, env } = setup()
      const readClaims = vi.fn(readFresh)
      const key = keys.session('refresh:forged')

      fake.seedHash(key, make(key, complete(fake)))

      const error = await resolveRefreshSession(fake, keys, { refreshToken: 'refresh:forged', readClaims }, env).catch(
        (e: unknown) => e
      )

      expect(error).toBeInstanceOf(RefreshRefusedError)
      expect(error).toMatchObject({ reason: 'missing', familyId: undefined })
      expect(readClaims).not.toHaveBeenCalled()
      expect(fake.value(keys.refreshClaim('refresh:forged'))).toBeUndefined()
    })

    it('is accepted when every field is well-formed', async () => {
      const { fake, env } = setup()

      seedSealed(fake, keys.session('refresh:ok'), complete(fake))

      await expect(
        resolveRefreshSession(fake, keys, { refreshToken: 'refresh:ok', readClaims: readFresh }, env)
      ).resolves.toMatchObject({
        familyId: 'fam'
      })
    })
  })

  describe('the absolute cap', () => {
    function seedCapped(fake: FakeRedis, age: number): void {
      seedSealed(fake, keys.session('refresh:aged'), {
        adminId: '7',
        familyId: 'fam',
        originalLogin: String(fake.now - age),
        sessionCapDays: '1',
        accessKey: 'access-key'
      })
      fake.seedHash('member-1', { adminId: '7' })
      void fake.sAdd(keys.family('fam'), ['member-1'])
    }

    it('revokes nothing, and says so, when the lineage of a session past its cap is already gone', async () => {
      const { fake, env } = setup()

      seedCapped(fake, DAY + 1)
      await fake.del(keys.family('fam'))

      const error = await resolveRefreshSession(fake, keys, { refreshToken: 'refresh:aged', readClaims: readFresh }, env).catch(
        (e: unknown) => e
      )

      expect(error).toMatchObject({ reason: 'capReached', familyId: 'fam', adminId: '7', revoked: false })
    })

    it('lets a session through at the deadline itself', async () => {
      const { fake, env } = setup()

      seedCapped(fake, DAY)

      await expect(
        resolveRefreshSession(fake, keys, { refreshToken: 'refresh:aged', readClaims: readFresh }, env)
      ).resolves.toMatchObject({
        familyId: 'fam'
      })
    })

    it('revokes the whole lineage one millisecond past it, without reading the account', async () => {
      const { fake, env } = setup()
      const readClaims = vi.fn(readFresh)

      seedCapped(fake, DAY + 1)

      const error = await resolveRefreshSession(fake, keys, { refreshToken: 'refresh:aged', readClaims }, env).catch(
        (e: unknown) => e
      )

      expect(error).toBeInstanceOf(RefreshRefusedError)
      expect(error).toMatchObject({ reason: 'capReached', familyId: 'fam', adminId: '7', revoked: true })
      expect(fake.hash('member-1')).toBeUndefined()
      expect(fake.members(keys.family('fam'))).toBeUndefined()
      expect(readClaims).not.toHaveBeenCalled()
      expect(fake.value(keys.refreshClaim('refresh:aged'))).toBeUndefined()
    })
  })

  it('uses the system clock when given no env', async () => {
    const fake = new FakeRedis()

    fake.now = Date.now()
    seedSealed(fake, keys.session('refresh:ok'), {
      adminId: '7',
      familyId: 'fam',
      originalLogin: String(Date.now()),
      sessionCapDays: '1',
      accessKey: 'access-key'
    })

    await expect(
      resolveRefreshSession(fake, keys, { refreshToken: 'refresh:ok', readClaims: readFresh })
    ).resolves.toMatchObject({
      familyId: 'fam'
    })
  })
})

/** Logs in, resolves, and answers the session a rotation takes. */
async function resolved(fake: FakeRedis, env: SessionEnv, rememberMe = false) {
  const first = await login(fake, env, rememberMe)
  const session = await resolveRefreshSession(fake, keys, { refreshToken: first.refreshToken, readClaims: readFresh }, env)

  return { ...first, session }
}

describe('rotateSession', () => {
  it('meters the lineage, mints and files the new pair, tombstones the old token, then retires the old pair', async () => {
    const { fake, env } = setup()
    const { session, refreshToken, refreshKey, accessKey } = await resolved(fake, env)

    fake.calls = []

    const tokens = await rotateSession(fake, keys, { session }, env)

    const newAccess = keys.session(`access:${uuid(4)}`)
    const newRefresh = keys.session(`refresh:${uuid(5)}`)
    const meter = keys.rateLimit('refresh:family', uuid(1))
    const index = keys.sessionIndex('7')
    const tombstone = keys.tombstone(refreshToken)

    expect(tokens).toEqual({ accessToken: uuid(4), refreshToken: uuid(5) })
    expect(fake.calls).toEqual([
      ['incr', meter],
      ['expire', meter, 3600],
      ['hSet', newAccess, sealedAs(newAccess, freshAccessHash)],
      [
        'hSet',
        newRefresh,
        sealedAs(newRefresh, {
          adminId: '7',
          familyId: uuid(1),
          originalLogin: String(fake.now),
          sessionCapDays: '1',
          accessKey: newAccess
        })
      ],
      ['expire', newAccess, 3600],
      ['expire', newRefresh, 86_400],
      ['hSet', index, { [sha(`refresh:${uuid(5)}`)]: String(fake.now) }],
      ['expire', index, 2_592_000],
      ['hExpire', index, sha(`refresh:${uuid(5)}`), 86_400],
      ['sAdd', keys.family(uuid(1)), [newAccess, newRefresh]],
      ['expire', keys.family(uuid(1)), 86_400],
      ['hSet', tombstone, { familyId: uuid(1), consumedAt: String(fake.now), adminId: '7' }],
      ['expire', tombstone, 86_400],
      ['del', accessKey],
      ['del', refreshKey],
      ['hDel', index, sha(refreshToken)]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
    expect(fake.hash(refreshKey)).toBeUndefined()
  })

  it('carries the lineage forward: the remainder of the cap, never a fresh cap', async () => {
    const { fake, env } = setup({ accessTtlSeconds: 200_000 })
    const { session, refreshToken } = await resolved(fake, env, true)

    fake.advance(3_600_000)

    const tokens = await rotateSession(fake, keys, { session }, env)
    const newRefresh = keys.session(`refresh:${tokens.refreshToken}`)
    const remaining = 30 * 86_400 - 3600
    const index = keys.sessionIndex('7')

    expect(unsealed(fake, newRefresh)).toMatchObject({
      familyId: uuid(1),
      originalLogin: session.originalLogin,
      sessionCapDays: '30'
    })
    expect(fake.ttlOf(newRefresh)).toBe(remaining)
    expect(fake.ttlOf(keys.session(`access:${tokens.accessToken}`))).toBe(200_000)
    expect(fake.ttlOf(keys.tombstone(refreshToken))).toBe(remaining)
    expect(fake.fieldTtlOf(index, sha(`refresh:${tokens.refreshToken}`))).toBe(remaining)
    expect(fake.ttlOf(keys.family(uuid(1)))).toBe(remaining)
  })

  it('writes the claims it was handed, re-read by the caller, into the new access hash', async () => {
    const { fake, env } = setup()
    const { session } = await resolved(fake, env)

    const tokens = await rotateSession(fake, keys, { session: { ...session, claims: { email: 'changed@example.com' } } }, env)

    expect(unsealed(fake, keys.session(`access:${tokens.accessToken}`))).toEqual({
      email: 'changed@example.com',
      adminId: '7',
      familyId: uuid(1)
    })
  })

  it("does not let a claim named familyId win on a rotation either: the lineage is the session's", async () => {
    const { fake, env } = setup()
    const { session } = await resolved(fake, env)

    const tokens = await rotateSession(
      fake,
      keys,
      { session: { ...session, claims: { email: 'a@x.it', familyId: 'evil', adminId: 'evil' } } },
      env
    )

    expect(unsealed(fake, keys.session(`access:${tokens.accessToken}`))).toEqual({
      email: 'a@x.it',
      adminId: '7',
      familyId: uuid(1)
    })
  })

  it('deletes the access key once when the presented token names it', async () => {
    const { fake, env } = setup()
    const { session, accessToken, accessKey } = await resolved(fake, env)

    fake.calls = []
    await rotateSession(fake, keys, { session, presentedAccessToken: accessToken }, env)

    expect(fake.calls.filter(([command, key]) => command === 'del' && key === accessKey)).toHaveLength(1)
  })

  it('deletes a presented access token that is not the one the refresh session names', async () => {
    const { fake, env } = setup()
    const { session, accessKey, refreshKey } = await resolved(fake, env)
    const stale = keys.session('access:stale')

    fake.seedHash(stale, { adminId: '7' })
    fake.calls = []
    await rotateSession(fake, keys, { session, presentedAccessToken: 'access:stale' }, env)

    const deletes = fake.calls.filter(([command]) => command === 'del')

    expect(deletes).toEqual([
      ['del', accessKey],
      ['del', stale],
      ['del', refreshKey]
    ])
    expect(fake.hash(stale)).toBeUndefined()
  })

  describe('the lineage meter', () => {
    it('refuses the twenty-first pair in an hour before anything is minted, and gives the claim back', async () => {
      const { fake, env } = setup()
      const { session, refreshToken, refreshKey } = await resolved(fake, env)

      fake.seedString(keys.rateLimit('refresh:family', uuid(1)), '20')
      fake.calls = []

      await expect(rotateSession(fake, keys, { session }, env)).rejects.toBeInstanceOf(RateLimitError)
      expect(fake.commands).not.toContain('hSet')
      expect(fake.calls.filter(([command]) => command === 'del')).toEqual([['del', keys.refreshClaim(refreshToken)]])
      expect(fake.hash(refreshKey)).toBeDefined()
    })

    it('answers the next attempt with the same refusal, never with a race nobody is running', async () => {
      const { fake, env } = setup()
      const { session, refreshToken } = await resolved(fake, env)

      fake.seedString(keys.rateLimit('refresh:family', uuid(1)), '20')

      await expect(rotateSession(fake, keys, { session }, env)).rejects.toBeInstanceOf(RateLimitError)

      const again = await resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)

      await expect(rotateSession(fake, keys, { session: again }, env)).rejects.toBeInstanceOf(RateLimitError)
    })

    it('answers with the refusal when giving the claim back fails', async () => {
      const { fake, env } = setup()
      const { session } = await resolved(fake, env)

      fake.seedString(keys.rateLimit('refresh:family', uuid(1)), '20')
      fake.failOn('del')

      await expect(rotateSession(fake, keys, { session }, env)).rejects.toBeInstanceOf(RateLimitError)
    })

    it('lets the twentieth through', async () => {
      const { fake, env } = setup()
      const { session } = await resolved(fake, env)

      fake.seedString(keys.rateLimit('refresh:family', uuid(1)), '19')

      await expect(rotateSession(fake, keys, { session }, env)).resolves.toEqual({ accessToken: uuid(4), refreshToken: uuid(5) })
    })
  })

  describe('a failure part-way', () => {
    it.each([
      ['the new access hash', 'hSet', 1, true],
      ['the new refresh hash', 'hSet', 2, true],
      ['the index', 'hSet', 3, true],
      ['the tombstone', 'hSet', 4, true],
      ['the family set', 'sAdd', 1, true],
      ['the retirement of the old access half', 'del', 1, true],
      // The old access half is already gone by then: harmless, the client refreshes again with the refresh token that is left.
      ['the deletion of the old refresh key', 'del', 2, false]
    ] as const)(
      'before the old refresh key is deleted (%s) leaves the old session, no new one and no claim',
      async (_name, command, nth, accessAlive) => {
        const { fake, env } = setup()
        const { session, refreshToken, refreshKey, accessKey } = await resolved(fake, env)

        fake.failOn(command, nth)

        await expect(rotateSession(fake, keys, { session }, env)).rejects.toThrow('injected failure')

        expect(fake.hash(refreshKey)).toBeDefined()
        expect(fake.hash(accessKey) !== undefined).toBe(accessAlive)
        expect(fake.hash(keys.session(`access:${uuid(4)}`))).toBeUndefined()
        expect(fake.hash(keys.session(`refresh:${uuid(5)}`))).toBeUndefined()
        expect(fake.value(keys.refreshClaim(refreshToken))).toBeUndefined()
      }
    )

    it('after the old refresh key is deleted answers the new pair: the caller has nothing else left', async () => {
      const { fake, env } = setup()
      const { session, refreshToken, refreshKey } = await resolved(fake, env)

      fake.failOn('hDel')

      await expect(rotateSession(fake, keys, { session }, env)).resolves.toEqual({ accessToken: uuid(4), refreshToken: uuid(5) })

      expect(fake.hash(refreshKey)).toBeUndefined()
      expect(fake.hash(keys.session(`access:${uuid(4)}`))).toBeDefined()
      expect(fake.hash(keys.session(`refresh:${uuid(5)}`))).toBeDefined()
      // the old token is consumed, so its claim has nothing left to guard and is not touched
      expect(fake.value(keys.refreshClaim(refreshToken))).toBe('1')
    })
  })

  describe('a session that was ended after it was resolved', () => {
    it.each([
      ['sign out everywhere or a password change', (fake: FakeRedis) => revokeAllSessions(fake, keys, '7')],
      ['a family revocation', (fake: FakeRedis) => revokeSessionFamily(fake, keys, uuid(1))],
      ['a deletion of the refresh key alone', (fake: FakeRedis) => fake.del(keys.session(`refresh:${uuid(3)}`))]
    ])('by %s gets no successor: refused as missing, the new pair deleted', async (_name, revoke) => {
      const { fake, env } = setup()
      const { session, refreshKey } = await resolved(fake, env)

      await revoke(fake)

      const error = await rotateSession(fake, keys, { session }, env).catch((e: unknown) => e)

      expect(error).toBeInstanceOf(RefreshRefusedError)
      expect(error).toMatchObject({ reason: 'missing', familyId: undefined, adminId: undefined })
      expect(fake.hash(refreshKey)).toBeUndefined()
      expect(fake.hash(keys.session(`access:${uuid(4)}`))).toBeUndefined()
      expect(fake.hash(keys.session(`refresh:${uuid(5)}`))).toBeUndefined()
    })

    it('between the write of the new pair and the deletion of the old key gets no successor either', async () => {
      const { fake, env } = setup()
      const { session, refreshKey } = await resolved(fake, env)

      // the first `del` of the rotation retires the old access half: the revocation takes the refresh key just before it
      fake.beforeCall('del', 1, () => void fake.del(refreshKey))

      await expect(rotateSession(fake, keys, { session }, env)).rejects.toMatchObject({ reason: 'missing' })
      expect(fake.hash(keys.session(`access:${uuid(4)}`))).toBeUndefined()
      expect(fake.hash(keys.session(`refresh:${uuid(5)}`))).toBeUndefined()
    })
  })

  it('uses the system clock, uuids and access lifetime when given no env', async () => {
    const fake = new FakeRedis()

    fake.now = Date.now()

    const session: ResolvedSession = {
      adminId: '7',
      familyId: 'fam',
      originalLogin: String(Date.now()),
      sessionCapDays: '1',
      accessKey: 'old-access',
      refreshToken: 'refresh:old',
      claims: CLAIMS
    }

    fake.seedHash(keys.session('refresh:old'), { adminId: '7' })

    const tokens = await rotateSession(fake, keys, { session })
    const accessTtl = fake.ttlOf(keys.session(`access:${tokens.accessToken}`)) ?? 0

    expect(tokens.accessToken).toMatch(UUID_V4)
    expect(tokens.refreshToken).toMatch(UUID_V4)
    expect(accessTtl).toBeGreaterThanOrEqual(1800)
    expect(accessTtl).toBeLessThanOrEqual(5400)
  })
})

/** The access hash a rotation of the first login writes: the fresh claims, the account, and the lineage of the login. */
const freshAccessHash = { ...freshClaims, adminId: '7', familyId: uuid(1) }

describe('a whole session, end to end', () => {
  it('rotates once, lets the new token rotate again, and treats the first token as a lost race and then as theft', async () => {
    const { fake, env } = setup()
    const { session, refreshToken, refreshKey } = await resolved(fake, env)
    const second = await rotateSession(fake, keys, { session }, env)
    const secondToken = `refresh:${second.refreshToken}`

    // the lost race: the old token is told to retry, and nothing is revoked
    fake.advance(2000)
    await expect(resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env)).rejects.toBeInstanceOf(
      RefreshRaceRetryError
    )
    expect(fake.hash(keys.session(secondToken))).toBeDefined()

    // the new token carries on
    const third = await rotateSession(
      fake,
      keys,
      { session: await resolveRefreshSession(fake, keys, { refreshToken: secondToken, readClaims: readFresh }, env) },
      env
    )

    expect(fake.hash(keys.session(`refresh:${third.refreshToken}`))).toBeDefined()
    expect(fake.hash(refreshKey)).toBeUndefined()

    // the replay, after the window: the whole lineage goes, the newest pair included
    fake.advance(20_000)

    const error = await resolveRefreshSession(fake, keys, { refreshToken, readClaims: readFresh }, env).catch((e: unknown) => e)

    expect(error).toMatchObject({ reason: 'replayed', familyId: uuid(1), adminId: '7', revoked: true })
    expect(fake.hash(keys.session(`refresh:${third.refreshToken}`))).toBeUndefined()
    expect(fake.hash(keys.session(`access:${third.accessToken}`))).toBeUndefined()
  })
})
