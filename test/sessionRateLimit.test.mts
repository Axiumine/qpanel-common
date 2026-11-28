import { describe, expect, it, vi } from 'vitest'

import { RateLimitError } from '../src/session/errors.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import { assertUnderRateLimit, RATE_LIMITS, type RateLimitPolicy } from '../src/session/rateLimit.mts'
import { FakeRedis } from './support/fakeRedis.mts'

const keys = createKeyspace('qpanel_dev:')
const policy: RateLimitPolicy = { bucket: 'b', limit: 3, windowSeconds: 60 }

describe('RATE_LIMITS', () => {
  it('holds the decided ceilings and windows', () => {
    expect(RATE_LIMITS).toEqual({
      loginIp: { bucket: 'login:ip', limit: 20, windowSeconds: 900 },
      loginEmail: { bucket: 'login:email', limit: 50, windowSeconds: 3600 },
      refreshToken: { bucket: 'refresh:token', limit: 20, windowSeconds: 60 },
      refreshFamily: { bucket: 'refresh:family', limit: 20, windowSeconds: 3600 },
      revealSecret: { bucket: 'reveal', limit: 30, windowSeconds: 60 },
      setup: { bucket: 'setup', limit: 10, windowSeconds: 3600 },
      emailChange: { bucket: 'email-change', limit: 5, windowSeconds: 3600 },
      passwordChange: { bucket: 'password-change', limit: 10, windowSeconds: 3600 },
      emailConfirm: { bucket: 'email-confirm', limit: 20, windowSeconds: 3600 }
    })
  })

  it('never has a bucket that is a prefix of another', () => {
    const buckets = Object.values(RATE_LIMITS).map((entry) => entry.bucket)

    for (const a of buckets) for (const b of buckets) if (a !== b) expect(b.startsWith(`${a}:`)).toBe(false)
  })
})

describe('assertUnderRateLimit', () => {
  it('arms the window on the first hit and skips the TTL read', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    await assertUnderRateLimit(fake, keys, policy, 'who')

    expect(fake.calls).toEqual([
      ['incr', key],
      ['expire', key, 60]
    ])
    expect(fake.ttlOf(key)).toBe(60)
  })

  it('only counts afterwards when the window is already armed', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    await assertUnderRateLimit(fake, keys, policy, 'who')
    fake.calls = []
    await assertUnderRateLimit(fake, keys, policy, 'who')

    expect(fake.calls).toEqual([
      ['incr', key],
      ['ttl', key]
    ])
  })

  it('repairs a counter that lost its EXPIRE', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    fake.seedString(key, '1')
    await assertUnderRateLimit(fake, keys, policy, 'who')

    expect(fake.calls).toEqual([
      ['incr', key],
      ['ttl', key],
      ['expire', key, 60]
    ])
  })

  it('leaves a counter alone when its TTL is zero', async () => {
    const expire = vi.fn().mockResolvedValue(1)
    const store = { incr: vi.fn().mockResolvedValue(2), ttl: vi.fn().mockResolvedValue(0), expire }

    await assertUnderRateLimit(store, keys, policy, 'who')

    expect(expire).not.toHaveBeenCalled()
  })

  it('lets exactly `limit` hits through and refuses the next', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < 3; i++) await assertUnderRateLimit(fake, keys, policy, 'who')

    await expect(assertUnderRateLimit(fake, keys, policy, 'who')).rejects.toBeInstanceOf(RateLimitError)
  })

  it('arms the window before it refuses', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    await expect(assertUnderRateLimit(fake, keys, { bucket: 'b', limit: 0, windowSeconds: 60 }, 'who')).rejects.toBeInstanceOf(
      RateLimitError
    )
    expect(fake.ttlOf(key)).toBe(60)
  })

  it('counts each identity and each bucket on its own', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < 3; i++) await assertUnderRateLimit(fake, keys, policy, 'who')

    await assertUnderRateLimit(fake, keys, policy, 'someone-else')
    await assertUnderRateLimit(fake, keys, { ...policy, bucket: 'other' }, 'who')
    await expect(assertUnderRateLimit(fake, keys, policy, 'who')).rejects.toBeInstanceOf(RateLimitError)
  })

  it('starts a new window once the old one has expired', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < 3; i++) await assertUnderRateLimit(fake, keys, policy, 'who')
    fake.advance(61_000)

    await expect(assertUnderRateLimit(fake, keys, policy, 'who')).resolves.toBeUndefined()
  })

  it('never puts the identity in a key', async () => {
    const fake = new FakeRedis()

    await assertUnderRateLimit(fake, keys, policy, 'secret-address@example.com')

    expect(fake.keys().join()).not.toContain('secret-address')
  })
})
