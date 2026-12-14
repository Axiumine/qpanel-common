import { describe, expect, it, vi } from 'vitest'

import { RateLimitError } from '../src/session/errors.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import {
  assertBelowRateLimit,
  assertUnderRateLimit,
  clearRateLimit,
  networkIdentity,
  pairIdentity,
  RATE_LIMITS,
  type RateLimitPolicy,
  recordRateLimitHit
} from '../src/session/rateLimit.mts'
import { FakeRedis } from './support/fakeRedis.mts'
import { TEST_SIGNER } from './support/sessionKeys.mts'

const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)
const policy: RateLimitPolicy = { bucket: 'b', limit: 3, windowSeconds: 60 }

describe('RATE_LIMITS', () => {
  it('holds the decided ceilings and windows', () => {
    expect(RATE_LIMITS).toEqual({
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

describe('recordRateLimitHit', () => {
  it('counts a hit and arms the window on the first one, as assertUnderRateLimit does, and refuses nothing', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    for (let i = 0; i < 5; i++) await recordRateLimitHit(fake, keys, policy, 'who')

    expect(fake.value(key)).toBe('5')
    expect(fake.calls.slice(0, 2)).toEqual([
      ['incr', key],
      ['expire', key, 60]
    ])
    expect(fake.commands.filter((command) => command === 'expire')).toHaveLength(1)
  })

  it('repairs a counter that lost its EXPIRE', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    fake.seedString(key, '2')
    await recordRateLimitHit(fake, keys, policy, 'who')

    expect(fake.ttlOf(key)).toBe(60)
  })
})

describe('assertBelowRateLimit', () => {
  it('reads one key, counts nothing, and lets an identity with no counter through', async () => {
    const fake = new FakeRedis()
    const key = keys.rateLimit('b', 'who')

    await expect(assertBelowRateLimit(fake, keys, policy, 'who')).resolves.toBeUndefined()

    expect(fake.calls).toEqual([['get', key]])
    expect(fake.value(key)).toBeUndefined()
  })

  it('lets `limit` recorded hits through minus one, and refuses from `limit` on', async () => {
    const fake = new FakeRedis()

    for (let hits = 0; hits < 3; hits++) {
      await expect(assertBelowRateLimit(fake, keys, policy, 'who')).resolves.toBeUndefined()
      await recordRateLimitHit(fake, keys, policy, 'who')
    }

    await expect(assertBelowRateLimit(fake, keys, policy, 'who')).rejects.toBeInstanceOf(RateLimitError)
    await recordRateLimitHit(fake, keys, policy, 'who')
    await expect(assertBelowRateLimit(fake, keys, policy, 'who')).rejects.toBeInstanceOf(RateLimitError)
  })

  it('answers each identity and each bucket on its own, and a new window once the old one has expired', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < 3; i++) await recordRateLimitHit(fake, keys, policy, 'who')

    await expect(assertBelowRateLimit(fake, keys, policy, 'someone-else')).resolves.toBeUndefined()
    await expect(assertBelowRateLimit(fake, keys, { ...policy, bucket: 'other' }, 'who')).resolves.toBeUndefined()
    fake.advance(61_000)
    await expect(assertBelowRateLimit(fake, keys, policy, 'who')).resolves.toBeUndefined()
  })

  it('reads a ceiling of zero as refused at once', async () => {
    await expect(
      assertBelowRateLimit(new FakeRedis(), keys, { bucket: 'b', limit: 0, windowSeconds: 60 }, 'who')
    ).rejects.toBeInstanceOf(RateLimitError)
  })

  it('treats a counter that is not a number as no hits, not as a refusal', async () => {
    const fake = new FakeRedis()

    fake.seedString(keys.rateLimit('b', 'who'), 'garbage')

    await expect(assertBelowRateLimit(fake, keys, policy, 'who')).resolves.toBeUndefined()
  })
})

describe('clearRateLimit', () => {
  it('deletes the counter of one identity with one command, and leaves the others', async () => {
    const fake = new FakeRedis()

    await recordRateLimitHit(fake, keys, policy, 'who')
    await recordRateLimitHit(fake, keys, policy, 'other')
    fake.calls = []
    await clearRateLimit(fake, keys, policy, 'who')

    expect(fake.calls).toEqual([['del', keys.rateLimit('b', 'who')]])
    expect(fake.value(keys.rateLimit('b', 'who'))).toBeUndefined()
    expect(fake.value(keys.rateLimit('b', 'other'))).toBe('1')
  })
})

describe('the login limits, together', () => {
  const email = 'admin@example.test'
  const attacker = networkIdentity('192.168.0.50')
  const admin = networkIdentity('192.168.0.10')

  /** What the login does around a password check that fails: the three reads, then the three counts. */
  async function failedLogin(fake: FakeRedis, address: string): Promise<void> {
    await assertBelowRateLimit(fake, keys, RATE_LIMITS.loginFailure, pairIdentity(email, address))
    await assertBelowRateLimit(fake, keys, RATE_LIMITS.loginGlobal, email)
    await recordRateLimitHit(fake, keys, RATE_LIMITS.loginFailure, pairIdentity(email, address))
    await recordRateLimitHit(fake, keys, RATE_LIMITS.loginGlobal, email)
  }

  it('lets one host refuse itself, never the admin on another host', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < RATE_LIMITS.loginFailure.limit; i++) await failedLogin(fake, attacker)

    await expect(failedLogin(fake, attacker)).rejects.toBeInstanceOf(RateLimitError)
    await expect(failedLogin(fake, admin)).resolves.toBeUndefined()
  })

  it('caps the guesses of many hosts together, per email, without touching another email', async () => {
    const fake = new FakeRedis()

    for (let i = 0; i < RATE_LIMITS.loginGlobal.limit; i++) {
      await recordRateLimitHit(fake, keys, RATE_LIMITS.loginGlobal, email)
    }

    await expect(failedLogin(fake, admin)).rejects.toBeInstanceOf(RateLimitError)
    await expect(assertBelowRateLimit(fake, keys, RATE_LIMITS.loginGlobal, 'someone@example.test')).resolves.toBeUndefined()
  })
})

describe('pairIdentity', () => {
  it('is one value per ordered pair: no two pairs, however they are cut, share one', () => {
    const identities = [
      pairIdentity('a', 'b'),
      pairIdentity('b', 'a'),
      pairIdentity('a b', 'c'),
      pairIdentity('a', 'b c'),
      pairIdentity('a"', ',"b'),
      pairIdentity('a', '"],["b'),
      pairIdentity('', 'ab'),
      pairIdentity('ab', '')
    ]

    expect(new Set(identities).size).toBe(identities.length)
    expect(pairIdentity('a', 'b')).toBe(pairIdentity('a', 'b'))
  })
})

describe('networkIdentity', () => {
  it.each([
    ['an IPv4 address', '192.0.2.7', '192.0.2.7'],
    ['an IPv4 address of a LAN', '10.0.0.1', '10.0.0.1'],
    ['no address at all', 'unknown', 'unknown'],
    ['something that is not an address', 'not:an:address', 'not:an:address'],
    ['an address with too many groups', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8:9'],
    ['an address with two ::', '1::2::3', '1::2::3'],
    ['an address with a group too long', '12345::1', '12345::1'],
    ['an address with a dotted tail that is not one', '::ffff:1.2.3', '::ffff:1.2.3'],
    ['a full IPv6 address', '2001:0db8:0000:0001:aaaa:bbbb:cccc:dddd', '2001:db8:0:1::/64'],
    ['the same address, compressed', '2001:db8:0:1:aaaa:bbbb:cccc:dddd', '2001:db8:0:1::/64'],
    ['an address that is all prefix', '2001:db8:0:1::', '2001:db8:0:1::/64'],
    ['an address with :: inside the prefix', '2001:db8::1', '2001:db8:0:0::/64'],
    ['an address that starts with ::', '::2:3:4:5:6:7:8', '0:2:3:4::/64'],
    ['upper-case letters', '2001:DB8:0:1::5', '2001:db8:0:1::/64'],
    ['a zone id', 'fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['the loopback address', '::1', '0:0:0:0::/64'],
    ['the unspecified address', '::', '0:0:0:0::/64'],
    ['an address that ends in ::', '1::', '1:0:0:0::/64'],
    // The groups after the :: reach the first four when few zeros stand between: the zeros are counted from both sides.
    ['a :: that stands for two groups, after one', '1::5:6:7:8:9', '1:0:0:5::/64'],
    ['a :: that stands for two groups, at the start', '::5:6:7:8:9:a', '0:0:5:6::/64'],
    ['a :: that stands for three groups, after two', '1:2::6:7:8', '1:2:0:0::/64'],
    ['a :: that stands for two groups, after three', '1:2:3::6:7:8', '1:2:3:0::/64'],
    ['a :: that stands for two groups, after two', '1:2::5:6:7:8', '1:2:0:0::/64'],
    ['all eight groups written', '1:2:3:4:5:6:7:8', '1:2:3:4::/64'],
    ['all eight groups, the last of four digits', '1:2:3:4:5:6:7:abcd', '1:2:3:4::/64'],
    ['an address with a dotted tail', '1:2:3:4:5:6:1.2.3.4', '1:2:3:4::/64'],
    ['an IPv4-mapped address', '::ffff:192.168.1.5', '192.168.1.5'],
    ['an IPv4-mapped address in hex', '::ffff:c0a8:105', '192.168.1.5'],
    ['an IPv4-mapped address in full', '0:0:0:0:0:ffff:c0a8:105', '192.168.1.5'],
    ['an address that only looks mapped', '0:0:0:0:1:ffff:c0a8:105', '0:0:0:0::/64']
  ])('turns %s into its identity', (_label, address, expected) => {
    expect(networkIdentity(address)).toBe(expected)
  })

  it('gives every address of one prefix the same identity and two prefixes two', () => {
    expect(networkIdentity('2001:db8:0:1::1')).toBe(networkIdentity('2001:db8:0:1:ffff:ffff:ffff:ffff'))
    expect(networkIdentity('2001:db8:0:1::1')).not.toBe(networkIdentity('2001:db8:0:2::1'))
    expect(networkIdentity('2001:db8:0:1::1')).not.toBe(networkIdentity('2001:db9:0:1::1'))
  })
})
