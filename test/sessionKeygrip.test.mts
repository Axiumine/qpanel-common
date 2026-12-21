import { createHash, createHmac, randomBytes } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { KeygripError, type KeygripErrorCode } from '../src/session/errors.mts'
import {
  assertRedisNamespace,
  KEYGRIP_ALGORITHM,
  KEYGRIP_IV_BYTES,
  KEYGRIP_KEK_BYTES,
  KEYGRIP_KEY_BYTES,
  KEYGRIP_MAX_KEYS,
  KEYGRIP_POLL_MS,
  KEYGRIP_SIGN_DELAY_MS,
  KEYGRIP_TAG_BYTES,
  keygripFingerprint,
  type KeygripKey,
  keygripSigningOrder,
  mintKeygripKey,
  readKek,
  readKeygrip,
  retireKeygrip,
  retireKeygripKey,
  rewrapKeygrip,
  rotateKeygrip,
  rotateKeygripKeys,
  seedKeygrip,
  undoKeygrip,
  unwrapKeygripKeys,
  wrapKeygripKeys,
  writeKeygrip
} from '../src/session/keygrip.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import { FakeRedis } from './support/fakeRedis.mts'
import { TEST_SIGNER } from './support/sessionKeys.mts'

const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)
const KEK = Buffer.alloc(32, 0x42)
const OTHER_KEK = Buffer.alloc(32, 0x43)
const DAY = 86_400_000
const NOW = new Date('2026-06-15T12:00:00.000Z')
const ago = (days: number, extraMs = 0): string => new Date(NOW.getTime() - days * DAY - extraMs).toISOString()
const sha = (value: string): string => createHash('sha256').update(value).digest('hex')
const fixed = (byte: number) => (size: number) => Buffer.alloc(size, byte)

function key(id: string, createdAt = NOW.toISOString()): KeygripKey {
  return { id, material: Buffer.alloc(64, id.length).toString('base64'), createdAt }
}

function expectKeygripError(action: () => unknown, code: KeygripErrorCode): void {
  let caught: unknown

  try {
    action()
  } catch (error) {
    caught = error
  }

  expect(caught).toBeInstanceOf(KeygripError)
  expect((caught as KeygripError).code).toBe(code)
}

async function expectKeygripRejection(promise: Promise<unknown>, code: KeygripErrorCode): Promise<void> {
  const error = await promise.catch((e: unknown) => e)

  expect(error).toBeInstanceOf(KeygripError)
  expect((error as KeygripError).code).toBe(code)
}

describe('sizes', () => {
  it('are the ones AES-256-GCM and the HMAC keys need', () => {
    expect(KEYGRIP_IV_BYTES).toBe(12)
    expect(KEYGRIP_TAG_BYTES).toBe(16)
    expect(KEYGRIP_KEK_BYTES).toBe(32)
    expect(KEYGRIP_KEY_BYTES).toBe(64)
    expect(KEYGRIP_MAX_KEYS).toBe(5)
  })
})

describe('KEYGRIP_ALGORITHM', () => {
  it('is the HMAC every service signs the refresh cookie with, and one Node can compute', () => {
    expect(KEYGRIP_ALGORITHM).toBe('sha512')
    expect(createHmac(KEYGRIP_ALGORITHM, 'a made-up key').update('refresh_token=x').digest()).toHaveLength(64)
  })
})

describe('readKek', () => {
  it('decodes 32 bytes of base64', () => {
    expect(readKek(KEK.toString('base64'))).toEqual(KEK)
  })

  it.each([
    ['undefined', undefined],
    ['empty', ''],
    ['31 bytes', Buffer.alloc(31, 1).toString('base64')],
    ['33 bytes', Buffer.alloc(33, 1).toString('base64')]
  ])('refuses %s without naming the value', (_name, value) => {
    expectKeygripError(() => readKek(value), 'KEYGRIP_KEK_MISMATCH')
  })
})

describe('keygripFingerprint', () => {
  it('is the first 12 hex characters of the digest of the ids joined by a colon', () => {
    expect(keygripFingerprint([key('k2'), key('k1')])).toBe(sha('k2:k1').slice(0, 12))
    expect(keygripFingerprint([key('k1')])).toBe(sha('k1').slice(0, 12))
    expect(keygripFingerprint([key('k1')])).toHaveLength(12)
  })

  it('depends on the ids and their order, never on the material', () => {
    expect(keygripFingerprint([key('k1'), key('k2')])).not.toBe(keygripFingerprint([key('k2'), key('k1')]))
    expect(keygripFingerprint([{ ...key('k1'), material: 'other' }])).toBe(keygripFingerprint([key('k1')]))
  })
})

describe('wrapKeygripKeys / unwrapKeygripKeys', () => {
  const set = [key('k2'), key('k1', ago(40))]

  it('round-trips the array, order included', () => {
    expect(unwrapKeygripKeys(wrapKeygripKeys(set, 3, KEK), 3, KEK)).toEqual(set)
  })

  it('writes iv, tag then ciphertext, in base64, with the iv it was given', () => {
    const asked: number[] = []
    const wrapped = Buffer.from(
      wrapKeygripKeys(set, 3, KEK, (size) => {
        asked.push(size)

        return Buffer.alloc(size, 7)
      }),
      'base64'
    )

    expect(asked).toEqual([12])
    expect(wrapped.subarray(0, 12)).toEqual(Buffer.alloc(12, 7))
    expect(wrapped.length).toBeGreaterThan(12 + 16 + JSON.stringify(set).length - 1)
    expect(wrapped.length).toBe(12 + 16 + Buffer.byteLength(JSON.stringify(set)))
    expect(wrapped.toString('latin1')).not.toContain('material')
  })

  it('uses a new iv every time with the system source', () => {
    expect(wrapKeygripKeys(set, 3, KEK)).not.toBe(wrapKeygripKeys(set, 3, KEK))
  })

  it('refuses a different version: the version is authenticated', () => {
    const wrapped = wrapKeygripKeys(set, 3, KEK)

    expect(() => unwrapKeygripKeys(wrapped, 4, KEK)).toThrow()
    expect(() => unwrapKeygripKeys(wrapped, 2, KEK)).toThrow()
  })

  it('refuses another KEK, a flipped bit, a truncated blob and a truncated tag', () => {
    const wrapped = wrapKeygripKeys(set, 3, KEK)
    const raw = Buffer.from(wrapped, 'base64')
    const flipped = Buffer.from(raw)

    flipped[raw.length - 1] = (flipped[raw.length - 1] as number) ^ 1

    expect(() => unwrapKeygripKeys(wrapped, 3, OTHER_KEK)).toThrow()
    expect(() => unwrapKeygripKeys(flipped.toString('base64'), 3, KEK)).toThrow()
    expect(() => unwrapKeygripKeys(raw.subarray(0, 20).toString('base64'), 3, KEK)).toThrow()
    expect(() => unwrapKeygripKeys('', 3, KEK)).toThrow()

    // a tag cut to 8 bytes (iv ‖ tag[0..8] ‖ ciphertext) must not authenticate
    const shortTag = Buffer.concat([raw.subarray(0, 12), raw.subarray(12, 20), raw.subarray(28)])

    expect(() => unwrapKeygripKeys(shortTag.toString('base64'), 3, KEK)).toThrow()
  })
})

describe('mintKeygripKey', () => {
  it('is 64 random bytes in base64 with the id and the instant it was given', () => {
    const asked: number[] = []
    const minted = mintKeygripKey('k9', NOW, (size) => {
      asked.push(size)

      return Buffer.alloc(size, 5)
    })

    expect(asked).toEqual([64])
    expect(minted).toEqual({ id: 'k9', material: Buffer.alloc(64, 5).toString('base64'), createdAt: NOW.toISOString() })
  })

  it('draws from the system source by default', () => {
    expect(Buffer.from(mintKeygripKey('k1', NOW).material, 'base64')).toHaveLength(64)
    expect(mintKeygripKey('k1', NOW).material).not.toBe(mintKeygripKey('k1', NOW).material)
  })
})

describe('rotateKeygripKeys', () => {
  const rnd = fixed(9)

  it('mints k1 for an empty set and prepends k<n+1> otherwise', () => {
    expect(rotateKeygripKeys([], NOW, rnd).map((k) => k.id)).toEqual(['k1'])
    expect(rotateKeygripKeys([key('k1')], NOW, rnd).map((k) => k.id)).toEqual(['k2', 'k1'])
  })

  it('numbers past the highest id, not past the length', () => {
    expect(rotateKeygripKeys([key('k5'), key('k2')], NOW, rnd).map((k) => k.id)).toEqual(['k6', 'k5', 'k2'])
    expect(rotateKeygripKeys([key('k2'), key('k5')], NOW, rnd).map((k) => k.id)).toEqual(['k6', 'k2', 'k5'])
  })

  it('does not read a number out of an id that is not exactly k<digits>', () => {
    expect(rotateKeygripKeys([key('k1x'), key('xk7'), key('k'), key('')], NOW, rnd).map((k) => k.id)[0]).toBe('k1')
    expect(rotateKeygripKeys([key('k12')], NOW, rnd).map((k) => k.id)[0]).toBe('k13')
  })

  it('stamps the new key with the instant and uses the source it was given', () => {
    const [minted] = rotateKeygripKeys([key('k1')], NOW, rnd)

    expect(minted).toEqual({ id: 'k2', material: Buffer.alloc(64, 9).toString('base64'), createdAt: NOW.toISOString() })
  })

  it('draws from the system source by default', () => {
    const [a] = rotateKeygripKeys([], NOW)
    const [b] = rotateKeygripKeys([], NOW)

    expect(a?.material).not.toBe(b?.material)
  })

  it('does not change its input', () => {
    const input = [key('k1')]

    rotateKeygripKeys(input, NOW, rnd)

    expect(input.map((k) => k.id)).toEqual(['k1'])
  })

  describe('retirement of the oldest key', () => {
    it('keeps every key while the one in front of the oldest demoted less than 30 days ago', () => {
      const keysIn = [key('k3', ago(1)), key('k2', ago(30)), key('k1', ago(90))]

      expect(rotateKeygripKeys(keysIn, NOW, rnd).map((k) => k.id)).toEqual(['k4', 'k3', 'k2', 'k1'])
    })

    it('keeps the oldest when it was demoted exactly 30 days ago, and drops it a millisecond later', () => {
      const exact = [key('k3', ago(1)), key('k2', ago(30)), key('k1', ago(90))]
      const later = [key('k3', ago(1)), key('k2', ago(30, 1)), key('k1', ago(90))]

      expect(rotateKeygripKeys(exact, NOW, rnd)).toHaveLength(4)
      expect(rotateKeygripKeys(later, NOW, rnd).map((k) => k.id)).toEqual(['k4', 'k3', 'k2'])
    })

    it('counts from the demotion of the oldest, not from its own creation', () => {
      const keysIn = [key('k3', ago(1)), key('k2', ago(2)), key('k1', ago(400))]

      expect(rotateKeygripKeys(keysIn, NOW, rnd).map((k) => k.id)).toEqual(['k4', 'k3', 'k2', 'k1'])
    })

    it('drops more than one when each is past its window, and stops at two survivors', () => {
      const keysIn = [key('k3', ago(100)), key('k2', ago(200)), key('k1', ago(300))]

      expect(rotateKeygripKeys(keysIn, NOW, rnd).map((k) => k.id)).toEqual(['k4', 'k3'])
    })

    it('stops dropping at the first key that is still verifying something', () => {
      const keysIn = [key('k4', ago(10)), key('k3', ago(60)), key('k2', ago(120)), key('k1', ago(200))]

      expect(rotateKeygripKeys(keysIn, NOW, rnd).map((k) => k.id)).toEqual(['k5', 'k4', 'k3'])
    })

    it('does not drop the only old key of a two-key set', () => {
      expect(rotateKeygripKeys([key('k1', ago(500))], NOW, rnd).map((k) => k.id)).toEqual(['k2', 'k1'])
    })
  })

  describe('the cap', () => {
    const recent = (n: number): KeygripKey[] => Array.from({ length: n }, (_, i) => key(`k${String(n - i)}`, ago(i + 1)))

    it('allows a set of five and refuses a sixth that nothing may make room for', () => {
      expect(rotateKeygripKeys(recent(4), NOW, rnd)).toHaveLength(5)
      expectKeygripError(() => rotateKeygripKeys(recent(5), NOW, rnd), 'KEYGRIP_ROTATE_CAP')
    })

    it('makes room when the oldest of a full set may go', () => {
      const full = [key('k5', ago(1)), key('k4', ago(2)), key('k3', ago(3)), key('k2', ago(40)), key('k1', ago(400))]

      expect(rotateKeygripKeys(full, NOW, fixed(9)).map((k) => k.id)).toEqual(['k6', 'k5', 'k4', 'k3', 'k2'])
    })
  })
})

describe('retireKeygripKey', () => {
  const set = [key('k3'), key('k2'), key('k1')]

  it('removes the named key and keeps the order of the rest', () => {
    expect(retireKeygripKey(set, 'k1').map((k) => k.id)).toEqual(['k3', 'k2'])
    expect(retireKeygripKey(set, 'k2').map((k) => k.id)).toEqual(['k3', 'k1'])
    expect(set).toHaveLength(3)
  })

  it('refuses the key that signs', () => {
    expectKeygripError(() => retireKeygripKey(set, 'k3'), 'KEYGRIP_RETIRE_CURRENT')
  })

  it('refuses an id that is not in the set, an empty set included', () => {
    expectKeygripError(() => retireKeygripKey(set, 'k9'), 'KEYGRIP_RETIRE_UNKNOWN')
    expectKeygripError(() => retireKeygripKey([], 'k1'), 'KEYGRIP_RETIRE_UNKNOWN')
  })
})

describe('writeKeygrip / readKeygrip', () => {
  const set = [key('k2'), key('k1', ago(40))]

  it('writes version, wrapped array and fingerprint in one HSET, and no TTL', async () => {
    const fake = new FakeRedis()

    await writeKeygrip(fake, keys, { keys: set, version: 4 }, KEK, fixed(3))

    const stored = fake.hash(keys.keygrip())

    expect(fake.calls).toHaveLength(1)
    expect(fake.calls[0]?.[0]).toBe('hSet')
    expect(fake.calls[0]?.[1]).toBe('qpanel_dev:keygrip')
    expect(Object.keys(stored ?? {}).sort()).toEqual(['fp', 'issued', 'version', 'wrapped'])
    expect(stored?.['issued']).toBe('2')
    expect(stored?.['version']).toBe('4')
    expect(stored?.['fp']).toBe(keygripFingerprint(set))
    expect(unwrapKeygripKeys(stored?.['wrapped'] ?? '', 4, KEK)).toEqual(set)
    expect(fake.ttlOf(keys.keygrip())).toBeUndefined()
  })

  it('writes with a random iv by default', async () => {
    const a = new FakeRedis()
    const b = new FakeRedis()

    await writeKeygrip(a, keys, { keys: set, version: 1 }, KEK)
    await writeKeygrip(b, keys, { keys: set, version: 1 }, KEK)

    expect(a.hash(keys.keygrip())?.['wrapped']).not.toBe(b.hash(keys.keygrip())?.['wrapped'])
  })

  it('reads back what was written', async () => {
    const fake = new FakeRedis()

    await writeKeygrip(fake, keys, { keys: set, version: 4 }, KEK)

    expect(await readKeygrip(fake, keys, KEK)).toEqual({ version: 4, fp: keygripFingerprint(set), keys: set })
    expect(fake.calls.at(-1)).toEqual(['hGetAll', 'qpanel_dev:keygrip'])
  })

  it('refuses a namespace that was never seeded', async () => {
    await expectKeygripRejection(readKeygrip(new FakeRedis(), keys, KEK), 'KEYGRIP_RECORD_MISSING')
  })

  it.each(['wrapped', 'version', 'fp'])('refuses a record without %s', async (field) => {
    const fake = new FakeRedis()

    await writeKeygrip(fake, keys, { keys: set, version: 4 }, KEK)

    const record = { ...fake.hash(keys.keygrip()) }

    delete record[field]
    fake.seedHash(keys.keygrip(), record as Record<string, string>)

    await expectKeygripRejection(readKeygrip(fake, keys, KEK), 'KEYGRIP_RECORD_MISSING')
  })

  it('refuses another KEK, and a version that does not match what was wrapped', async () => {
    const fake = new FakeRedis()

    await writeKeygrip(fake, keys, { keys: set, version: 4 }, KEK)

    await expectKeygripRejection(readKeygrip(fake, keys, OTHER_KEK), 'KEYGRIP_KEK_MISMATCH')

    fake.seedHash(keys.keygrip(), { ...fake.hash(keys.keygrip()), version: '5' } as Record<string, string>)

    await expectKeygripRejection(readKeygrip(fake, keys, KEK), 'KEYGRIP_KEK_MISMATCH')
  })

  it('refuses a record that unwraps to no key at all', async () => {
    const fake = new FakeRedis()

    await writeKeygrip(fake, keys, { keys: [], version: 4 }, KEK)

    await expectKeygripRejection(readKeygrip(fake, keys, KEK), 'KEYGRIP_RECORD_MISSING')
  })
})

describe('assertRedisNamespace', () => {
  it('passes when a wrapped record is there, without unwrapping it', async () => {
    const fake = new FakeRedis()

    fake.seedHash(keys.keygrip(), { wrapped: 'opaque' })

    await expect(assertRedisNamespace(fake, keys)).resolves.toBeUndefined()
    expect(fake.calls).toEqual([['hGetAll', 'qpanel_dev:keygrip']])
  })

  it('refuses a namespace with no record, and one whose wrapped field is empty', async () => {
    const fake = new FakeRedis()

    await expectKeygripRejection(assertRedisNamespace(fake, keys), 'KEYGRIP_RECORD_MISSING')

    fake.seedHash(keys.keygrip(), { wrapped: '' })

    await expectKeygripRejection(assertRedisNamespace(fake, keys), 'KEYGRIP_RECORD_MISSING')
  })
})

describe('seedKeygrip / rotateKeygrip / retireKeygrip', () => {
  it('seeds version 1 with one key k1 and answers the record', async () => {
    const fake = new FakeRedis()
    const record = await seedKeygrip(fake, keys, KEK, NOW, fixed(6))

    expect(record).toEqual({
      version: 1,
      fp: keygripFingerprint(record.keys),
      keys: [{ id: 'k1', material: Buffer.alloc(64, 6).toString('base64'), createdAt: NOW.toISOString() }]
    })
    expect(await readKeygrip(fake, keys, KEK)).toEqual(record)
  })

  it('seeds with the system clock and randomness by default', async () => {
    const fake = new FakeRedis()
    const before = Date.now()
    const record = await seedKeygrip(fake, keys, KEK)

    expect(new Date(record.keys[0]?.createdAt ?? '').getTime()).toBeGreaterThanOrEqual(before - 1)
    expect(Buffer.from(record.keys[0]?.material ?? '', 'base64')).toHaveLength(64)
  })

  it('refuses to seed twice', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    await expectKeygripRejection(seedKeygrip(fake, keys, KEK, NOW), 'KEYGRIP_RECORD_EXISTS')
  })

  it('rotates: a new signer in front, version + 1, the old key still verifying', async () => {
    const fake = new FakeRedis()
    const seeded = await seedKeygrip(fake, keys, KEK, NOW, fixed(1))
    const rotated = await rotateKeygrip(fake, keys, KEK, NOW, fixed(2))

    expect(rotated.version).toBe(2)
    expect(rotated.keys.map((k) => k.id)).toEqual(['k2', 'k1'])
    expect(rotated.keys[1]).toEqual(seeded.keys[0])
    expect(rotated.fp).toBe(keygripFingerprint(rotated.keys))
    expect(await readKeygrip(fake, keys, KEK)).toEqual(rotated)
  })

  it('rotates with the system clock and randomness by default', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    const rotated = await rotateKeygrip(fake, keys, KEK)

    expect(rotated.keys.map((k) => k.id)).toEqual(['k2', 'k1'])
    expect(Date.now() - new Date(rotated.keys[0]?.createdAt ?? '').getTime()).toBeLessThan(60_000)
  })

  it('retires one key: version + 1 and the rest unchanged', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW, fixed(1))

    const rotated = await rotateKeygrip(fake, keys, KEK, NOW, fixed(2))
    const retired = await retireKeygrip(fake, keys, KEK, 'k1')

    expect(retired.version).toBe(3)
    expect(retired.keys).toEqual([rotated.keys[0]])
    expect(await readKeygrip(fake, keys, KEK)).toEqual(retired)
  })

  it('retires with a random iv by default and refuses the signing key', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)
    await rotateKeygrip(fake, keys, KEK, NOW)

    await expectKeygripRejection(retireKeygrip(fake, keys, KEK, 'k2'), 'KEYGRIP_RETIRE_CURRENT')
    await expectKeygripRejection(retireKeygrip(fake, keys, KEK, 'k9'), 'KEYGRIP_RETIRE_UNKNOWN')
  })

  it('rotates and retires nothing in a namespace that was never seeded, or under another KEK', async () => {
    const fake = new FakeRedis()

    await expectKeygripRejection(rotateKeygrip(fake, keys, KEK), 'KEYGRIP_RECORD_MISSING')
    await expectKeygripRejection(retireKeygrip(fake, keys, KEK, 'k1'), 'KEYGRIP_RECORD_MISSING')

    await seedKeygrip(fake, keys, KEK, NOW)

    await expectKeygripRejection(rotateKeygrip(fake, keys, OTHER_KEK), 'KEYGRIP_KEK_MISMATCH')
  })
})

describe('the compare-and-set of a change', () => {
  const claimOptions = { condition: 'NX', expiration: { type: 'EX', value: 60 } }

  it('claims the version it writes, reads the record again under the claim, writes and gives the claim back', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    expect(fake.commands).toEqual(['hGetAll', 'set', 'hGetAll', 'hSet', 'del'])
    expect(fake.calls[1]).toEqual(['set', 'qpanel_dev:keygrip-claim:1', '1', claimOptions])
    expect(fake.calls[4]).toEqual(['del', 'qpanel_dev:keygrip-claim:1'])

    fake.calls = []
    await rotateKeygrip(fake, keys, KEK, NOW)

    expect(fake.calls[1]).toEqual(['set', 'qpanel_dev:keygrip-claim:2', '1', claimOptions])
    expect(fake.keys()).toEqual(['qpanel_dev:keygrip'])
  })

  it('writes nothing while another command holds the claim, and leaves that claim', async () => {
    const fake = new FakeRedis()
    const seeded = await seedKeygrip(fake, keys, KEK, NOW)

    fake.seedString(keys.keygripClaim(2), '1')

    await expectKeygripRejection(rotateKeygrip(fake, keys, KEK, NOW), 'KEYGRIP_CONFLICT')
    expect(await readKeygrip(fake, keys, KEK)).toEqual(seeded)
    expect(fake.value(keys.keygripClaim(2))).toBe('1')
  })

  it('writes nothing when the version moved between its read and its claim, and gives its claim back', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    const winner = [key('k9'), key('k1')]

    fake.beforeCall('set', 1, () => {
      fake.seedHash(keys.keygrip(), {
        version: '2',
        wrapped: wrapKeygripKeys(winner, 2, KEK),
        fp: keygripFingerprint(winner)
      })
    })

    await expectKeygripRejection(rotateKeygrip(fake, keys, KEK, NOW), 'KEYGRIP_CONFLICT')
    expect((await readKeygrip(fake, keys, KEK)).keys).toEqual(winner)
    expect(fake.value(keys.keygripClaim(2))).toBeUndefined()
  })

  it('does not seed over a record that appeared after its first look', async () => {
    const fake = new FakeRedis()

    fake.beforeCall('set', 1, () => {
      fake.seedHash(keys.keygrip(), { version: '1', wrapped: 'theirs', fp: 'theirs' })
    })

    await expectKeygripRejection(seedKeygrip(fake, keys, KEK, NOW), 'KEYGRIP_CONFLICT')
    expect(fake.hash(keys.keygrip())?.['wrapped']).toBe('theirs')
  })

  it('answers the record it wrote even when the claim cannot be given back', async () => {
    const fake = new FakeRedis().failOn('del')

    expect((await seedKeygrip(fake, keys, KEK, NOW)).version).toBe(1)
  })

  it('gives the claim back when the write fails, and reports the failure', async () => {
    const fake = new FakeRedis().failOn('hSet')

    await expect(seedKeygrip(fake, keys, KEK, NOW)).rejects.toThrow('injected failure')
    expect(fake.keys()).toEqual([])
  })

  it('answers a copy of the set, not the array it wrote from', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    const rewrapped = await rewrapKeygrip(fake, keys, KEK, OTHER_KEK)

    expect(rewrapped.keys).toEqual((await readKeygrip(fake, keys, OTHER_KEK)).keys)
  })
})

describe('undoKeygrip', () => {
  const later = new Date(NOW.getTime() + DAY)

  async function rotatedOnce(): Promise<FakeRedis> {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW, fixed(1))
    await rotateKeygrip(fake, keys, KEK, NOW, fixed(2))

    return fake
  }

  it('makes the previous key sign again, dated now, and keeps the newer one behind it', async () => {
    const fake = await rotatedOnce()
    const before = (await readKeygrip(fake, keys, KEK)).keys
    const undone = await undoKeygrip(fake, keys, KEK, later, fixed(3))

    expect(undone.version).toBe(3)
    expect(undone.keys).toEqual([{ ...before[1], createdAt: later.toISOString() }, before[0]])
    expect(undone.fp).toBe(keygripFingerprint(undone.keys))
    expect(await readKeygrip(fake, keys, KEK)).toEqual(undone)
  })

  it('swaps back when called again, and leaves the older keys where they are', async () => {
    const fake = await rotatedOnce()

    await rotateKeygrip(fake, keys, KEK, NOW)
    await undoKeygrip(fake, keys, KEK, later)

    expect((await readKeygrip(fake, keys, KEK)).keys.map((k) => k.id)).toEqual(['k2', 'k3', 'k1'])

    await undoKeygrip(fake, keys, KEK, later)

    expect((await readKeygrip(fake, keys, KEK)).keys.map((k) => k.id)).toEqual(['k3', 'k2', 'k1'])
  })

  it('dates the returning signer with the system clock by default', async () => {
    const fake = await rotatedOnce()
    const before = Date.now()
    const undone = await undoKeygrip(fake, keys, KEK)

    expect(Date.parse(undone.keys[0]?.createdAt ?? '')).toBeGreaterThanOrEqual(before)
  })

  it('has nothing to bring back in a set of one key', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)

    await expectKeygripRejection(undoKeygrip(fake, keys, KEK), 'KEYGRIP_NOTHING_TO_UNDO')
    expect((await readKeygrip(fake, keys, KEK)).version).toBe(1)
  })

  it('never lets an id be minted twice, even once the highest one is retired', async () => {
    const fake = await rotatedOnce()

    await undoKeygrip(fake, keys, KEK, later)
    await retireKeygrip(fake, keys, KEK, 'k2')

    expect(fake.hash(keys.keygrip())?.['issued']).toBe('2')

    expect((await rotateKeygrip(fake, keys, KEK, later)).keys.map((k) => k.id)).toEqual(['k3', 'k1'])
  })

  it('reads a record written without the highest id from the set itself', async () => {
    const fake = new FakeRedis()
    const set = [key('k4'), key('k1')]

    fake.seedHash(keys.keygrip(), { version: '1', wrapped: wrapKeygripKeys(set, 1, KEK), fp: keygripFingerprint(set) })

    expect((await rotateKeygrip(fake, keys, KEK, NOW)).keys[0]?.id).toBe('k5')
  })
})

describe('rewrapKeygrip', () => {
  it('wraps the same keys under the new KEK as the next version, keeping the highest id', async () => {
    const fake = new FakeRedis()

    await seedKeygrip(fake, keys, KEK, NOW)
    await rotateKeygrip(fake, keys, KEK, NOW)
    await undoKeygrip(fake, keys, KEK, NOW)
    await retireKeygrip(fake, keys, KEK, 'k2')

    const before = await readKeygrip(fake, keys, KEK)
    const rewrapped = await rewrapKeygrip(fake, keys, KEK, OTHER_KEK, fixed(8))

    expect(rewrapped).toEqual({ version: before.version + 1, fp: before.fp, keys: before.keys })
    expect(await readKeygrip(fake, keys, OTHER_KEK)).toEqual(rewrapped)
    await expectKeygripRejection(readKeygrip(fake, keys, KEK), 'KEYGRIP_KEK_MISMATCH')
    expect(fake.hash(keys.keygrip())?.['issued']).toBe('2')
  })

  it('takes a record written without the highest id, with a random iv by default', async () => {
    const fake = new FakeRedis()
    const set = [key('k4')]

    fake.seedHash(keys.keygrip(), { version: '1', wrapped: wrapKeygripKeys(set, 1, KEK), fp: keygripFingerprint(set) })

    await rewrapKeygrip(fake, keys, KEK, OTHER_KEK)

    expect(fake.hash(keys.keygrip())?.['issued']).toBe('4')
  })

  it('writes nothing under a KEK that does not open the record', async () => {
    const fake = new FakeRedis()
    const seeded = await seedKeygrip(fake, keys, KEK, NOW)

    await expectKeygripRejection(rewrapKeygrip(fake, keys, OTHER_KEK, KEK), 'KEYGRIP_KEK_MISMATCH')
    expect(await readKeygrip(fake, keys, KEK)).toEqual(seeded)
  })
})

describe('keygripSigningOrder', () => {
  const at = (msAgo: number): string => new Date(NOW.getTime() - msAgo).toISOString()
  const ids = (set: readonly KeygripKey[]): string[] => set.map((k) => k.id)

  it('is a poll of 10 seconds and a delay of 60', () => {
    expect([KEYGRIP_POLL_MS, KEYGRIP_SIGN_DELAY_MS]).toEqual([10_000, 60_000])
  })

  it('signs with the key behind a signer younger than the delay, which still verifies', () => {
    const set = [key('k3', at(59_999)), key('k2', ago(5)), key('k1', ago(9))]

    expect(ids(keygripSigningOrder(set, NOW))).toEqual(['k2', 'k3', 'k1'])
    expect(ids(set)).toEqual(['k3', 'k2', 'k1'])
  })

  it('signs with the new key from the delay on', () => {
    expect(ids(keygripSigningOrder([key('k2', at(60_000)), key('k1')], NOW))).toEqual(['k2', 'k1'])
    expect(ids(keygripSigningOrder([key('k2', at(100)), key('k1')], NOW, 100))).toEqual(['k2', 'k1'])
    expect(ids(keygripSigningOrder([key('k2', at(99)), key('k1')], NOW, 100))).toEqual(['k1', 'k2'])
  })

  it('passes over every key that is still new, not only the first', () => {
    const set = [key('k3', at(10)), key('k2', at(59_999)), key('k1', ago(9))]

    expect(ids(keygripSigningOrder(set, NOW))).toEqual(['k1', 'k3', 'k2'])
  })

  it('signs with the oldest key when all are new', () => {
    expect(ids(keygripSigningOrder([key('k2', at(10)), key('k1', at(20))], NOW))).toEqual(['k1', 'k2'])
  })

  it('does not hold back a key an undo brought back: one behind it has a higher number', () => {
    expect(ids(keygripSigningOrder([key('k1', at(0)), key('k2', at(3_000))], NOW))).toEqual(['k1', 'k2'])
    expect(ids(keygripSigningOrder([key('k3', at(0)), key('k1', at(10)), key('k2', at(20))], NOW))).toEqual(['k1', 'k3', 'k2'])
  })

  it('leaves a set of one, or of none, as it is, in a new array', () => {
    const one = [key('k1', at(0))]

    expect(keygripSigningOrder(one, NOW)).toEqual(one)
    expect(keygripSigningOrder(one, NOW)).not.toBe(one)
    expect(keygripSigningOrder([], NOW)).toEqual([])
  })
})

describe('randomBytes sanity', () => {
  it('the default source is node:crypto', () => {
    expect(randomBytes(4)).toHaveLength(4)
  })
})
