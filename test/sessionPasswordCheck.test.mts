import { describe, expect, it } from 'vitest'

import { createKeyspace } from '../src/session/keyspace.mts'
import { hasRecentPasswordCheck, PASSWORD_CHECK_SECONDS, stampPasswordCheck } from '../src/session/passwordCheck.mts'
import { FakeRedis } from './support/fakeRedis.mts'
import { TEST_SIGNER } from './support/sessionKeys.mts'

const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)
const NOW = 1_700_000_000_000
const WINDOW = PASSWORD_CHECK_SECONDS * 1000

describe('the window', () => {
  it('is ten minutes', () => {
    expect(PASSWORD_CHECK_SECONDS).toBe(600)
  })
})

describe('stampPasswordCheck', () => {
  it('writes the time into one hash of the login and gives it the window as its TTL, in that order', async () => {
    const fake = new FakeRedis()

    await stampPasswordCheck(fake, keys, 'fam-1', NOW)

    expect(fake.calls).toEqual([
      ['hSet', keys.passwordCheck('fam-1'), { at: String(NOW) }],
      ['expire', keys.passwordCheck('fam-1'), 600]
    ])
    expect(fake.ttlOf(keys.passwordCheck('fam-1'))).toBe(600)
  })

  it('refuses a login id that is not plain, before it touches Redis', async () => {
    const fake = new FakeRedis()

    await expect(stampPasswordCheck(fake, keys, 'a:b', NOW)).rejects.toThrow('An account or lineage id')
    expect(fake.calls).toEqual([])
  })
})

describe('hasRecentPasswordCheck', () => {
  async function stampedAt(at: number): Promise<FakeRedis> {
    const fake = new FakeRedis()

    await stampPasswordCheck(fake, keys, 'fam-1', at)
    fake.calls.length = 0

    return fake
  }

  it('reads the one field of the login, and nothing else', async () => {
    const fake = await stampedAt(NOW)

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW + 1000)).toBe(true)
    expect(fake.calls).toEqual([['hGet', keys.passwordCheck('fam-1'), 'at']])
  })

  it.each([
    ['the moment it was typed', 0, true],
    ['a minute later', 60_000, true],
    ['at the last millisecond of the window', WINDOW, true],
    ['one millisecond after the window', WINDOW + 1, false],
    ['an hour later', 3_600_000, false]
  ])('answers %s: %s', async (_name, later, expected) => {
    const fake = await stampedAt(NOW)

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW + later)).toBe(expected)
  })

  it('answers false for a login that never typed it, and for another login', async () => {
    const fake = await stampedAt(NOW)

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-2', NOW)).toBe(false)
    expect(await hasRecentPasswordCheck(new FakeRedis(), keys, 'fam-1', NOW)).toBe(false)
  })

  it('answers false for a stamp from the future: a clock that went back is not "lately"', async () => {
    const fake = await stampedAt(NOW + 1)

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW)).toBe(false)
  })

  // `Number` also reads these as the time that was meant: a stored text that is not a plain integer is refused before it is read.
  it.each([`${NOW}.0`, ` ${NOW}`, `${NOW} `, `+${NOW}`, `${NOW}e0`, `0x${NOW.toString(16)}`, `${NOW}x`, `x${NOW}`])(
    'answers false for %j, which Number reads as the time',
    async (value) => {
      const fake = new FakeRedis()

      fake.seedHash(keys.passwordCheck('fam-1'), { at: value })

      expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW)).toBe(false)
    }
  )

  it.each(['', 'abc', '12x', '-5', '1.5', ' 5', '5 ', '1e3', '0x10'])(
    'answers false for a stored value of %j',
    async (value) => {
      const fake = new FakeRedis()

      fake.seedHash(keys.passwordCheck('fam-1'), { at: value })

      expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW)).toBe(false)
    }
  )

  it('answers false for a hash with no `at` field', async () => {
    const fake = new FakeRedis()

    fake.seedHash(keys.passwordCheck('fam-1'), { other: String(NOW) })

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW)).toBe(false)
  })

  it('answers false for a stamp whose TTL ran out: the key is gone', async () => {
    const fake = await stampedAt(NOW)

    fake.advance((PASSWORD_CHECK_SECONDS + 1) * 1000)

    expect(await hasRecentPasswordCheck(fake, keys, 'fam-1', NOW + WINDOW + 1000)).toBe(false)
  })
})
