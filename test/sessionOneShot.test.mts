import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { createKeyspace } from '../src/session/keyspace.mts'
import {
  checkSetupToken,
  deleteEmailChangeToken,
  deleteSetupToken,
  EMAIL_CHANGE_TTL_SECONDS,
  generateOneShotToken,
  issueEmailChangeToken,
  issueSetupToken,
  ONE_SHOT_TOKEN_BYTES,
  readEmailChangeToken,
  SETUP_TOKEN_TTL_SECONDS
} from '../src/session/oneShotTokens.mts'
import { FakeRedis } from './support/fakeRedis.mts'
import { TEST_SIGNER } from './support/sessionKeys.mts'

const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)
const sha = (value: string): string => createHash('sha256').update(value).digest('hex')
const fixed = (byte: number) => (size: number) => Buffer.alloc(size, byte)

describe('constants', () => {
  it('holds the decided lifetimes and size', () => {
    expect(SETUP_TOKEN_TTL_SECONDS).toBe(604_800)
    expect(EMAIL_CHANGE_TTL_SECONDS).toBe(86_400)
    expect(ONE_SHOT_TOKEN_BYTES).toBe(32)
  })
})

describe('generateOneShotToken', () => {
  it('is 32 random bytes as base64url', () => {
    const asked: number[] = []
    const token = generateOneShotToken((size) => {
      asked.push(size)

      return Buffer.alloc(size, 0xff)
    })

    expect(asked).toEqual([32])
    expect(token).toBe(`${'_'.repeat(42)}8`)
  })

  it('differs between calls with the system source and is URL-safe', () => {
    const a = generateOneShotToken()
    const b = generateOneShotToken()

    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(a).not.toBe(b)
  })
})

describe('setup token', () => {
  it('stores the digest with a TTL and answers the raw token', async () => {
    const fake = new FakeRedis()
    const token = await issueSetupToken(fake, keys, fixed(1))

    expect(token).toBe(Buffer.alloc(32, 1).toString('base64url'))
    expect(fake.calls).toEqual([['set', 'qpanel_dev:setup-token', sha(token), { expiration: { type: 'EX', value: 604_800 } }]])
    expect(fake.value('qpanel_dev:setup-token')).toBe(sha(token))
    expect(fake.ttlOf('qpanel_dev:setup-token')).toBe(604_800)
  })

  it('mints a random token by default', async () => {
    const fake = new FakeRedis()

    expect(await issueSetupToken(fake, keys)).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('accepts the token and only the token, without consuming it', async () => {
    const fake = new FakeRedis()
    const token = await issueSetupToken(fake, keys, fixed(2))

    expect(await checkSetupToken(fake, keys, token)).toBe(true)
    expect(await checkSetupToken(fake, keys, token)).toBe(true)
    expect(await checkSetupToken(fake, keys, `${token}x`)).toBe(false)
    expect(await checkSetupToken(fake, keys, '')).toBe(false)
    expect(await checkSetupToken(fake, keys, sha(token))).toBe(false)
  })

  it('never matches when there is none', async () => {
    const fake = new FakeRedis()

    expect(await checkSetupToken(fake, keys, 'anything')).toBe(false)
  })

  it('replaces the previous token: only the latest works', async () => {
    const fake = new FakeRedis()
    const first = await issueSetupToken(fake, keys, fixed(3))
    const second = await issueSetupToken(fake, keys, fixed(4))

    expect(await checkSetupToken(fake, keys, first)).toBe(false)
    expect(await checkSetupToken(fake, keys, second)).toBe(true)
  })

  it('expires with its TTL', async () => {
    const fake = new FakeRedis()
    const token = await issueSetupToken(fake, keys, fixed(5))

    fake.advance(604_801_000)

    expect(await checkSetupToken(fake, keys, token)).toBe(false)
  })

  it('is deleted once the admin exists', async () => {
    const fake = new FakeRedis()
    const token = await issueSetupToken(fake, keys, fixed(6))

    fake.calls = []
    await deleteSetupToken(fake, keys)

    expect(fake.calls).toEqual([['del', 'qpanel_dev:setup-token']])
    expect(await checkSetupToken(fake, keys, token)).toBe(false)
  })
})

describe('email-change token', () => {
  const changedAt = new Date('2026-11-29T08:15:30.123Z')
  const updatedAt = new Date('2026-11-30T09:16:31.456Z')
  const change = (newEmail: string) => ({
    newEmail,
    oldEmail: 'old@example.com',
    passwordChangedAt: changedAt,
    adminUpdatedAt: updatedAt
  })
  const stored = (newEmail: string): string =>
    `{"newEmail":"${newEmail}","oldEmail":"old@example.com","passwordChangedAt":"2026-11-29T08:15:30.123Z","adminUpdatedAt":"2026-11-30T09:16:31.456Z"}`

  it('stores the change and the admin state it was issued against under the digest of the token for 24 hours', async () => {
    const fake = new FakeRedis()
    const token = await issueEmailChangeToken(fake, keys, change('new@example.com'), fixed(7))
    const key = `qpanel_dev:email-change:${sha(token)}`

    expect(fake.calls).toEqual([['set', key, stored('new@example.com'), { expiration: { type: 'EX', value: 86_400 } }]])
    expect(fake.ttlOf(key)).toBe(86_400)
    expect(fake.keys().join()).not.toContain(token)
  })

  it('stores the four fields and nothing else the caller handed over', async () => {
    const fake = new FakeRedis()
    const row = { ...change('new@example.com'), passwordHash: 'a stored hash' }
    const token = await issueEmailChangeToken(fake, keys, row, fixed(12))

    expect(fake.value(keys.emailChange(token))).toBe(stored('new@example.com'))
  })

  it('refuses to issue against a password-changed time that is no time, and stores nothing', async () => {
    const fake = new FakeRedis()
    const invalid = { ...change('new@example.com'), passwordChangedAt: new Date('never') }

    await expect(issueEmailChangeToken(fake, keys, invalid)).rejects.toThrow(RangeError)
    expect(fake.calls).toEqual([])
  })

  it('refuses to issue against an admin-updated time that is no time, and stores nothing', async () => {
    const fake = new FakeRedis()
    const invalid = { ...change('new@example.com'), adminUpdatedAt: new Date('never') }

    await expect(issueEmailChangeToken(fake, keys, invalid)).rejects.toThrow(RangeError)
    expect(fake.calls).toEqual([])
  })

  it('mints a random token by default', async () => {
    const fake = new FakeRedis()

    expect(await issueEmailChangeToken(fake, keys, change('new@example.com'))).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('reads the pending change without consuming the token, and null for an unknown one', async () => {
    const fake = new FakeRedis()
    const token = await issueEmailChangeToken(fake, keys, change('new@example.com'), fixed(8))

    expect(await readEmailChangeToken(fake, keys, token)).toEqual(change('new@example.com'))
    expect(await readEmailChangeToken(fake, keys, token)).toStrictEqual(change('new@example.com'))
    expect(await readEmailChangeToken(fake, keys, 'unknown')).toBeNull()
  })

  it('reads null from a store that answers nothing at all', async () => {
    expect(await readEmailChangeToken({ get: () => Promise.resolve(undefined) }, keys, 'unknown')).toBeNull()
  })

  const whole = {
    newEmail: 'new@example.com',
    oldEmail: 'old@example.com',
    passwordChangedAt: '2026-11-29T08:15:30.123Z',
    adminUpdatedAt: '2026-11-30T09:16:31.456Z'
  }

  it.each([
    ['the bare address 0.4.0 stored', 'new@example.com'],
    ['an empty string', ''],
    ['JSON null', 'null'],
    ['a JSON number', '5'],
    ['a JSON string', '"new@example.com"'],
    ['no new address', JSON.stringify({ ...whole, newEmail: undefined })],
    ['a new address that is not text', JSON.stringify({ ...whole, newEmail: 5 })],
    ['no old address', JSON.stringify({ ...whole, oldEmail: undefined })],
    ['an old address that is not text', JSON.stringify({ ...whole, oldEmail: null })],
    ['no password-changed time', JSON.stringify({ ...whole, passwordChangedAt: undefined })],
    ['a password-changed time that is a number', JSON.stringify({ ...whole, passwordChangedAt: 5 })],
    ['a password-changed time that is no time', JSON.stringify({ ...whole, passwordChangedAt: 'never' })],
    ['no admin-updated time, as an earlier release stored it', JSON.stringify({ ...whole, adminUpdatedAt: undefined })],
    ['an admin-updated time that is a number', JSON.stringify({ ...whole, adminUpdatedAt: 5 })],
    ['an admin-updated time that is no time', JSON.stringify({ ...whole, adminUpdatedAt: 'never' })]
  ])('refuses a stored value with %s', async (_name, value) => {
    const fake = new FakeRedis()

    fake.seedString(keys.emailChange('t'), value)

    expect(await readEmailChangeToken(fake, keys, 't')).toBeNull()
  })

  it('reads a whole stored value, and hands over its four fields only', async () => {
    const fake = new FakeRedis()

    fake.seedString(keys.emailChange('t'), JSON.stringify({ ...whole, extra: 'x' }))

    expect(await readEmailChangeToken(fake, keys, 't')).toStrictEqual(change('new@example.com'))
  })

  it('keeps several pending tokens apart and deletes one at a time', async () => {
    const fake = new FakeRedis()
    const a = await issueEmailChangeToken(fake, keys, change('a@example.com'), fixed(9))
    const b = await issueEmailChangeToken(fake, keys, change('b@example.com'), fixed(10))

    fake.calls = []
    await deleteEmailChangeToken(fake, keys, a)

    expect(fake.calls).toEqual([['del', `qpanel_dev:email-change:${sha(a)}`]])
    expect(await readEmailChangeToken(fake, keys, a)).toBeNull()
    expect(await readEmailChangeToken(fake, keys, b)).toEqual(change('b@example.com'))
  })

  it('expires after 24 hours', async () => {
    const fake = new FakeRedis()
    const token = await issueEmailChangeToken(fake, keys, change('new@example.com'), fixed(11))

    fake.advance(86_401_000)

    expect(await readEmailChangeToken(fake, keys, token)).toBeNull()
  })
})
