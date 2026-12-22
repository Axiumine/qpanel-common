import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { createKeyspace } from '../src/session/keyspace.mts'
import {
  checkSetupToken,
  deleteSetupToken,
  generateOneShotToken,
  issueSetupToken,
  ONE_SHOT_TOKEN_BYTES,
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
