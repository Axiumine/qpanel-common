import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { SessionInputError } from '../src/session/errors.mts'
import { assertRedisPrefix, createKeyspace } from '../src/session/keyspace.mts'
import { OTHER_MAC_KEY, TEST_MAC_KEY } from './support/macKey.mts'

const sha = (value: string): string => createHash('sha256').update(value).digest('hex')

const VALID_PREFIXES = [
  'qpanel_dev:',
  'qpanel_staging:',
  'qpanel_prod:',
  'qpanel_dev:test:',
  'qpanel_dev:test:run1:',
  'qpanel_dev:test:Ab_9-z:',
  'qpanel_dev:test:AZaz09_-:',
  'qpanel_dev:test:a:b:'
]

const INVALID_PREFIXES = [
  '',
  'qpanel_dev',
  'qpanel_test:',
  'qpanel_prod:staging:',
  'xqpanel_dev:',
  'qpanel_dev:x',
  'qpanel_dev:test',
  'qpanel_dev:test:a',
  'qpanel_dev:test::',
  'qpanel_dev:test:a b:',
  'qpanel_dev::',
  'qpanel_dev:\n',
  'qpanel_dev: ',
  'QPANEL_DEV:'
]

describe('assertRedisPrefix', () => {
  it.each(VALID_PREFIXES)('accepts %j', (prefix) => {
    expect(() => {
      assertRedisPrefix(prefix)
    }).not.toThrow()
  })

  it.each(INVALID_PREFIXES)('refuses %j without echoing it', (prefix) => {
    let caught: unknown

    try {
      assertRedisPrefix(prefix)
    } catch (error) {
      caught = error
    }

    expect(caught).toBeInstanceOf(SessionInputError)
    expect((caught as Error).message).toMatch(/^REDIS_KEY must be qpanel_<dev\|staging\|prod>:/)
    if (prefix.length > 3) expect((caught as Error).message).not.toContain(prefix)
  })
})

describe('createKeyspace and the session MAC key', () => {
  it.each([0, 16, 31, 33])('refuses a MAC key of %i bytes, so a keyspace never writes a session nobody can check', (length) => {
    expect(() => createKeyspace('qpanel_dev:', Buffer.alloc(length, 1))).toThrow(SessionInputError)
    expect(() => createKeyspace('qpanel_dev:', Buffer.alloc(length, 1))).toThrow('The session MAC key must be 32 bytes')
  })

  it('carries a signer that seals with that key and with no other', () => {
    const key = 'qpanel_dev:abc'
    const sealed = createKeyspace('qpanel_dev:', TEST_MAC_KEY).signer.seal(key, { adminId: '1' })

    expect(createKeyspace('qpanel_staging:', TEST_MAC_KEY).signer.open(key, sealed)).toEqual({ adminId: '1' })
    expect(createKeyspace('qpanel_dev:', OTHER_MAC_KEY).signer.open(key, sealed)).toEqual({})
  })
})

describe('createKeyspace', () => {
  const keys = createKeyspace('qpanel_dev:', TEST_MAC_KEY)

  it('refuses a malformed prefix', () => {
    expect(() => createKeyspace('qpanel_dev', TEST_MAC_KEY)).toThrow(SessionInputError)
  })

  it('exposes the prefix it was built from', () => {
    expect(keys.prefix).toBe('qpanel_dev:')
  })

  it('names a session by the digest of the prefixed token', () => {
    expect(keys.session('access:t')).toBe(`qpanel_dev:${sha('access:t')}`)
    expect(keys.session('refresh:t')).toBe(`qpanel_dev:${sha('refresh:t')}`)
    expect(keys.session('access:t')).not.toContain('access:t')
  })

  it('names the tombstone and the claim of a refresh token by its digest', () => {
    expect(keys.tombstone('refresh:t')).toBe(`qpanel_dev:used:${sha('refresh:t')}`)
    expect(keys.refreshClaim('refresh:t')).toBe(`qpanel_dev:claim:${sha('refresh:t')}`)
  })

  it('names a family and an index by their ids', () => {
    expect(keys.family('fam-1_x')).toBe('qpanel_dev:family:fam-1_x')
    expect(keys.sessionIndex('7')).toBe('qpanel_dev:idx:7')
  })

  it('accepts an id of 1 to 64 plain characters and nothing else', () => {
    expect(keys.family('AZaz09_-')).toBe('qpanel_dev:family:AZaz09_-')
    expect(keys.family('a')).toBe('qpanel_dev:family:a')
    expect(keys.family('a'.repeat(64))).toBe(`qpanel_dev:family:${'a'.repeat(64)}`)
    expect(() => keys.family('a'.repeat(65))).toThrow(SessionInputError)
    expect(() => keys.family('')).toThrow(SessionInputError)
    expect(() => keys.family('a:b')).toThrow(SessionInputError)
    expect(() => keys.family('a b')).toThrow(SessionInputError)
    expect(() => keys.family('a{b}')).toThrow(SessionInputError)
    expect(() => keys.family('a\n')).toThrow(SessionInputError)
    expect(() => keys.sessionIndex('a:b')).toThrow(SessionInputError)
    expect(() => keys.sessionIndex('')).toThrow(SessionInputError)
    expect(() => keys.family('ünï')).toThrow('An account or lineage id must be 1 to 64 letters, digits, underscores or hyphens')
  })

  it('rebuilds a session key from an index field verbatim', () => {
    expect(keys.sessionFromIndexField(sha('refresh:t'))).toBe(keys.session('refresh:t'))
  })

  it('names a rate-limit counter by bucket and the digest of the identity', () => {
    expect(keys.rateLimit('login:ip', '10.0.0.1')).toBe(`qpanel_dev:rl:login:ip:${sha('10.0.0.1')}`)
    expect(keys.rateLimit('login:ip', '10.0.0.1')).not.toContain('10.0.0.1')
  })

  it('names the setup token, the email-change token and the Keygrip record', () => {
    expect(keys.setupToken()).toBe('qpanel_dev:setup-token')
    expect(keys.emailChange('tok')).toBe(`qpanel_dev:email-change:${sha('tok')}`)
    expect(keys.keygrip()).toBe('qpanel_dev:keygrip')
  })

  it('names the record of the last typed password by login, and refuses an id that is not plain', () => {
    expect(keys.passwordCheck('fam-1')).toBe('qpanel_dev:pwcheck:fam-1')
    expect(() => keys.passwordCheck('a:b')).toThrow(SessionInputError)
    expect(() => keys.passwordCheck('')).toThrow(SessionInputError)
  })

  it('puts every key under the prefix it was built from', () => {
    const test = createKeyspace('qpanel_dev:test:r1:', TEST_MAC_KEY)

    expect(test.session('access:t').startsWith('qpanel_dev:test:r1:')).toBe(true)
    expect(test.keygrip()).toBe('qpanel_dev:test:r1:keygrip')
  })
})
