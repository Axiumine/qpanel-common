import { describe, expect, it } from 'vitest'

import { SessionInputError } from '../src/session/errors.mts'
import {
  createSessionSigner,
  createSessionVerifier,
  SESSION_KEY_BYTES,
  SESSION_SIGNATURE_FIELD,
  sessionVerifyKeyOf
} from '../src/session/sessionSignature.mts'
import { OTHER_SIGNER, TEST_SIGNER, TEST_SIGNING_KEY, TEST_VERIFIER, TEST_VERIFY_KEY } from './support/sessionKeys.mts'

const KEY = 'qpanel_dev:abc'
const FIELDS = { adminId: '7', email: 'a@x.it', familyId: 'fam' }

// The format is shared by four services and by every session in Redis: a change of the context, the encoding or the way a seed becomes a key
// would end every session at once, and the services would disagree during a rollout. The vectors were computed with `node:crypto` alone,
// apart from the code under test.
describe('the keys', () => {
  it('has the public key of a seed that Ed25519 gives: the seed is the private key, with nothing derived', () => {
    expect(sessionVerifyKeyOf(Buffer.alloc(32, 7).toString('base64'))).toBe('6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=')
    expect(TEST_VERIFY_KEY).toBe('6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=')
  })

  it('answers 32 bytes of canonical base64, the same for the same seed and another for another', () => {
    expect(Buffer.from(TEST_VERIFY_KEY, 'base64')).toHaveLength(SESSION_KEY_BYTES)
    expect(Buffer.from(TEST_VERIFY_KEY, 'base64').toString('base64')).toBe(TEST_VERIFY_KEY)
    expect(sessionVerifyKeyOf(TEST_SIGNING_KEY)).toBe(TEST_VERIFY_KEY)
    expect(sessionVerifyKeyOf(Buffer.alloc(32, 8).toString('base64'))).not.toBe(TEST_VERIFY_KEY)
    expect(TEST_VERIFY_KEY).not.toBe(TEST_SIGNING_KEY)
  })

  const NOT_A_KEY = [
    ['nothing', ''],
    ['text that is not base64', 'not base64 at all!'],
    ['base64 of 31 bytes', Buffer.alloc(31, 1).toString('base64')],
    ['base64 of 33 bytes', Buffer.alloc(33, 1).toString('base64')],
    ['base64 that is not canonical (no padding)', TEST_VERIFY_KEY.replace(/=+$/, '')],
    ['base64 with a trailing space', `${TEST_VERIFY_KEY} `],
    ['base64url', TEST_VERIFY_KEY.replaceAll('+', '-').replaceAll('/', '_')]
  ] as const

  it.each(NOT_A_KEY)('refuses %s as a verify key, and says only what the variable must be', (_name, text) => {
    expect(() => createSessionVerifier(text)).toThrow(SessionInputError)
    expect(() => createSessionVerifier(text)).toThrow('SESSION_VERIFY_KEY is not base64 of 32 bytes')
  })

  it.each(NOT_A_KEY)('refuses %s as a signing key, and says only what the variable must be', (_name, text) => {
    expect(() => createSessionSigner(text)).toThrow(SessionInputError)
    expect(() => createSessionSigner(text)).toThrow('SESSION_SIGNING_KEY is not base64 of 32 bytes')
    expect(() => sessionVerifyKeyOf(text)).toThrow('SESSION_SIGNING_KEY is not base64 of 32 bytes')
  })
})

describe('createSessionVerifier', () => {
  it('reads what the signer of the same seed wrote, and nothing of another seed', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(createSessionVerifier(TEST_VERIFY_KEY).open(KEY, sealed)).toEqual(FIELDS)
    expect(createSessionVerifier(sessionVerifyKeyOf(Buffer.alloc(32, 9).toString('base64'))).open(KEY, sealed)).toEqual({})
  })

  it('has no way to write: a verifier holds no private key, so it has no seal', () => {
    expect('seal' in TEST_VERIFIER).toBe(false)
  })
})

describe('the signer', () => {
  // The signature of a known hash, computed with `node:crypto` alone: Ed25519 is deterministic, so this is a known answer, and so is
  // the encoding of the message: JSON of [context, key, sorted pairs].
  it('signs with Ed25519 over JSON of [context, key, sorted pairs], as 128 lower-case hex digits', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(sealed).toEqual({
      ...FIELDS,
      sig: '1256156841b85f8fe83e00cdf88c63c6b5c7016dfffa60fce5bbf0a3af7ac8f623d06d9561a5288872b1e76dd792e7f1db6574a2e550bc0134aee6e3c82e8e09'
    })
    expect(sealed[SESSION_SIGNATURE_FIELD]).toMatch(/^[0-9a-f]{128}$/)
  })

  it('does not change what it is given, and keeps every field', () => {
    const fields = { ...FIELDS }

    expect(TEST_SIGNER.seal(KEY, fields)).toMatchObject(FIELDS)
    expect(fields).toEqual(FIELDS)
  })

  it('signs the same whatever the order of the fields', () => {
    expect(TEST_SIGNER.seal(KEY, { familyId: 'fam', email: 'a@x.it', adminId: '7' })).toEqual(TEST_SIGNER.seal(KEY, FIELDS))
  })

  it('refuses a field named sig, which would be overwritten by the signature, and says only that', () => {
    const refusal = (): unknown => TEST_SIGNER.seal(KEY, { adminId: '7', sig: 'x' })

    expect(refusal).toThrow(SessionInputError)
    expect(refusal).toThrow('A session field cannot be named sig')
  })
})

describe('open', () => {
  it('answers the fields of a hash that was signed, without the signature, for the signer and for a verifier alike', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(TEST_SIGNER.open(KEY, sealed)).toEqual(FIELDS)
    expect(TEST_VERIFIER.open(KEY, sealed)).toEqual(FIELDS)
  })

  it('answers the fields of an empty hash that was signed', () => {
    expect(TEST_VERIFIER.open(KEY, TEST_SIGNER.seal(KEY, {}))).toEqual({})
  })

  it('answers an ordinary object, and does not change what it is given', () => {
    const stored = TEST_SIGNER.seal(KEY, FIELDS)
    const opened = TEST_VERIFIER.open(KEY, stored)

    expect(Object.getPrototypeOf(opened)).toBe(Object.prototype)
    expect(stored[SESSION_SIGNATURE_FIELD]).toBeDefined()
  })

  it('refuses a hash with no signature, which is every hash a forger writes by hand and every session before 0.15.0', () => {
    expect(TEST_VERIFIER.open(KEY, FIELDS)).toEqual({})
    expect(TEST_VERIFIER.open(KEY, {})).toEqual({})
    expect(TEST_VERIFIER.open(KEY, { ...FIELDS, mac: TEST_SIGNER.seal(KEY, FIELDS)['sig'] ?? '' })).toEqual({})
  })

  const real = (): string => TEST_SIGNER.seal(KEY, FIELDS)['sig'] ?? ''

  it.each([
    ['an empty signature', () => ''],
    ['a signature of another length', () => 'ab'],
    ['the right length and no hex', () => 'z'.repeat(128)],
    ['a signature in upper case', () => real().toUpperCase()],
    ['a signature with a space after it', () => `${real()} `],
    ['a signature of zeros', () => '0'.repeat(128)],
    ['a signature with its last digit changed', () => `${real().slice(0, -1)}${real().endsWith('0') ? '1' : '0'}`],
    ['a signature with its first digit changed', () => `${real().startsWith('0') ? '1' : '0'}${real().slice(1)}`]
  ])('refuses %s', (_name, signature) => {
    expect(TEST_VERIFIER.open(KEY, { ...FIELDS, sig: signature() })).toEqual({})
  })

  it('refuses a hash with one value changed, one field added or one removed', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(TEST_VERIFIER.open(KEY, { ...sealed, adminId: '8' })).toEqual({})
    expect(TEST_VERIFIER.open(KEY, { ...sealed, extra: '1' })).toEqual({})
    expect(TEST_VERIFIER.open(KEY, { ...sealed, email: '' })).toEqual({})
    expect(TEST_VERIFIER.open(KEY, { adminId: sealed['adminId'] ?? '', email: 'a@x.it', sig: sealed['sig'] ?? '' })).toEqual({})
  })

  it('refuses a hash copied to another key: the key is part of what is signed', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(TEST_VERIFIER.open('qpanel_dev:other', sealed)).toEqual({})
    expect(TEST_VERIFIER.open('qpanel_dev:abc ', sealed)).toEqual({})
    expect(TEST_VERIFIER.open('qpanel_staging:abc', sealed)).toEqual({})
  })

  it('refuses a hash signed with another key, as a forger who guessed the algorithm but not the KEK writes one', () => {
    expect(TEST_VERIFIER.open(KEY, OTHER_SIGNER.seal(KEY, FIELDS))).toEqual({})
    expect(TEST_SIGNER.open(KEY, OTHER_SIGNER.seal(KEY, FIELDS))).toEqual({})
  })

  it('tells two hashes apart however the values and the names run together', () => {
    const a = TEST_SIGNER.seal(KEY, { a: 'b', c: 'd' })
    const b = TEST_SIGNER.seal(KEY, { a: 'bc', d: '' })
    const c = TEST_SIGNER.seal(KEY, { ab: 'c', d: '' })

    expect(new Set([a['sig'], b['sig'], c['sig']]).size).toBe(3)
  })

  it('tells a lone surrogate from the replacement character', () => {
    const sealed = TEST_SIGNER.seal(KEY, { adminId: '\ud800' })

    expect(TEST_VERIFIER.open(KEY, { ...sealed, adminId: '�' })).toEqual({})
    expect(TEST_VERIFIER.open(KEY, sealed)).toEqual({ adminId: '\ud800' })
  })

  it('opens a reply that has no prototype, as the Redis client gives one', () => {
    const reply: Record<string, string> = Object.assign(
      Object.create(null) as Record<string, string>,
      TEST_SIGNER.seal(KEY, FIELDS)
    )

    expect(TEST_VERIFIER.open(KEY, reply)).toEqual(FIELDS)
  })
})
