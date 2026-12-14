import { describe, expect, it } from 'vitest'

import { SessionInputError } from '../src/session/errors.mts'
import {
  createSessionVerifier,
  deriveSessionSigner,
  SESSION_SIGNATURE_FIELD,
  SESSION_VERIFY_KEY_BYTES,
  sessionVerifyKeyOf
} from '../src/session/sessionSignature.mts'
import { OTHER_SIGNER, TEST_KEK, TEST_SIGNER, TEST_VERIFIER, TEST_VERIFY_KEY } from './support/sessionKeys.mts'

const KEY = 'qpanel_dev:abc'
const FIELDS = { adminId: '7', email: 'a@x.it', familyId: 'fam' }

// The format is shared by four services and by every session in Redis: a change of the HKDF `info`, the salt, the context or the
// encoding would end every session at once, and the services would disagree during a rollout. The vectors were computed with `node:crypto`
// alone, apart from the code under test.
describe('the keys of a KEK', () => {
  it('derives the public key the format names: an Ed25519 seed from HKDF-SHA-256 of the KEK, no salt, info qpanel/session-signature/v1', () => {
    expect(sessionVerifyKeyOf(Buffer.alloc(32, 7))).toBe('ABYP3MkdXT4QnlIAPBKK3kzEERGNs2eXF/ySsLd5l+8=')
    expect(TEST_VERIFY_KEY).toBe('ABYP3MkdXT4QnlIAPBKK3kzEERGNs2eXF/ySsLd5l+8=')
  })

  it('answers 32 bytes of base64, the same for the same KEK, another for another, and never the KEK itself', () => {
    const verifyKey = sessionVerifyKeyOf(TEST_KEK)

    expect(Buffer.from(verifyKey, 'base64')).toHaveLength(SESSION_VERIFY_KEY_BYTES)
    expect(Buffer.from(verifyKey, 'base64').toString('base64')).toBe(verifyKey)
    expect(sessionVerifyKeyOf(Buffer.from(TEST_KEK))).toBe(verifyKey)
    expect(sessionVerifyKeyOf(Buffer.alloc(32, 8))).not.toBe(verifyKey)
    expect(Buffer.from(verifyKey, 'base64').equals(TEST_KEK)).toBe(false)
  })

  it.each([0, 16, 31, 33, 64])('refuses a KEK of %i bytes, with a message that names no part of it', (length) => {
    const refusal = (): unknown => deriveSessionSigner(Buffer.alloc(length, 0x41))

    expect(refusal).toThrow(SessionInputError)
    expect(refusal).toThrow('The key encryption key must be 32 bytes')
    expect(() => sessionVerifyKeyOf(Buffer.alloc(length, 0x41))).toThrow('The key encryption key must be 32 bytes')
  })
})

describe('createSessionVerifier', () => {
  it.each([
    ['nothing', ''],
    ['text that is not base64', 'not base64 at all!'],
    ['base64 of 31 bytes', Buffer.alloc(31, 1).toString('base64')],
    ['base64 of 33 bytes', Buffer.alloc(33, 1).toString('base64')],
    ['base64 that is not canonical (no padding)', TEST_VERIFY_KEY.replace(/=+$/, '')],
    ['base64 with a trailing space', `${TEST_VERIFY_KEY} `],
    ['base64url', TEST_VERIFY_KEY.replaceAll('+', '-').replaceAll('/', '_')]
  ])('refuses %s, and says only what the variable must be', (_name, text) => {
    expect(() => createSessionVerifier(text)).toThrow(SessionInputError)
    expect(() => createSessionVerifier(text)).toThrow('SESSION_VERIFY_KEY is not base64 of 32 bytes')
  })

  it('reads what the signer of the same KEK wrote, and nothing of another KEK', () => {
    const sealed = TEST_SIGNER.seal(KEY, FIELDS)

    expect(createSessionVerifier(TEST_VERIFY_KEY).open(KEY, sealed)).toEqual(FIELDS)
    expect(createSessionVerifier(sessionVerifyKeyOf(Buffer.alloc(32, 9))).open(KEY, sealed)).toEqual({})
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
      sig: '062802be9957a9be9dd0af066e80315b20afdb35a3d6d32b6da13c22acfde4fac35c3aa073d60b76fec8293be80f24ac46fab431501391a990dad6c42975cd0e'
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

  it('refuses a hash with no signature, which is every hash a forger writes by hand and every session of 0.14.0', () => {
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
