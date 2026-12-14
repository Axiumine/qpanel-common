import { describe, expect, it } from 'vitest'

import { SessionInputError } from '../src/session/errors.mts'
import {
  createSessionSigner,
  deriveSessionMacKey,
  SESSION_MAC_FIELD,
  SESSION_MAC_KEY_BYTES
} from '../src/session/sessionMac.mts'
import { OTHER_MAC_KEY, TEST_MAC_KEY } from './support/macKey.mts'

const KEY = 'qpanel_dev:abc'
const FIELDS = { adminId: '7', email: 'a@x.it', familyId: 'fam' }
const signer = createSessionSigner(TEST_MAC_KEY)

describe('deriveSessionMacKey', () => {
  // The format is shared by four services and by every session in Redis: a change of the HKDF `info`, the salt or the length would end
  // every session at once, and the four services would disagree during the rollout. The vector was computed with `node:crypto` alone.
  it('derives the key the format names: HKDF-SHA-256 of the KEK, no salt, info qpanel/session-mac/v1, 32 bytes', () => {
    expect(deriveSessionMacKey(Buffer.alloc(32, 7)).toString('hex')).toBe(
      'd4da4351b9c95390cd93e92f3121a0317da990cef29442ee551561df1e608aef'
    )
  })

  it('answers the same key for the same KEK, another for another, and never the KEK itself', () => {
    const kek = Buffer.alloc(32, 7)

    expect(deriveSessionMacKey(kek).equals(deriveSessionMacKey(Buffer.from(kek)))).toBe(true)
    expect(deriveSessionMacKey(kek).equals(deriveSessionMacKey(Buffer.alloc(32, 8)))).toBe(false)
    expect(deriveSessionMacKey(kek).equals(kek)).toBe(false)
    expect(deriveSessionMacKey(kek)).toHaveLength(SESSION_MAC_KEY_BYTES)
  })

  it.each([0, 16, 31, 33, 64])('refuses a KEK of %i bytes, with a message that names no part of it', (length) => {
    const refusal = (): Buffer => deriveSessionMacKey(Buffer.alloc(length, 0x41))

    expect(refusal).toThrow(SessionInputError)
    expect(refusal).toThrow('The key encryption key must be 32 bytes')
  })
})

describe('createSessionSigner', () => {
  it.each([0, 16, 31, 33])('refuses a key of %i bytes', (length) => {
    const refusal = (): unknown => createSessionSigner(Buffer.alloc(length, 1))

    expect(refusal).toThrow(SessionInputError)
    expect(refusal).toThrow('The session MAC key must be 32 bytes')
  })

  // The seal of a known hash, computed with `node:crypto` alone: the encoding is the contract between the services.
  it('seals with HMAC-SHA-256 over JSON of [context, key, sorted pairs], as 64 lower-case hex digits', () => {
    const sealed = signer.seal(KEY, FIELDS)

    expect(sealed).toEqual({ ...FIELDS, mac: '870df54555cfdddf22ee57ca2d3904dfe3cc547a67169d0cb0bf8da9463f6e02' })
    expect(sealed[SESSION_MAC_FIELD]).toMatch(/^[0-9a-f]{64}$/)
  })

  it('does not change what it is given, and keeps every field', () => {
    const fields = { ...FIELDS }

    expect(signer.seal(KEY, fields)).toMatchObject(FIELDS)
    expect(fields).toEqual(FIELDS)
  })

  it('seals the same whatever the order of the fields', () => {
    expect(signer.seal(KEY, { familyId: 'fam', email: 'a@x.it', adminId: '7' })).toEqual(signer.seal(KEY, FIELDS))
  })

  it('refuses a field named mac, which would be overwritten by the seal, and says only that', () => {
    const refusal = (): unknown => signer.seal(KEY, { adminId: '7', mac: 'x' })

    expect(refusal).toThrow(SessionInputError)
    expect(refusal).toThrow('A session field cannot be named mac')
  })

  describe('open', () => {
    it('answers the fields of a hash it sealed, without the seal', () => {
      expect(signer.open(KEY, signer.seal(KEY, FIELDS))).toEqual(FIELDS)
    })

    it('answers the fields of an empty hash it sealed', () => {
      expect(signer.open(KEY, signer.seal(KEY, {}))).toEqual({})
    })

    it('answers an ordinary object, and does not change what it is given', () => {
      const stored = signer.seal(KEY, FIELDS)
      const opened = signer.open(KEY, stored)

      expect(Object.getPrototypeOf(opened)).toBe(Object.prototype)
      expect(stored[SESSION_MAC_FIELD]).toBeDefined()
    })

    it('refuses a hash with no seal, which is every hash a forger writes by hand and every session of 0.12.0', () => {
      expect(signer.open(KEY, FIELDS)).toEqual({})
      expect(signer.open(KEY, {})).toEqual({})
    })

    it.each([
      ['an empty seal', ''],
      ['a seal of another length', 'ab'],
      ['the right length and no hex', 'z'.repeat(64)],
      ['a seal in upper case', signer.seal(KEY, FIELDS)['mac']?.toUpperCase() ?? ''],
      ['a seal with a space after it', `${signer.seal(KEY, FIELDS)['mac'] ?? ''} `]
    ])('refuses %s', (_name, mac) => {
      expect(signer.open(KEY, { ...FIELDS, mac })).toEqual({})
    })

    it('refuses a hash with one value changed, one field added or one removed', () => {
      const sealed = signer.seal(KEY, FIELDS)

      expect(signer.open(KEY, { ...sealed, adminId: '8' })).toEqual({})
      expect(signer.open(KEY, { ...sealed, extra: '1' })).toEqual({})
      expect(signer.open(KEY, { ...sealed, email: '' })).toEqual({})
      expect(signer.open(KEY, { adminId: sealed['adminId'] ?? '', email: 'a@x.it', mac: sealed['mac'] ?? '' })).toEqual({})
    })

    it('refuses a hash copied to another key: the key is part of what is sealed', () => {
      const sealed = signer.seal(KEY, FIELDS)

      expect(signer.open('qpanel_dev:other', sealed)).toEqual({})
      expect(signer.open('qpanel_dev:abc ', sealed)).toEqual({})
      expect(signer.open('qpanel_staging:abc', sealed)).toEqual({})
    })

    it('refuses a hash sealed with another key, as a forger who guessed the algorithm but not the KEK writes one', () => {
      expect(signer.open(KEY, createSessionSigner(OTHER_MAC_KEY).seal(KEY, FIELDS))).toEqual({})
    })

    it('tells two hashes apart however the values and the names run together', () => {
      const a = signer.seal(KEY, { a: 'b', c: 'd' })
      const b = signer.seal(KEY, { a: 'bc', d: '' })
      const c = signer.seal(KEY, { ab: 'c', d: '' })

      expect(new Set([a['mac'], b['mac'], c['mac']]).size).toBe(3)
    })

    it('tells a lone surrogate from the replacement character', () => {
      const sealed = signer.seal(KEY, { adminId: '\ud800' })

      expect(signer.open(KEY, { ...sealed, adminId: '�' })).toEqual({})
      expect(signer.open(KEY, sealed)).toEqual({ adminId: '\ud800' })
    })

    it('opens a reply that has no prototype, as the Redis client gives one', () => {
      const reply: Record<string, string> = Object.assign(
        Object.create(null) as Record<string, string>,
        signer.seal(KEY, FIELDS)
      )

      expect(signer.open(KEY, reply)).toEqual(FIELDS)
    })
  })
})
