import fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import { createSessionSigner, deriveSessionMacKey, SESSION_MAC_FIELD } from '../../src/session/sessionMac.mts'
import { OTHER_MAC_KEY, TEST_MAC_KEY } from '../support/macKey.mts'

const signer = createSessionSigner(TEST_MAC_KEY)

/** Any text, lone surrogates included: a claim is whatever the database holds, and the seal must tell every pair of them apart. */
const text = fc.string({ unit: 'binary', maxLength: 24 })

const fieldName = text.filter((name) => name !== SESSION_MAC_FIELD && name !== '__proto__')

const fields = fc.dictionary(fieldName, text, { maxKeys: 6 })

const redisKey = fc
  .tuple(fc.constantFrom('qpanel_dev:', 'qpanel_prod:'), fc.stringMatching(/^[0-9a-f]{64}$/))
  .map(([prefix, digest]) => `${prefix}${digest}`)

describe('the session seal, fuzzed', () => {
  it('opens what it sealed, to the same fields', () => {
    fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        expect(signer.open(key, signer.seal(key, hash))).toEqual(hash)
      })
    )
  })

  it('seals the same fields in any order the same way', () => {
    fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        const reversed = Object.fromEntries(Object.entries(hash).reverse())

        expect(signer.seal(key, reversed)[SESSION_MAC_FIELD]).toBe(signer.seal(key, hash)[SESSION_MAC_FIELD])
      })
    )
  })

  it('refuses a hash with any one value changed', () => {
    fc.assert(
      fc.property(redisKey, fields, text, (key, hash, other) => {
        const sealed = signer.seal(key, hash)

        for (const name of Object.keys(hash)) {
          if (hash[name] === other) continue

          expect(signer.open(key, { ...sealed, [name]: other })).toEqual({})
        }
      })
    )
  })

  it('refuses a hash with a field added, or one removed', () => {
    fc.assert(
      fc.property(redisKey, fields, fieldName, text, (key, hash, extra, value) => {
        fc.pre(!(extra in hash))

        const sealed = signer.seal(key, hash)

        expect(signer.open(key, { ...sealed, [extra]: value })).toEqual({})

        for (const name of Object.keys(hash)) {
          expect(signer.open(key, Object.fromEntries(Object.entries(sealed).filter(([field]) => field !== name)))).toEqual({})
        }
      })
    )
  })

  it('refuses a hash under any key but the one it was sealed for', () => {
    fc.assert(
      fc.property(redisKey, redisKey, fields, (key, other, hash) => {
        fc.pre(key !== other)

        expect(signer.open(other, signer.seal(key, hash))).toEqual({})
      })
    )
  })

  it('refuses a hash sealed with another key', () => {
    fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        expect(signer.open(key, createSessionSigner(OTHER_MAC_KEY).seal(key, hash))).toEqual({})
      })
    )
  })

  it('refuses a hash whose seal is anything but the seal', () => {
    fc.assert(
      fc.property(redisKey, fields, text, (key, hash, guess) => {
        fc.pre(guess !== signer.seal(key, hash)[SESSION_MAC_FIELD])

        expect(signer.open(key, { ...hash, [SESSION_MAC_FIELD]: guess })).toEqual({})
      })
    )
  })

  it('derives a key of 32 bytes from any KEK of 32 bytes, and no two KEKs share one', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.uint8Array({ minLength: 32, maxLength: 32 }), (a, b) => {
        const keyA = deriveSessionMacKey(Buffer.from(a))

        expect(keyA).toHaveLength(32)
        expect(keyA.equals(deriveSessionMacKey(Buffer.from(b)))).toBe(Buffer.from(a).equals(Buffer.from(b)))
      })
    )
  })
})
